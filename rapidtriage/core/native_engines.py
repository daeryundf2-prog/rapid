"""Rust (PyO3) engines shipped with rapidtriage: default selection and status.

Each engine has a Python reference implementation and an optional Rust build staged under
``rapidtriage/native/`` (``python scripts/build-native-accel.py``, or carried by a platform wheel,
see ``hatch_build.py``). Every engine is selected by its environment variable (the EVTX and
registry engines also by a CLI option):

- ``auto`` (the default, also when unset): the Rust engine when its build loads and matches the
  contract this package was checked against; otherwise the Python engine, and a warning naming the
  reason is logged once per engine (never a silent fallback). An ``auto`` run that falls back
  writes the rows of ``python``; one that uses Rust records the engine like ``rust`` does.
- ``python``: always the Python engine.
- ``rust``: the Rust engine; when it cannot load, the Python engine and a Korean notice logged once
  (E01 extraction also keeps it in its run metadata and run warnings). Rows never carry the
  notice: the same evidence and code give the same rows whatever builds this installation has. Rows
  name only the engine that decoded them and the one requested (``native_*_engine*``), and the run
  audit records each engine's status and fallback reason (``tool_build.native_engines``).

A build is stale when it was compiled from other Rust sources than this checkout's: version
strings and ABI numbers do not change with every Rust edit, so ``build-native-accel.py`` compiles
:func:`crate_source_digest` into each module (``SOURCE_DIGEST``) and every loader refuses a build
whose digest differs from the checkout (:func:`stale_build_problem`). An installed wheel carries no
Rust sources; its engines were built with it and are not compared.

:func:`engine_statuses` is what ``rapidtriage doctor`` reports and what the run audit records
(``tool_build.native_engines``).
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from types import ModuleType

AUTO = "auto"
PYTHON = "python"
RUST = "rust"
COLLECT_DEFAULT = PYTHON
ENGINE_CHOICES = (AUTO, PYTHON, RUST)
BUILD_HINT = "python scripts/build-native-accel.py"
# How to replace a stale build: another commit's wheel carries other sources and is refused too.
STALE_BUILD_REMEDY = (
    f"`{BUILD_HINT}`로 다시 빌드. cargo가 없으면 체크아웃한 커밋과 같은 커밋의 CI 실행"
    "(native-wheels 작업)이 만든 wheel을 설치"
)
LOGGER = logging.getLogger(__name__)

# Rust workspace of a checkout (absent from an installed wheel).
RUST_WORKSPACE = Path(__file__).resolve().parents[2] / "engines" / "rust"
# scripts/build-native-accel.py hands a crate's source digest to its build.rs through this variable;
# build.rs compiles it into the module as SOURCE_DIGEST (empty for a plain cargo build).
SOURCE_DIGEST_ENV = "RAPID_NATIVE_SOURCE_DIGEST"
# Why a loaded rapid-ntfs build does not decode the rows of a run.
NTFS_RUN_NOTE = (
    "런의 $MFT·$UsnJrnl 수집기는 Rust 레코드에 없는 필드(Python 전용)를 읽어 항상 Python 파서로 처리합니다. "
    "Rust NTFS 엔진은 웹 콘솔의 NTFS 메타 분석에서만 씁니다."
)


@dataclass(frozen=True)
class EngineSpec:
    key: str
    label: str
    crate: str
    module: str
    env_var: str
    # Set when the run's collector keeps the Python engine even with a usable build (why).
    run_note: str = ""


ENGINES = (
    EngineSpec("evtx", "EVTX", "rapidcore", "rapidcore_native", "RAPIDTRIAGE_EVTX_ENGINE"),
    EngineSpec("registry", "레지스트리", "rapid-registry", "rapid_registry_native", "RAPIDTRIAGE_REGISTRY_ENGINE"),
    EngineSpec("ntfs", "NTFS", "rapid-ntfs", "rapid_ntfs_native", "RAPIDTRIAGE_NTFS_ENGINE", run_note=NTFS_RUN_NOTE),
    EngineSpec("e01-extract", "E01 추출", "rapid-extract", "rapid_extract_native", "RAPIDTRIAGE_E01_EXTRACT_ENGINE"),
    EngineSpec("memscan", "메모리 잔재 스캔", "rapid-memscan", "rapid_memscan_native", "RAPIDTRIAGE_MEMSCAN_ENGINE"),
    EngineSpec("collect", "파일 수집", "rapid-collect", "rapid_collect_native", "RAPIDTRIAGE_COLLECT_ENGINE"),
)


def collection_index_enabled() -> bool:
    return os.environ.get("RAPIDTRIAGE_COLLECTION_INDEX", "").strip() != "0"


def requested_engine(value: str | None, *, default: str = AUTO) -> str:
    """The requested engine: ``value`` (an option or environment value) lower-cased, else the engine default."""
    return str(value or default).strip().lower() or default


@cache
def warn_auto_fallback(label: str, reason: str) -> None:
    """Log once that ``auto`` runs the Python engine instead of the Rust ``label`` engine."""
    LOGGER.warning(
        "Rust %s 엔진을 쓸 수 없어 Python 엔진으로 처리합니다(%s). `rapidtriage doctor`로 엔진 상태를 확인하고 "
        "`%s`로 빌드하거나 Rust 엔진이 든 wheel을 설치하십시오.",
        label,
        reason,
        BUILD_HINT,
    )


@cache
def warn_fallback_notice(notice: str) -> None:
    """Log once the Korean notice of a requested engine that fell back to Python (never a row field)."""
    LOGGER.warning(notice)


def crate_source_digest(crate: str, workspace: Path = RUST_WORKSPACE) -> str | None:
    """sha256 of the sources ``cargo build -p crate`` compiles; ``None`` without them (installed wheel).

    Covers the workspace ``Cargo.toml`` and ``Cargo.lock``, the crate's ``Cargo.toml`` and
    ``build.rs`` and every non-hidden file under its ``src/``: relative path, length and bytes, CRLF
    read as LF so that a Windows checkout gives the digest of the CI build it installs.
    """
    crate_dir = workspace / "crates" / crate
    if not (crate_dir / "Cargo.toml").is_file():
        return None
    files = [workspace / "Cargo.toml", workspace / "Cargo.lock", crate_dir / "Cargo.toml", crate_dir / "build.rs"]
    files += [
        path
        for path in (crate_dir / "src").rglob("*")
        if path.is_file() and not any(part.startswith(".") for part in path.relative_to(crate_dir).parts)
    ]
    digest = hashlib.sha256()
    for relative, path in sorted((path.relative_to(workspace).as_posix(), path) for path in files if path.is_file()):
        data = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update(f"{relative}\0{len(data)}\0".encode())
        digest.update(data)
    return digest.hexdigest()


@cache
def checkout_source_digest(crate: str) -> str | None:
    """:func:`crate_source_digest` of this checkout, computed once per process."""
    return crate_source_digest(crate)


def stale_build_problem(crate: str, module: ModuleType) -> str:
    """Why the loaded build of ``crate`` is not this checkout's; ``""`` when it is (or no sources ship)."""
    expected = checkout_source_digest(crate)
    if expected is None:
        return ""
    built = str(getattr(module, "SOURCE_DIGEST", "") or "")
    if built == expected:
        return ""
    if not built:
        return (
            f"stale-build: {crate} 빌드에 소스 다이제스트가 없어 이 체크아웃의 소스로 만든 빌드인지 알 수 없습니다"
            f"({STALE_BUILD_REMEDY})"
        )
    return (
        f"stale-build: {crate} 빌드의 소스({built[:12]})가 이 체크아웃의 소스({expected[:12]})와 다릅니다"
        f"({STALE_BUILD_REMEDY})"
    )


def load_engine(key: str) -> tuple[ModuleType | None, str]:
    """``(module, "")`` when the Rust build of engine ``key`` is usable, else ``(None, reason)``."""
    if key == "evtx":
        from ..artifacts.windows.evtx_engine import load_native_evtx_decoder

        return load_native_evtx_decoder()
    if key == "registry":
        from ..artifacts.windows.registry_engine import load_registry_extension

        return load_registry_extension()
    if key == "ntfs":
        from .ntfs_native import load_native_ntfs_parser

        return load_native_ntfs_parser()
    if key == "e01-extract":
        from .e01_extract_engine import load_extract_extension

        return load_extract_extension()
    if key == "memscan":
        from .memscan import load_memscan_extension

        return load_memscan_extension()
    if key == "collect":
        from .collect_engine import load_collect_extension

        return load_collect_extension()
    raise ValueError(f"unknown native engine: {key}")


def _module_version(module: ModuleType) -> str | None:
    try:
        return str(module.engine_version())
    except Exception:  # an older build without engine_version()
        return None


def _file_sha256(path: str | None) -> str | None:
    if not path:
        return None
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


def engine_statuses(evtx_option: str | None = None) -> list[dict[str, object]]:
    """One entry per engine: requested engine, the engine the run's rows use (``active``), the loaded
    build (file, sha256, version, source digest), why Python runs and, for NTFS, where Rust runs.

    ``evtx_option``: the eventlog collector's ``evtx_engine`` option, which overrides
    ``RAPIDTRIAGE_EVTX_ENGINE`` for the run's EVTX rows (as :func:`requested_evtx_engine` does)."""
    statuses: list[dict[str, object]] = []
    for spec in ENGINES:
        module, problem = load_engine(spec.key)
        option = evtx_option if spec.key == "evtx" else None
        value = option or os.environ.get(spec.env_var)
        requested = requested_engine(value, default=COLLECT_DEFAULT if spec.key == "collect" else AUTO)
        source = "--eventlog-evtx-engine" if option else spec.env_var
        usable = module is not None and requested in (AUTO, RUST)
        active = RUST if usable and not spec.run_note else PYTHON
        if spec.key == "collect" and not collection_index_enabled():
            active = PYTHON
            reason = "RAPIDTRIAGE_COLLECTION_INDEX=0"
        elif usable:
            reason = ""
        elif requested not in ENGINE_CHOICES:
            reason = f"알 수 없는 값 {source}={requested!r}"
        elif requested == PYTHON:
            reason = f"{source}=python" if value and value.strip() else "default: python"
        else:
            reason = problem
        path = getattr(module, "__file__", None) if module is not None else None
        statuses.append(
            {
                "engine": spec.key,
                "label": spec.label,
                "crate": spec.crate,
                "module": spec.module,
                "env_var": spec.env_var,
                "requested": requested,
                "active": active,
                "loaded": module is not None,
                "version": _module_version(module) if module is not None else None,
                "abi_version": getattr(module, "ABI_VERSION", None) if module is not None else None,
                "source_digest": (str(getattr(module, "SOURCE_DIGEST", "") or "") or None) if module is not None else None,
                "path": path,
                "sha256": _file_sha256(path),
                "fallback_reason": reason,
                "note": spec.run_note if usable else "",
            }
        )
    return statuses
