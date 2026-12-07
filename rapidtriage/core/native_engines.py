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

import collections.abc
import contextlib
import contextvars
import hashlib
import importlib.util
import inspect
import logging
import os
import platform
import subprocess
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from sys import modules
from threading import RLock
from types import ModuleType

from .. import __version__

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
NATIVE_DIR = Path(__file__).resolve().parents[1] / "native"
# scripts/build-native-accel.py hands a crate's source digest to its build.rs through this variable;
# build.rs compiles it into the module as SOURCE_DIGEST (empty for a plain cargo build).
SOURCE_DIGEST_ENV = "RAPID_NATIVE_SOURCE_DIGEST"
# Why a loaded rapid-ntfs build does not decode the rows of a run, and where it does run.
NTFS_RUN_NOTE = (
    "런의 $MFT·$UsnJrnl 수집기는 Rust 레코드에 없는 필드(Python 전용)를 읽어 항상 Python 파서로 처리합니다. "
    "Rust NTFS 엔진은 웹 콘솔의 NTFS 메타 분석, 그리고 런에서는 파일 서명 검사의 바이트 통계"
    "(엔트로피 히스토그램·텍스트 판정)에만 씁니다. 그 통계 값은 두 엔진이 비트 단위로 같습니다."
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
    EngineSpec("row-pipeline", "행 인코딩·프로필", "rapidcore", "rapidcore_native", "RAPIDTRIAGE_ROW_ENGINE"),
    EngineSpec("registry", "레지스트리", "rapid-registry", "rapid_registry_native", "RAPIDTRIAGE_REGISTRY_ENGINE"),
    EngineSpec("ntfs", "NTFS", "rapid-ntfs", "rapid_ntfs_native", "RAPIDTRIAGE_NTFS_ENGINE", run_note=NTFS_RUN_NOTE),
    EngineSpec("e01-extract", "E01 추출", "rapid-extract", "rapid_extract_native", "RAPIDTRIAGE_E01_EXTRACT_ENGINE"),
    EngineSpec("memscan", "메모리 잔재 스캔", "rapid-memscan", "rapid_memscan_native", "RAPIDTRIAGE_MEMSCAN_ENGINE"),
    EngineSpec("collect", "파일 수집", "rapid-collect", "rapid_collect_native", "RAPIDTRIAGE_COLLECT_ENGINE"),
    EngineSpec("textdup", "근사 중복 텍스트", "rapid-textdup", "rapid_textdup_native", "RAPIDTRIAGE_TEXTDUP_ENGINE"),
    EngineSpec("mediascan", "미디어 바이트 스캔", "rapid-collect", "rapid_collect_native", "RAPIDTRIAGE_MEDIASCAN_ENGINE"),
)


_IMPORT_LOCK = RLock()
_loaded_sha256: dict[ModuleType, str] = {}


@cache
def package_source_identity() -> dict[str, object]:
    """Version and source digest of the rapidtriage package.

    The digest covers every ``.py``/``.yaml``/``.yml`` file of the package
    (relative path and bytes), so two runs with the same version string but
    different code are told apart."""
    package_root = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    count = 0
    for path in sorted(package_root.rglob("*")):
        if path.suffix not in {".py", ".yaml", ".yml"} or not path.is_file():
            continue
        digest.update(path.relative_to(package_root).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
        count += 1
    return {
        "name": "rapidtriage",
        "version": __version__,
        "python_version": platform.python_version(),
        "package_source_sha256": digest.hexdigest(),
        "package_source_file_count": count,
        "hash_scope": "relative path + bytes of every .py/.yaml/.yml file in the rapidtriage package",
    }


def loaded_build_sha256(module: ModuleType | None) -> str | None:
    """Digest captured when these module bytes were loaded, when available."""
    return _loaded_sha256.get(module) if isinstance(module, ModuleType) else None


# WHY: stage payload key: per engine, the builds that produced part of that output (see
# :func:`record_native_producer`). It travels with the output, so a reused output keeps naming
# the build that produced it while the audit's ``sha256`` names this run's installation.
NATIVE_PRODUCERS_KEY = "native_producers"
# WHY: provenance recorder of the output being written; a provider thread sets its output's recorder.
native_producers: contextvars.ContextVar[dict[str, list[dict[str, object]]] | None] = contextvars.ContextVar(
    "native_producers", default=None
)


def record_native_producer(engine: str, sha256: str | None, **settings: object) -> None:
    """Note that this build of ``engine`` (and its ``settings``, e.g. memscan ``threads``) produced
    part of the output being written. No-op outside :func:`recording_native_producers`."""
    producers = native_producers.get()
    if producers is None:
        return
    record = {"sha256": sha256, **settings}
    builds = producers.setdefault(engine, [])
    if record not in builds:
        builds.append(record)


@contextlib.contextmanager
def recording_native_producers() -> collections.abc.Iterator[dict[str, list[dict[str, object]]]]:
    """Collect the :func:`record_native_producer` calls made while one output is produced."""
    recorded: dict[str, list[dict[str, object]]] = {}
    token = native_producers.set(recorded)
    try:
        yield recorded
    finally:
        native_producers.reset(token)

def produce_with_native_producers(
    producer: collections.abc.Callable[[], dict[str, object]],
) -> dict[str, object]:
    """``producer()``'s payload, stamped with the native builds that produced it (:data:`NATIVE_PRODUCERS_KEY`)."""
    with recording_native_producers() as producers:
        payload = producer()
    if producers:
        payload[NATIVE_PRODUCERS_KEY] = producers
    return payload


def merge_native_producers(*payloads: collections.abc.Mapping[str, object]) -> dict[str, list[dict[str, object]]]:
    """Union of the :data:`NATIVE_PRODUCERS_KEY` records of ``payloads`` (a delta merge keeps both)."""
    merged: dict[str, list[dict[str, object]]] = {}
    for payload in payloads:
        for engine, records in (payload.get(NATIVE_PRODUCERS_KEY) or {}).items():
            builds = merged.setdefault(engine, [])
            for record in records:
                if record not in builds:
                    builds.append(record)
    return merged


def _file_identity(stat: os.stat_result) -> tuple[int, ...]:
    """What says "the same file with the same bytes": volume, file, size, write time.

    **``st_ctime_ns`` is not in it.** On Windows ``os.stat`` reports the creation time there
    while ``os.fstat`` reports NTFS change time, so a path and an open handle to *one* file
    never agree — :func:`_file_sha256` then refuses every digest and the engine audit loses
    the bytes it attests. The builder replaces atomically, which moves ``st_ino`` and
    ``st_mtime_ns`` anyway.
    """
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


@contextlib.contextmanager
def capture_native_import(name: str) -> collections.abc.Iterator[None]:
    """Bind a verified file digest to the module at its first observed import.

    The builder stages by atomic replacement. Hash the candidate and verify
    that the loader's path still identifies those same bytes after import.
    """
    with _IMPORT_LOCK:
        if name in modules:
            # An earlier import either captured its digest or cannot be attested.
            yield
            return
        spec = importlib.util.find_spec(name)
        if not spec or not spec.origin:
            yield
            return
        try:
            before = _file_identity(os.stat(spec.origin))
            digest = _file_sha256(spec.origin, expected_identity=before)
        except OSError:
            # A module can still be usable without a verifiable file identity.
            digest = None
        yield
        module = modules.get(name)
        path = getattr(module, "__file__", None)
        if digest is not None and module is not None and path:
            try:
                if _file_identity(os.stat(path)) == before:
                    _loaded_sha256[module] = digest
            except OSError:
                pass


def collection_index_enabled() -> bool:
    return os.environ.get("RAPIDTRIAGE_COLLECTION_INDEX", "0").strip() == "1"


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

    Covers the workspace manifests and the manifests, build scripts and sources of the crate
    and its local Rust dependencies: relative path, length and bytes, CRLF
    read as LF so that a Windows checkout gives the digest of the CI build it installs.
    """
    crate_dir = workspace / "crates" / crate
    if not (crate_dir / "Cargo.toml").is_file():
        return None
    files = [workspace / "Cargo.toml", workspace / "Cargo.lock"]
    source_dirs = [crate_dir]
    if crate == "rapid-extract":
        source_dirs.append(workspace / "crates" / "rapid-ntfs")
    for directory in source_dirs:
        files.extend([directory / "Cargo.toml", directory / "build.rs"])
        files.extend(
            path
            for path in (directory / "src").rglob("*")
            if path.is_file() and not any(part.startswith(".") for part in path.relative_to(directory).parts)
        )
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


def checkout_commit(root: Path) -> str | None:
    """HEAD of this source checkout, including linked worktrees. Wheels have no checkout."""
    if not (root / ".git").exists():
        return None
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"], cwd=root, capture_output=True,
            encoding="ascii", errors="replace", check=True, timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() or None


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


@cache
def _filter_scan_problem(module: ModuleType) -> str:
    """Check the unbound PyO3 method once per build, including in wheels without Rust sources."""
    try:
        inspect.signature(module.FilterScan.next_batch).bind(None, 1)
    except (AttributeError, TypeError, ValueError):
        return "rapidcore_native FilterScan.next_batch(max_records) unavailable"
    return ""


def viewer_scan_selection(*, for_filter: bool) -> tuple[str, ModuleType | None, str]:
    """Requested viewer engine, usable build and reason for choosing Python."""
    requested = requested_engine(os.environ.get("RAPIDTRIAGE_VIEWER_SCAN_ENGINE"))
    if requested == PYTHON:
        return requested, None, "RAPIDTRIAGE_VIEWER_SCAN_ENGINE=python"
    if requested not in (AUTO, RUST):
        return requested, None, f"unknown RAPIDTRIAGE_VIEWER_SCAN_ENGINE={requested!r}"

    from .native_accel import extension

    module = extension()
    if module is None or not hasattr(module, "SortKeyScan"):
        return requested, None, "rapidcore_native viewer scanner unavailable"
    reason = stale_build_problem("rapidcore", module)
    if for_filter and not reason:
        reason = _filter_scan_problem(module)
    return requested, None if reason else module, reason


def load_engine(key: str) -> tuple[ModuleType | None, str]:
    """``(module, "")`` when the Rust build of engine ``key`` is usable, else ``(None, reason)``."""
    if key == "evtx":
        from ..artifacts.windows.evtx_engine import load_native_evtx_decoder

        return load_native_evtx_decoder()
    if key == "row-pipeline":
        from .native_accel import load_row_kernels

        return load_row_kernels()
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
    if key == "textdup":
        from .textdup_engine import load_textdup_extension

        return load_textdup_extension()
    if key == "mediascan":
        from .mediascan_engine import load_mediascan_extension

        return load_mediascan_extension()
    raise ValueError(f"unknown native engine: {key}")


def _module_version(module: ModuleType, method: str = "engine_version") -> str | None:
    try:
        return str(getattr(module, method)())
    except Exception:  # an older build without the version getter
        return None


def _file_sha256(path: str | None, *, expected_identity: tuple[int, ...] | None = None) -> str | None:
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            if expected_identity is not None and _file_identity(os.fstat(handle.fileno())) != expected_identity:
                return None
            return hashlib.sha256(handle.read()).hexdigest()
    except OSError:
        return None


def _describe_build(
    entry: dict[str, object], spec: EngineSpec, module: ModuleType | None, problem: str,
) -> None:
    # A loader can reject an imported module (stale sources or ABI). Keep its metadata
    # visible in doctor while preserving the loader's verdict and the audit schema.
    import_name = f"rapidtriage.native.{spec.module}" if spec.key in ("textdup", "collect", "mediascan") else spec.module
    candidate = module or sys.modules.get(import_name)
    path = getattr(candidate, "__file__", None)
    if candidate is not None:
        entry["version"] = _module_version(candidate)
        # EVTX uses its decoder version as its contract and NTFS uses its crate version.
        abi = getattr(candidate, "ABI_VERSION", None)
        if spec.key == "evtx":
            abi = _module_version(candidate, "evtx_decoder_version")
        elif spec.key == "ntfs":
            abi = entry["version"]
        entry["abi_version"] = abi
        entry["source_digest"] = getattr(candidate, "SOURCE_DIGEST", None) or None
        # WHY: A rebuild can replace the file after import. The captured digest identifies the bytes the loader inspected.
        entry["sha256"] = loaded_build_sha256(candidate)
    else:
        # Failed imports, including a binary tagged for a different Python interpreter.
        staged = sorted(p for p in NATIVE_DIR.glob(f"{spec.module}.*") if p.suffix in (".so", ".pyd"))
        if staged:
            path = str(staged[0])
            entry["sha256"] = _file_sha256(path)
    build_commit = getattr(candidate, "BUILD_COMMIT", None) or None
    entry.update(
        path=path, built=candidate is not None or path is not None, load_problem=problem,
        env_value=os.environ.get(spec.env_var), build_commit=build_commit,
    )


def engine_statuses(evtx_option: str | None = None, *, diagnostics: bool = False) -> list[dict[str, object]]:
    """One entry per engine: requested engine, the engine selected from it and the build (``active``;
    a run's audit calls it ``selected`` and adds the engine that ran, see ``run_tool_build_identity``),
    the loaded build (file, sha256, version, source digest), why Python runs and, for NTFS, where Rust runs.

    ``evtx_option``: the eventlog collector's ``evtx_engine`` option, which overrides
    ``RAPIDTRIAGE_EVTX_ENGINE`` for the run's EVTX rows (as :func:`requested_evtx_engine` does)."""
    statuses: list[dict[str, object]] = []
    checkout = checkout_commit(RUST_WORKSPACE.parent.parent) if diagnostics else None
    for spec in ENGINES:
        try:
            module, problem = load_engine(spec.key)
        except Exception as exc:
            if not diagnostics:
                raise
            # A broken third-party/legacy build can throw while exposing its version.
            module, problem = None, f"load-failed: {exc}"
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
                "sha256": loaded_build_sha256(module),
                "fallback_reason": reason,
                "note": spec.run_note if usable else "",
            }
        )
        if spec.key == "evtx":
            # WHY: The same rapidcore binary can decode EVTX but lack the bounded JSONL filter API.
            viewer_request, scanner, reason = viewer_scan_selection(for_filter=True)
            statuses[-1]["viewer_filter"] = {
                "requested": viewer_request, "selected": RUST if scanner is not None else PYTHON,
                "fallback_reason": reason,
            }
        if spec.key == "memscan":
            from .memscan import memscan_thread_settings

            statuses[-1]["threads"] = memscan_thread_settings(rust_selected=active == RUST)
        if diagnostics:
            _describe_build(statuses[-1], spec, module, problem)
    if diagnostics:
        from .indicator_kernel import worker_diagnostics

        worker = worker_diagnostics()
        worker["sha256"] = _file_sha256(worker["path"])
        statuses.append(worker)
        for entry in statuses:
            commit = entry["build_commit"]
            entry.update(
                checkout_source_digest=checkout_source_digest(str(entry["crate"])),
                checkout_commit=checkout, commit_matches=(commit == checkout) if commit and checkout else None,
            )
    return statuses
