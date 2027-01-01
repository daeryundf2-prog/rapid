"""Engine selection for the native E01 -> NTFS file extraction walk.

``extract_e01_native`` recovers files with one of two engines that produce the same tree and
the same stats:

- ``python``: ``_recover_priority_paths`` / ``_walk_ntfs_dir`` /
  ``_sweep_deleted_mft_records`` over dissect.ntfs, an optional AGPL-3.0 package (the
  ``native-e01-reference`` extra) kept as reference and fallback;
- ``rust``: the ``rapid_extract_native`` PyO3 extension built from
  ``engines/rust/crates/rapid-extract`` (``python scripts/build-native-accel.py --crate rapid-extract``). Python
  still opens the image (pyewf or a raw file) and selects the partition; the extension reads the
  media itself (its own EWF v1 reader with parallel chunk decoding, or the raw file), walks NTFS,
  and copies the files on worker threads, in one call. Reads it cannot serve go through the pyewf
  handle, and any copy that fails makes it redo the whole walk sequentially.

Select with ``RAPIDTRIAGE_E01_EXTRACT_ENGINE``; unset means ``auto`` (see
:mod:`rapidtriage.core.native_engines`): Rust when the extension loads, else Python with a warning
logged once and the output of ``python``. ``RAPIDTRIAGE_E01_EXTRACT_THREADS`` sets the
copy/decode threads (default: CPU count, at most 8, or ``1`` when the first segment sits on a
drive Windows reports as incurring a seek penalty, i.e. a hard disk; ``1`` copies during the walk) and
``RAPIDTRIAGE_E01_EXTRACT_READER=python`` keeps every media read on pyewf. Both engines produce identical output
(``tests/test_e01_extract_rust_parity.py``). When ``rust`` is requested but the extension is
missing or built for another contract, or the Rust engine fails on the image (``rust`` or ``auto``),
the Python engine runs instead and the fallback is recorded (``extract_engine`` in the result, a
Korean notice in the warnings).
The Rust engine never skips files for the output drive's free-space reserve
(``RAPIDTRIAGE_NATIVE_MIN_FREE_GB``): when the reserve would be reached it stops, and the Python
engine, whose ``ExtractSpaceGuard`` decides what is written, redoes the image. Without
dissect.ntfs a failure is raised as :class:`E01ExtractEngineError` instead, and a reached reserve
leaves the forensic sources that are recovered first (``e01_native.extraction``).
"""

from __future__ import annotations

import base64
import contextlib
import importlib
import logging
import os
import shutil
import sys
import zlib
from collections.abc import Callable, Mapping
from pathlib import Path
from types import MappingProxyType, ModuleType
from typing import Any

from .native_engines import (
    AUTO,
    ENGINE_CHOICES,
    capture_native_import,
    is_engine_failure,
    module_version,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
)
from .telemetry.schema import count_bucket, size_bucket

E01_EXTRACT_ENGINE_ENV = "RAPIDTRIAGE_E01_EXTRACT_ENGINE"
E01_EXTRACT_THREADS_ENV = "RAPIDTRIAGE_E01_EXTRACT_THREADS"
E01_EXTRACT_READER_ENV = "RAPIDTRIAGE_E01_EXTRACT_READER"
E01_EXTRACT_ENGINES = ENGINE_CHOICES
E01_EXTRACT_NATIVE_MODULE = "rapid_extract_native"
# Must equal ABI_VERSION in engines/rust/crates/rapid-extract/src/lib.rs.
E01_EXTRACT_NATIVE_ABI_VERSION = 9
# engines/rust/crates/rapid-extract version this package was checked against
# (tests/test_e01_extract_rust_parity.py). A build reporting another version is stale and refused:
# bump the crate version and this constant together.
E01_EXTRACT_NATIVE_VERSION = "0.1.0"
# Run-metadata field prefix (cf. native_mft_engine* of the rapid-ntfs bridge).
E01_EXTRACT_METADATA_PREFIX = "native_e01_extract_engine"
# ``engine`` of the recovered-root manifest when the Python engine (pyewf + dissect.ntfs) recovered the files.
E01_PYTHON_EXTRACT_ENGINE_LABEL = "pyewf+dissect.ntfs"
E01_RUST_EXTRACT_ENGINE_LABEL = "pyewf+rapid-extract(rust)"
E01_EXTRACT_BUILD_HINT = "python scripts/build-native-accel.py --crate rapid-extract"
# Error prefix of the extension when the free-space reserve would be reached (extract.rs).
E01_EXTRACT_SPACE_RESERVE_ERROR = "free-space-reserve"
NATIVE_DIR = Path(__file__).resolve().parents[1] / "native"
LOGGER = logging.getLogger(__name__)

# WHY: catalog.jsonl sits next to the extraction root (its parent), never inside the tree
# collectors walk, so it is never mistaken for recovered evidence.
E01_CATALOG_FILE_NAME = "catalog.jsonl"
# WHY: a run reads a file's digest up to the fingerprint limit (16 MiB, collection_index
# FINGERPRINT_HASH_LIMIT) for most files; past it the catalog pass reads just the head bytes, which
# skips most of the image read on a Windows volume whose bytes sit mostly in a few large files.
# A larger file a collector does hash (a size-duplicate, a video) is read on demand instead.
E01_CATALOG_HASH_LIMIT = 16 * 1024 * 1024

_extension: tuple[ModuleType | None, str] | None = None


class E01ExtractEngineError(RuntimeError):
    """The Rust engine failed on an image no other engine can redo; ``str(exc)`` is the Korean reason."""

    def __init__(self, message: str, *, reason: str) -> None:
        super().__init__(message)
        self.reason = reason

    @property
    def space_reserve_reached(self) -> bool:
        return self.reason.startswith(E01_EXTRACT_SPACE_RESERVE_ERROR)


def load_extract_extension() -> tuple[ModuleType | None, str]:
    """(module, problem): the staged extension when importable and contract-compatible."""
    global _extension
    if _extension is None:
        if str(NATIVE_DIR) not in sys.path:
            sys.path.insert(0, str(NATIVE_DIR))
        try:
            with capture_native_import(E01_EXTRACT_NATIVE_MODULE):
                module: ModuleType | None = importlib.import_module(E01_EXTRACT_NATIVE_MODULE)
            problem = ""
        except ImportError as exc:
            module, problem = None, f"import-failed: {exc}"
        if module is not None and getattr(module, "ABI_VERSION", None) != E01_EXTRACT_NATIVE_ABI_VERSION:
            problem = f"abi-mismatch: built {getattr(module, 'ABI_VERSION', None)}, expected {E01_EXTRACT_NATIVE_ABI_VERSION}"
            module = None
        if module is not None:
            version = module_version(module)
            if version != E01_EXTRACT_NATIVE_VERSION:
                problem = f"stale-build: built {version}, expected {E01_EXTRACT_NATIVE_VERSION}"
                module = None
        if module is not None:
            problem = stale_build_problem("rapid-extract", module)
            module = None if problem else module
        _extension = (module, problem)
    return _extension


def extract_engine_metadata(status: Mapping[str, Any]) -> dict[str, Any]:
    """``native_e01_extract_engine*`` run-metadata fields for an ``extract_engine`` status (empty when
    the Python engine ran as requested, whose output stays unchanged)."""
    if not status:
        return {}
    prefix = E01_EXTRACT_METADATA_PREFIX
    active = str(status.get("active") or "python")
    return {
        prefix: active,
        f"{prefix}_requested": str(status.get("requested") or "python"),
        f"{prefix}_version": E01_EXTRACT_NATIVE_VERSION if active == "rust" else None,
        f"{prefix}_fallback_reason": str(status.get("fallback_reason") or ""),
        f"{prefix}_notice_ko": str(status.get("notice_ko") or ""),
    }


def e01_extract_engine_status() -> dict[str, str]:
    """``requested`` / ``active`` engine and the Korean fallback notice (empty when none)."""
    requested = requested_engine(os.environ.get(E01_EXTRACT_ENGINE_ENV))
    if requested == "python":
        return {"requested": "python", "active": "python", "notice_ko": ""}
    if requested not in E01_EXTRACT_ENGINES:
        return _fallback(
            requested,
            f"알 수 없는 E01 추출 엔진 값({E01_EXTRACT_ENGINE_ENV}={requested!r})이어서 Python 엔진으로 처리했습니다"
            f"(사용 가능: {', '.join(E01_EXTRACT_ENGINES)}).",
            f"unknown-engine: {requested}",
        )
    module, problem = load_extract_extension()
    if module is None and requested == AUTO:
        warn_auto_fallback("E01 추출", problem)
        return {"requested": AUTO, "active": "python", "notice_ko": ""}
    if module is None:
        return _fallback(
            requested,
            f"Rust E01 추출 엔진({E01_EXTRACT_NATIVE_MODULE})을 사용할 수 없어 Python 엔진으로 처리했습니다"
            f"({problem}). `{E01_EXTRACT_BUILD_HINT}`로 빌드하십시오.",
            f"extension-unavailable: {problem}",
        )
    return {"requested": requested, "active": "rust", "notice_ko": ""}


def e01_extract_finished_props(recovered_root_manifest: Mapping[str, Any] | None, *, duration_ms: float) -> dict[str, object]:
    """``e01_extract_finished`` props (approved-p0.json event:e01.extract_finished) from an
    ``E01ExtractionResult.recovered_root_manifest``: engine/fallback facts the run already carries
    through ``extract_engine_metadata``, plus stats bucketed the same way every other count/size is.
    """
    manifest = recovered_root_manifest or {}
    # WHY: this event's schema only takes engine enum(python|rust); the extractor already names
    # what ran in its own "engine" label ("pyewf+rapid-extract(rust)" vs.
    # E01_PYTHON_EXTRACT_ENGINE_LABEL, set once where extraction finishes), so telemetry only
    # relabels that outcome and never re-derives "which engine ran" from a requested/selected field.
    engine_field = str(manifest.get("engine") or "")
    fallback_reason_raw = str(manifest.get(f"{E01_EXTRACT_METADATA_PREFIX}_fallback_reason") or "")
    fallback = bool(fallback_reason_raw)
    if not fallback:
        reason = "none"
    elif fallback_reason_raw.startswith("panic"):
        reason = "panic"
    elif fallback_reason_raw.startswith(("engine-error", "free-space-reserve")):
        reason = "engine_error"
    elif fallback_reason_raw.startswith(("extension-unavailable", "unknown-engine")):
        reason = "unsupported"
    else:
        reason = "other"
    stats = manifest.get("native_extraction_stats")
    stats = stats if isinstance(stats, Mapping) else {}
    files = stats.get("files", manifest.get("visited_file_count"))
    total_bytes = stats.get("bytes")
    errors = stats.get("errors")
    duration_minutes = duration_ms / 60000
    if duration_minutes < 10:
        duration_bucket = "<10m"
    elif duration_minutes < 30:
        duration_bucket = "10-30m"
    elif duration_minutes < 60:
        duration_bucket = "30-60m"
    else:
        duration_bucket = "60m+"
    return {
        "engine": "rust" if "rust" in engine_field else "python",
        "fallback": fallback,
        "fallback_reason": reason,
        "files_bucket": count_bucket(files if isinstance(files, int) else None),
        "bytes_bucket": size_bucket(total_bytes if isinstance(total_bytes, int) else None),
        "read_error_bucket": count_bucket(errors if isinstance(errors, int) else None),
        "duration_bucket": duration_bucket,
        "disk_space_skip": bool(stats.get("disk_space_skips") or 0),
    }


def incurs_seek_penalty(path: Path) -> bool:
    """Whether ``path``'s volume reports a seek penalty (a hard disk), per Windows'
    ``StorageDeviceSeekPenaltyProperty``; False off Windows or when the drive does not answer."""
    if os.name != "nt":
        return False
    import ctypes
    from ctypes import wintypes

    drive = os.path.splitdrive(os.path.abspath(path))[0]
    if len(drive) != 2 or drive[1] != ":":
        return False
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    no_access, share_read_write, open_existing = 0, 0x3, 3
    handle = kernel32.CreateFileW(f"\\\\.\\{drive}", no_access, share_read_write, None, open_existing, 0, None)
    if handle in (None, wintypes.HANDLE(-1).value):
        return False
    try:
        ioctl_storage_query_property, storage_device_seek_penalty_property, property_standard_query = (
            0x2D1400, 7, 0,
        )
        query = (ctypes.c_uint32 * 3)(storage_device_seek_penalty_property, property_standard_query, 0)
        version_size_seek_penalty = (ctypes.c_uint32 * 3)()
        returned = wintypes.DWORD()
        ok = kernel32.DeviceIoControl(
            wintypes.HANDLE(handle), ioctl_storage_query_property, query, ctypes.sizeof(query),
            version_size_seek_penalty, ctypes.sizeof(version_size_seek_penalty), ctypes.byref(returned), None,
        )
        return bool(ok) and returned.value >= 9 and bool(version_size_seek_penalty[2] & 0xFF)
    finally:
        kernel32.CloseHandle(wintypes.HANDLE(handle))


def e01_extract_threads(segments: list[Path] | None = None) -> int:
    raw = (os.environ.get(E01_EXTRACT_THREADS_ENV) or "").strip()
    if raw.isdigit() and int(raw) > 0:
        return int(raw)
    if segments and incurs_seek_penalty(segments[0]):
        # WHY: parallel copies make a hard disk seek between EWF segments' byte ranges; on a real
        # split image on an HDD 8 threads read about 2.6 MB/s while one finished in 39 minutes.
        return 1
    return max(1, min(os.cpu_count() or 1, 8))


def run_rust_extraction(
    status: dict[str, Any],
    *,
    handle: Any,
    segments: list[Path],
    byte_offset: int,
    size: int,
    extract_dir: Path,
    stats: dict[str, int],
    collisions: list[dict[str, object]],
    uninitialized: list[dict[str, object]],
    include_deleted: bool,
    priority_paths: tuple[str, ...],
    on_progress: Callable[[Mapping[str, int]], None] | None,
    free_at_start: int = -1,
    min_free_bytes: int = 0,
    free_space_probe: Callable[[], int] | None = None,
    reference_engine: bool = True,
) -> bool:
    """Run the Rust walk into ``stats``, ``collisions`` (``output_name_collisions``) and
    ``uninitialized`` (``uninitialized_tails``); False (``status`` switched to the Python fallback,
    any files it wrote removed, the three untouched) when the extension fails on this image. Without a
    ``reference_engine`` to redo the image that failure is an ``E01ExtractEngineError``, and a read refused
    for its size (corrupt metadata) costs its record only (``stats["refused_reads"]``)."""
    module, _problem = load_extract_extension()
    if module is None:
        return False
    before = _tree_paths(extract_dir) if extract_dir.is_dir() else None

    def notify(view: Mapping[str, int]) -> None:
        # As ``_notify_progress``: progress is advisory, so an observer that raises must not
        # abort the run (here: make the Rust engine fail over to Python).
        if on_progress is not None:
            with contextlib.suppress(Exception):
                on_progress(MappingProxyType(dict(view)))

    def progress(snapshot: Mapping[str, int]) -> None:
        notify({**stats, **snapshot})

    try:
        result = module.extract_tree(
            handle,
            byte_offset,
            size,
            str(extract_dir),
            int(stats["file_limit"]),
            include_deleted,
            list(priority_paths),
            progress,
            segments=[str(path) for path in segments],
            media_size=int(handle.get_media_size()),
            threads=e01_extract_threads(segments),
            reader="python" if (os.environ.get(E01_EXTRACT_READER_ENV) or "").strip().lower() == "python" else "auto",
            free_at_start=int(free_at_start),
            min_free_bytes=int(min_free_bytes),
            free_space=free_space_probe,
            count_refused_reads=not reference_engine,
        )
    except BaseException as exc:  # the Rust engine reports every failure as one exception
        if not is_engine_failure(exc):
            raise  # KeyboardInterrupt / SystemExit are not engine failures
        _discard_new_entries(extract_dir, before)
        space_reached = str(exc).startswith(E01_EXTRACT_SPACE_RESERVE_ERROR)
        if not reference_engine:
            raise E01ExtractEngineError(
                f"출력 드라이브 여유 공간이 예약치에 가까워 E01 추출을 멈췄습니다({exc}). "
                "공간을 비우거나 다른 출력 드라이브를 고른 뒤 다시 실행하십시오."
                if space_reached
                else f"Rust E01 추출 엔진이 이 이미지에서 실패했고 대신 처리할 엔진이 없습니다({exc}). "
                "이미지를 신뢰할 수 있는 도구로 마운트하거나 내보내 그 폴더를 처리하거나, Sleuth Kit을 설치해 다시 실행하십시오.",
                reason=str(exc),
            ) from exc
        if space_reached:
            reason = str(exc)
            notice = (
                "출력 드라이브 여유 공간이 예약치에 가까워 Rust E01 추출 엔진 대신 Python 엔진으로 처리했습니다"
                f"(여유 공간 보호는 Python 엔진이 맡습니다: {exc})."
            )
        else:
            panicked = not isinstance(exc, Exception) or "panicked" in str(exc)
            reason = f"{'panic' if panicked else 'engine-error'}: {type(exc).__name__}: {exc}"
            notice = f"Rust E01 추출 엔진이 이 이미지에서 실패해 Python 엔진으로 다시 처리했습니다({exc})."
        status.update(_fallback(str(status.get("requested") or "rust"), notice, reason))
        return False
    stats.update({key: int(value) for key, value in dict(result["stats"]).items()})
    collisions.extend(dict(entry) for entry in result["output_name_collisions"])
    uninitialized.extend(dict(entry) for entry in result["uninitialized_tails"])
    status["media_reader"] = str(result["media_reader"])
    status["python_reads"] = int(result["python_reads"])
    status["rerun_reason"] = result["rerun_reason"]
    status["walk_seconds"] = round(float(result["walk_seconds"]), 3)
    status["copy_seconds"] = round(float(result["copy_seconds"]), 3)
    notify(stats)
    return True


def _tree_paths(root: Path) -> set[str]:
    """Every path under ``root`` (symlinks not followed)."""
    return {os.path.join(top, name) for top, dirs, files in os.walk(root) for name in (*dirs, *files)}


def _discard_new_entries(extract_dir: Path, before: set[str] | None) -> None:
    """Remove what the failed Rust run wrote, at any depth: a rerun into an extraction folder
    that already holds directories (an interrupted run) must not keep files the Python engine
    that redoes the image would not write."""
    if not extract_dir.exists():
        return
    if before is None:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return
    for top, dirs, files in os.walk(extract_dir):
        for name in files:
            path = os.path.join(top, name)
            if path not in before:
                Path(path).unlink(missing_ok=True)
        kept = []
        for name in dirs:
            path = os.path.join(top, name)
            if path in before:
                kept.append(name)
            elif os.path.islink(path):
                Path(path).unlink(missing_ok=True)
            else:
                shutil.rmtree(path, ignore_errors=True)
        dirs[:] = kept


def _fallback(requested: str, notice: str, reason: str) -> dict[str, str]:
    LOGGER.warning(notice)
    return {"requested": requested, "active": "python", "notice_ko": notice, "fallback_reason": reason}


def catalog_head(row: Mapping[str, Any]) -> bytes:
    """The first bytes of a file as its catalog row keeps them."""
    return zlib.decompress(base64.b64decode(row["head_z"])) if row.get("head_z") else b""


def run_e01_catalog(
    *,
    segments: list[Path],
    byte_offset: int,
    size: int,
    out_path: Path,
    include_deleted: bool = False,
    on_progress: Callable[[int, int], None] | None = None,
    mft_path: Path | None = None,
    priority_paths: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Write the Rust physical-order catalog pass (``rapid_extract_native.catalog``) of a volume to ``out_path``.

    ``on_progress`` is told the files and bytes read so far. Never raises on a failed pass: it returns
    ``{"written": False, "reason": ...}`` (any partial ``out_path`` is removed) and the caller copies the
    files instead; otherwise ``{"written": True, "files", "bytes", "errors", "seconds"}`` with the ``folders`` of the
    tree, the ``report`` of the walk and, for the ``$MFT`` copy at ``mft_path``, its ``mft_bytes``.
    """
    module, problem = load_extract_extension()
    if module is None:
        return {"written": False, "reason": f"extension-unavailable: {problem}"}
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if mft_path is not None:
            mft_path.parent.mkdir(parents=True, exist_ok=True)
        stats = module.catalog(
            segments=[str(path) for path in segments],
            partition_offset=int(byte_offset),
            partition_size=int(size),
            out_path=str(out_path),
            threads=e01_extract_threads(),
            include_deleted=include_deleted,
            hash_limit=E01_CATALOG_HASH_LIMIT,
            progress=on_progress,
            mft_path=None if mft_path is None else str(mft_path),
            priority_paths=list(priority_paths),
        )
    except BaseException as exc:  # WHY: the Rust catalog pass reports every failure, including a panic, as one exception over the JSONL write
        if not is_engine_failure(exc):
            raise  # WHY: KeyboardInterrupt / SystemExit must not be recorded as a catalog JSONL write failure
        with contextlib.suppress(OSError):
            out_path.unlink(missing_ok=True)
        reason = f"{'panic' if not isinstance(exc, Exception) else 'engine-error'}: {type(exc).__name__}: {exc}"
        LOGGER.warning("E01 catalog pass failed; collection_index will read files directly (%s).", reason)
        return {"written": False, "reason": reason}
    return {
        "written": True,
        "files": int(stats["files"]),
        "bytes": int(stats["bytes"]),
        "errors": int(stats["errors"]),
        "seconds": round(float(stats["seconds"]), 3),
        **{key: stats[key] for key in ("folders", "report", "mft_bytes", "metadata_not_gathered")},
    }
