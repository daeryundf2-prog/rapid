"""Native extraction of one NTFS partition from an EWF segment set."""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

from ..e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    SELECTIVE_EXTRACT_SKIP_EXTENSIONS,
    e01_extract_engine_status,
    e01_selective_enabled,
    run_e01_catalog,
    run_rust_extraction,
)
from ..e01_lazy import (
    lazy_materialization_choice,
    prepare_catalog_tree,
    project_catalog_tree,
)
from .limits import (
    ExtractSpaceGuard,
    native_extract_file_limit,
    native_extract_file_limit_override,
    native_min_free_bytes,
)
from .media import NTFS, EwfSectorReader, open_ewf_segments
from .ntfs_walk import (
    PRIORITY_RECOVERY_PATHS,
    ExtractProgress,
    _dump_ntfs_system_record,
    _mft_record_count,
    _recover_priority_paths,
    _restore_record_times,
    _sweep_deleted_mft_records,
    _walk_ntfs_dir,
)
from .output_names import _OutputNames
from .partitions import native_partition_table, select_native_partition

NATIVE_MOUNT_STRATEGY = "python-native-ewf"


def extract_e01_native(
    source_path: Path,
    segments: list[Path],
    extract_dir: Path,
    *,
    partition_start_sector: int | None = None,
    include_deleted: bool = True,
    system_dir: Path | None = None,
    on_progress: ExtractProgress | None = None,
) -> dict[str, Any]:
    """Open an EWF segment set, select a partition, and recover files via NTFS.

    Returns a result payload with partition table, selection, and extraction
    statistics; the caller is responsible for checkpoint provenance.
    """
    handle = open_ewf_segments(segments)
    try:
        partitions, sector_size = native_partition_table(handle)
        start_sector = select_native_partition(partitions, preferred_start_sector=partition_start_sector)
        if start_sector is None:
            raise ValueError("no supported filesystem partition found in the native partition table")
        selected = next(p for p in partitions if int(p.get("start_sector") or -1) == start_sector)
        byte_offset = int(selected.get("byte_offset") or start_sector * sector_size)
        partition_size = int(selected.get("size_bytes") or 0)
        reader = EwfSectorReader(handle, base=byte_offset, size=partition_size)
        reader.seek(0)
        boot = reader.read(512) or b""
        oem = boot[3:11]
        if oem != b"NTFS    ":
            readable = oem.decode("ascii", "replace").strip() or "unknown"
            raise ValueError(
                f"native E01 extraction supports NTFS only; partition at sector {start_sector} "
                f"reports filesystem signature '{readable}' ({selected.get('description') or 'untyped'}). "
                "Mount or export the image with a trusted tool, then select the resulting folder."
            )
        fs = NTFS(reader)
        mft_records = _mft_record_count(fs)
        guard = ExtractSpaceGuard(extract_dir, native_min_free_bytes())
        stats: dict[str, int] = {
            "files": 0,
            "bytes": 0,
            "errors": 0,
            "depth_skips": 0,
            "truncated": 0,
            "deleted_files": 0,
            "deleted_read_errors": 0,
            "alias_skips": 0,
            "name_collision_renames": 0,
            "name_collisions_unresolved": 0,
            "disk_space_skips": 0,
            "time_restore_skips": 0,
            # WHY: the Python engine has no skip-extension path (RAPIDTRIAGE_E01_SELECTIVE only
            # saves NTFS tree space through the Rust engine); both report these keys so
            # tests/test_e01_extract_rust_parity.py compares identical stats shapes.
            "skipped_files": 0,
            "skipped_bytes": 0,
            "file_limit": native_extract_file_limit(mft_records),
            "file_limit_from_env": int(native_extract_file_limit_override() is not None),
            "mft_record_count": mft_records,
            "min_free_bytes": guard.reserve,
            "free_bytes_at_start": guard.free_at_start,
        }
        extract_engine = e01_extract_engine_status()
        collisions: list[dict[str, object]] = []
        lazy, lazy_reason = lazy_materialization_choice(extract_dir)
        materialization: dict[str, object] = {"mode": "full", "reason": lazy_reason}
        if lazy:
            # WHY: the image is read once (the Rust catalog pass hashes every file and keeps its head
            # bytes) and the tree lists exactly the files a full extraction writes; a file's evidence
            # bytes are read from the image only when a collector opens it.
            prepared = prepare_catalog_tree(
                extract_dir,
                segments=segments,
                byte_offset=byte_offset,
                partition_size=partition_size,
                include_deleted=include_deleted,
            )
            catalog = run_e01_catalog(
                segments=segments,
                byte_offset=byte_offset,
                size=partition_size,
                out_path=extract_dir.parent / E01_CATALOG_FILE_NAME,
                include_deleted=include_deleted,
            )
            if catalog["written"]:
                planned = project_catalog_tree(
                    prepared,
                    extract_dir.parent / E01_CATALOG_FILE_NAME,
                    mft_path=system_dir / "MFT.bin" if system_dir is not None else None,
                )
                stats.update(
                    files=int(planned["files"]),
                    bytes=int(planned["bytes"]),
                    deleted_files=int(planned["deleted_files"]),
                    errors=stats["errors"] + int(catalog["errors"]),
                )
                materialization = {**planned, "reason": lazy_reason, "catalog": catalog}
            else:
                prepared.abandon()
                lazy = False
                materialization = {"mode": "full", "reason": f"catalog unavailable: {catalog['reason']}"}
        if not lazy and not (
            extract_engine["active"] == "rust"
            and run_rust_extraction(
                extract_engine,
                handle=handle,
                segments=segments,
                byte_offset=byte_offset,
                size=partition_size,
                extract_dir=extract_dir,
                stats=stats,
                collisions=collisions,
                include_deleted=include_deleted,
                priority_paths=PRIORITY_RECOVERY_PATHS,
                on_progress=on_progress,
                free_at_start=guard.free_at_start,
                min_free_bytes=guard.reserve,
                free_space_probe=guard._probe,
                # WHY: only the Rust walk can skip an extension (extract.rs Walker.dump); the
                # Python fallback below has no such path and always extracts every NTFS file, so
                # RAPIDTRIAGE_E01_SELECTIVE saves output-tree space only when the Rust engine ran.
                skip_extensions=SELECTIVE_EXTRACT_SKIP_EXTENSIONS if e01_selective_enabled() else frozenset(),
            )
        ):
            root = fs.mft.get(5)
            done: set[int] = set()
            names = _OutputNames(extract_dir, stats, reserve_deleted_dir=include_deleted)
            _recover_priority_paths(root, names.root, stats, done=done, on_progress=on_progress, guard=guard)
            _walk_ntfs_dir(
                root, names.root, stats, limit=stats["file_limit"], on_progress=on_progress, done=done, guard=guard
            )
            if include_deleted:
                _sweep_deleted_mft_records(
                    fs, names.deleted_dir, stats, limit=stats["file_limit"], on_progress=on_progress, guard=guard
                )
            collisions = names.report
        system_artifacts: dict[str, str] = {}
        if system_dir is not None:
            # Dump $MFT (record 0) outside the recovered tree so reference-diff
            # tooling can compare the native view with ils/fls -rp output.
            try:
                mft_rec = fs.mft.get(0)
                mft_path = system_dir / "MFT.bin"
                if materialization.get("mft_bytes") is not None:
                    # WHY: the on-demand plan already wrote the $MFT stream through the Rust EWF reader.
                    _restore_record_times(mft_rec, mft_path, stats)
                else:
                    _dump_ntfs_system_record(mft_rec, mft_path, stats)
                system_artifacts["mft"] = str(mft_path)
            except Exception:
                stats["errors"] += 1
        # Recorded when the Rust engine ran or a requested/attempted one could not (auto without a
        # build runs Python as requested and leaves the result unchanged).
        engine_ran_or_fell_back = not lazy and (extract_engine["active"] == "rust" or bool(extract_engine.get("notice_ko")))
        engine_fields = {"extract_engine": extract_engine} if engine_ran_or_fell_back else {}
        return {
            **engine_fields,
            "media_size_bytes": int(handle.get_media_size()),
            "sector_size_bytes": sector_size,
            "partition_table": partitions,
            "selected_partition": selected,
            "selected_start_sector": start_sector,
            "stats": stats,
            # Records written under another name than their own (or not at all) because the name
            # was taken: source path and MFT identity per entry (first 1,000; stats count all).
            "output_name_collisions": collisions,
            "system_artifacts": system_artifacts,
            "materialization": materialization,
            "volume_name": getattr(fs, "volume_name", "") or "",
            "serial": getattr(fs, "serial", None),
        }
    finally:
        with contextlib.suppress(Exception):
            handle.close()
