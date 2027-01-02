"""Native extraction of one NTFS, FAT, exFAT or UDF volume from an EWF segment set or a raw image."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

from ..e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    E01ExtractEngineError,
    e01_extract_engine_status,
    run_e01_catalog,
    run_rust_extraction,
)
from ..e01_lazy import (
    SameNameError,
    lazy_materialization_choice,
    project_catalog_tree,
)
from ..ewf_chunks import merged_ranges, sector_total
from ..extraction_failures.deleted_listing import deleted_log_path
from ..extraction_failures.existing_listing import existing_log_path
from ..failures import ENCRYPTED_VOLUME, UNSUPPORTED_FILESYSTEM, image_error
from .damaged_files import (
    DamagedContent,
    container_damage_report,
    files_with_data_on,
    lost_cause,
)
from .fat_extraction import (
    DISC_FILESYSTEMS,
    WALKED_FILESYSTEMS,
    extract_fat_partition,
    open_fat_volume,
)
from .fat_volume import UNREAD_LISTS, UNREADABLE
from .limits import (
    ExtractSpaceGuard,
    native_extract_file_limit,
    native_extract_file_limit_override,
    native_min_free_bytes,
)
from .media import (
    NTFS,
    DamagedImageError,
    EwfSectorReader,
    NativeImageError,
    RawMediaHandle,
    ewf_sector_size,
    open_ewf_segments,
    reference_engine_problem,
    require_ntfs_engine,
    require_present,
)
from .ntfs_existing import extract_usn_journal, write_ntfs_file_logs
from .ntfs_named_streams import recover_named_streams
from .ntfs_streams import NtfsMetadataStreams
from .ntfs_volume_facts import NtfsVolumeFacts
from .ntfs_walk import (
    PRIORITY_RECOVERY_PATHS,
    ExtractProgress,
    _limit_mft_to_valid_data,
    _notify_progress,
    _recover_priority_paths,
    _sweep_deleted_mft_records,
    _walk_ntfs_dir,
)
from .output_names import _OutputNames
from .partitions import (
    encrypted_volume,
    encryption_note,
    identify_partition_filesystems,
    native_partition_table,
    partition_at,
    select_native_partition,
)
from .vss_volume import write_vss_volume_copy

NATIVE_MOUNT_STRATEGY = "python-native-ewf"
FAT_READER_TOOL = "rapid-fat(python)"
DISC_READER_TOOL = "rapid-disc(python)"
_READ_ERROR_ROWS = 1000
FIRST_USER_RECORD = 24
"""NTFS keeps the MFT records before it for its own files."""


def _new_extract_stats(mft_records: int, guard: ExtractSpaceGuard) -> dict[str, int]:
    return {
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
        "short_files": 0,
        "uninitialized_tail_files": 0,
        "refused_reads": 0,
        "file_limit": native_extract_file_limit(mft_records),
        "file_limit_from_env": int(native_extract_file_limit_override() is not None),
        "mft_record_count": mft_records,
        "min_free_bytes": guard.reserve,
        "free_bytes_at_start": guard.free_at_start,
    }


def _plan_on_demand_tree(
    extract_dir: Path,
    stats: dict[str, int],
    reason: str,
    *,
    segments: list[Path],
    byte_offset: int,
    partition_size: int,
    include_deleted: bool,
    mft_path: Path | None,
    collisions: list[dict[str, object]],
    uninitialized: list[dict[str, object]],
    on_progress: ExtractProgress | None,
) -> dict[str, object]:
    """Serve ``extract_dir`` from the image; the materialization record has ``catalog`` only when it is
    served, and otherwise says why the caller must copy every file."""
    # WHY: the image is read once (the Rust catalog pass hashes every file and keeps its head
    # bytes) and the tree lists exactly the files a full extraction writes; a file's evidence
    # bytes are read from the image only when a collector opens it.
    catalog_path = extract_dir.parent / E01_CATALOG_FILE_NAME
    catalog = run_e01_catalog(
        segments=segments,
        byte_offset=byte_offset,
        size=partition_size,
        out_path=catalog_path,
        include_deleted=include_deleted,
        on_progress=lambda files, read: _notify_progress(on_progress, {**stats, "files": files, "bytes": read}),
        mft_path=mft_path,
        priority_paths=PRIORITY_RECOVERY_PATHS,
    )
    if not catalog["written"]:
        return {"mode": "full", "reason": f"이미지의 파일 목록을 만들지 못함: {catalog['reason']}"}
    if catalog["failed_reads"]:
        # WHY: evidence: a copy of a damaged file keeps what can be read, has zeros for the rest and names the damage.
        catalog_path.unlink()
        return {"mode": "full", "reason": "이미지에 읽지 못하는 부분이 있어, 읽은 만큼이라도 남기려고 파일을 꺼냄"}
    try:
        planned = project_catalog_tree(
            extract_dir, catalog_path, catalog,
            segments=segments, byte_offset=byte_offset, partition_size=partition_size, mft_path=mft_path,
        )
    except SameNameError:
        return {"mode": "full", "reason": "결과 드라이브가 이미지 안의 두 파일을 같은 이름으로 봄"}
    report: dict[str, Any] = planned.pop("report")  # type: ignore[assignment]
    stats.update((name, count) for name, count in report["stats"].items() if name != "file_limit")
    collisions.extend(report["output_name_collisions"])
    uninitialized.extend(report["uninitialized_tails"])
    _notify_progress(on_progress, stats)
    passed = {key: catalog[key] for key in ("written", "files", "bytes", "errors", "failed_reads", "seconds", "metadata_not_gathered")}
    return {**planned, "reason": reason, "catalog": passed}


def _extract_with_python_walk(
    fs: Any,
    extract_dir: Path,
    stats: dict[str, int],
    *,
    include_deleted: bool,
    on_progress: ExtractProgress | None,
    guard: ExtractSpaceGuard,
    mft_size: int,
) -> _OutputNames:
    """Copy the volume with dissect.ntfs; returns the output names with their reports."""
    _limit_mft_to_valid_data(fs, mft_size)
    root = fs.mft.get(5)
    done: set[int] = set()
    names = _OutputNames(extract_dir, stats, reserve_deleted_dir=include_deleted)
    _recover_priority_paths(root, names.root, stats, done=done, on_progress=on_progress, guard=guard)
    _walk_ntfs_dir(root, names.root, stats, limit=stats["file_limit"], on_progress=on_progress, done=done, guard=guard)
    if include_deleted:
        _sweep_deleted_mft_records(
            fs, names.deleted_dir, stats, limit=stats["file_limit"], on_progress=on_progress, guard=guard
        )
    return names


def _run_rust_engine(
    status: dict[str, Any],
    stats: dict[str, int],
    *,
    on_progress: ExtractProgress | None,
    **options: Any,
) -> bool:
    """The Rust walk; False when the dissect.ntfs reference engine must redo the image.

    Without that engine a failure raises, except when the output drive reached its free-space
    reserve: the forensic sources recovered first (``PRIORITY_RECOVERY_PATHS``) are then written
    alone and every other file is counted in ``disk_space_skips``."""
    if not reference_engine_problem():
        return run_rust_extraction(status, stats=stats, on_progress=on_progress, **options)
    try:
        return run_rust_extraction(status, stats=stats, on_progress=on_progress, reference_engine=False, **options)
    except E01ExtractEngineError as exc:
        if not exc.space_reserve_reached:
            raise
        reason = exc.reason
    file_limit, stats["file_limit"] = stats["file_limit"], 0
    run_rust_extraction(status, stats=stats, on_progress=None, reference_engine=False, **options)
    stats.update(file_limit=file_limit, truncated=0, disk_space_skips=stats["truncated"])
    status["fallback_reason"] = reason
    status["notice_ko"] = (
        f"출력 드라이브 여유 공간이 예약치에 가까워 레지스트리, 이벤트 로그, Prefetch 등 우선 자료만 추출했습니다({reason}). "
        f"나머지 {stats['disk_space_skips']:,}개 항목은 추출하지 않았습니다. 공간을 비우거나 다른 출력 드라이브를 골라 다시 실행하십시오."
    )
    _notify_progress(on_progress, stats)
    return True


def _dump_mft(volume: NtfsVolumeFacts, mft_path: Path, stats: dict[str, int], guard: ExtractSpaceGuard, *, written_bytes: int | None) -> bool:
    """Write the ``$MFT`` stream, unless ``written_bytes`` of it are there, with its record's times to ``mft_path``; an incomplete one counts as
    an error."""
    if written_bytes is None and not guard.has_room(volume.mft_size, replacing=mft_path):
        # WHY: evidence: a copy that cannot be whole must not take the last space from the files and the analysis.
        stats["mft_without_room_bytes"] = volume.mft_size
        return False
    try:
        if not (volume.dump_mft(mft_path) if written_bytes is None else written_bytes == volume.mft_size):
            stats["errors"] += 1
    except Exception:
        stats["errors"] += 1
        return False
    if not volume.restore_mft_times(mft_path):
        stats["time_restore_skips"] += 1
    return True


def _log_files(
    volume: NtfsMetadataStreams,
    mft_path: Path,
    extract_dir: Path,
    system_artifacts: dict[str, str],
    collisions: list[dict[str, object]],
    guard: ExtractSpaceGuard,
    *,
    include_deleted: bool,
    walked: _OutputNames | None,
) -> dict[str, dict[str, object]]:
    """Record what the existing and the deleted files are and copy the change journal; a volume too damaged for
    it keeps its extracted files."""
    try:
        existing, deleted, journal = write_ntfs_file_logs(
            volume, mft_path, extract_dir, collisions, include_deleted=include_deleted, walked=walked
        )
    except (NativeImageError, OSError, ValueError) as exc:
        error: dict[str, object] = {"error": str(exc)}
        return {"existing_files": error, "deleted_files": error if include_deleted else {}, "usn_journal": {}}
    system_artifacts["existing_files"] = str(existing_log_path(extract_dir.parent))
    if include_deleted:
        system_artifacts["deleted_files"] = str(deleted_log_path(extract_dir.parent))
    copied = extract_usn_journal(volume, journal, extract_dir, guard)
    if "path" in copied:
        system_artifacts["usn_journal"] = str(copied["path"])
    return {"existing_files": existing, "deleted_files": deleted, "usn_journal": copied}


def _unsupported_filesystem(selected: Mapping[str, Any], boot: bytes, partitions: list[dict[str, object]]) -> NativeImageError:
    signature = boot[3:11].decode("ascii", "replace").strip("\x00 ") or "unknown"
    readable = [
        f"{row['start_sector']}({row['filesystem_guess']})" for row in partitions if row.get("filesystem_verified")
    ]
    others = f" 이 이미지에서 읽을 수 있는 다른 파티션의 시작 섹터: {', '.join(readable)}." if readable else ""
    if encrypted := encrypted_volume(boot):
        return image_error(NativeImageError(f"{encryption_note(selected.get('start_sector'), encrypted)}{others}"), ENCRYPTED_VOLUME)
    text = (
        f"unsupported filesystem: 시작 섹터 {selected.get('start_sector')}의 파티션({selected.get('description') or '형식 표시 없음'}, "
        f"서명 {signature!r})은 내장 판독기가 읽는 형식(NTFS, FAT12/16/32, exFAT, UDF, ISO 9660)이 아닙니다. "
        f"신뢰할 수 있는 도구로 마운트하거나 내보낸 폴더를 처리하세요.{others}"
    )
    return image_error(NativeImageError(text), UNSUPPORTED_FILESYSTEM)


def _starts_with_zeros(handle: Any, offset: int) -> bool:
    """Whether a file system is there whose first sector is empty by its format: ext2 to ext4 and Btrfs."""
    for at, magic in ((1080, b"\x53\xef"), (65_600, b"_BHRfS_M")):
        handle.seek(offset + at)
        if handle.read(len(magic)) == magic:
            return True
    return False


def check_start(handle: Any, sector_size: int, start_sector: int | None, offset: int = 0) -> None:
    """Raise when the image does not hold the bytes that say what is on it; ``offset``: of the partition at ``start_sector``."""
    length = sector_size
    place_ko = (
        f"파티션의 부트 섹터(시작 섹터 {start_sector})" if start_sector else "이미지의 첫 섹터(파티션 표나 부트 섹터)"
    )
    handle.seek(offset)
    data = handle.read(length)
    if any(data):
        return
    cause = lost_cause(handle, offset, length)
    if not cause and _starts_with_zeros(handle, offset):
        return
    why = {
        "chunk-checksum": "이미지의 그 자리가 손상되어 읽지 못했습니다",
        "acquisition-error": "이미지를 만들 때 원본에서 그 자리를 읽지 못했습니다",
    }.get(cause, "그 자리가 0으로만 채워져 있습니다. 지워졌거나 손상되었을 수 있습니다")
    raise DamagedImageError(f"{place_ko}를 확인할 수 없습니다. {why}.")


def _damage_fields(
    handle: Any, volume: NtfsMetadataStreams | None, byte_offset: int, byte_size: int, content: DamagedContent | None = None
) -> dict[str, object]:
    """``container_damage`` of an EWF image, read after every copy so that it covers each chunk read; nothing for a raw one."""
    if not hasattr(handle, "damage"):
        return {}
    report = container_damage_report(handle, volume, byte_offset=byte_offset, sector_size=ewf_sector_size(handle), content=content, byte_size=byte_size)
    return {"container_damage": report}


def _read_error_fields(handle: Any, lost: Callable[[list[tuple[int, int]]], tuple[int, int] | None]) -> dict[str, object]:
    """``image_read_errors``: the parts of the image that could not be read and what they cost; nothing when there are none.

    ``lost``: how many files and how many lists of files (folders, tables) lie on them, None when that cannot be told."""
    require_present(handle)
    failures = getattr(handle, "failures", None)
    unread = merged_ranges(failures.ranges) if failures is not None else []
    if not unread:
        return {}
    files, lists = lost(unread) or (None, None)
    return {
        "image_read_errors": {
            "count": len(unread),
            "byte_count": sector_total(unread),
            "byte_count_is_at_most": failures.at_most,
            "ranges": [{"offset": offset, "length": length} for offset, length in unread[:_READ_ERROR_ROWS]],
            "lost_file_count": files,
            "lost_list_count": lists,
        }
    }


def _lost_of_ntfs(volume: NtfsMetadataStreams, byte_offset: int, unread: list[tuple[int, int]]) -> tuple[int, int] | None:
    try:
        rows, total = files_with_data_on(volume, [(offset - byte_offset, length) for offset, length in unread])
    except (NativeImageError, OSError, ValueError):
        # WHY: evidence: the list of files itself lies on the unreadable part, so what it costs cannot be counted.
        return None
    if total > len(rows):
        return None
    files = {row["mft_segment"] for row in rows if str(row["stream"]).startswith("$DATA") and int(str(row["mft_segment"])) >= FIRST_USER_RECORD}
    lists = [row for row in rows if not str(row["stream"]).startswith("$DATA") or row["mft_segment"] == 0]
    return len(files), len(lists)


def extract_e01_native(
    source_path: Path,
    segments: list[Path],
    extract_dir: Path,
    *,
    partition_start_sector: int | None = None,
    include_deleted: bool = True,
    system_dir: Path | None = None,
    on_progress: ExtractProgress | None = None,
    raw: bool = False,
    converted: bool = False,
) -> dict[str, Any]:
    """Open an EWF segment set (``raw``: a raw image's parts), select a partition, and recover its files.

    ``converted``: the raw image was made from another one and is no evidence of its own, so its files are copied out.
    Returns a result payload with partition table, selection, and extraction
    statistics; the caller is responsible for checkpoint provenance.
    """
    handle = RawMediaHandle(*segments) if raw else open_ewf_segments(segments)
    try:
        partitions, sector_size = native_partition_table(handle)
        identify_partition_filesystems(handle, partitions)
        start_sector = select_native_partition(partitions, preferred_start_sector=partition_start_sector)
        selected = None if start_sector is None else partition_at(partitions, start_sector)
        if start_sector is None or selected is None:
            check_start(handle, sector_size, None)
            raise ValueError("no supported filesystem partition found in the native partition table")
        byte_offset = int(selected.get("byte_offset") or start_sector * sector_size)
        partition_size = int(selected.get("size_bytes") or 0)
        image_facts = {
            "media_size_bytes": int(handle.get_media_size()),
            "sector_size_bytes": sector_size,
            "partition_table": partitions,
            "selected_partition": selected,
            "selected_start_sector": start_sector,
        }
        guard = ExtractSpaceGuard(extract_dir, native_min_free_bytes())
        filesystem = selected.get("filesystem_guess")
        if filesystem in WALKED_FILESYSTEMS:
            stats = _new_extract_stats(0, guard)
            damaged = (
                DamagedContent(handle, byte_offset=byte_offset, sector_size=ewf_sector_size(handle)) if hasattr(handle, "damage") else None
            )
            extracted = extract_fat_partition(
                open_fat_volume(handle, byte_offset, partition_size, str(filesystem)),
                extract_dir,
                stats,
                guard=guard,
                include_deleted=include_deleted,
                on_progress=on_progress,
                system_dir=system_dir,
                damaged=damaged,
            )
            return {
                **image_facts,
                **_read_error_fields(handle, lambda _unread: (stats[UNREADABLE] - stats[UNREAD_LISTS], stats[UNREAD_LISTS])),
                **_damage_fields(handle, None, byte_offset, partition_size, damaged),
                "stats": stats,
                "materialization": {"mode": "full", "reason": "FAT, exFAT, UDF 볼륨은 이미지에서 바로 읽지 못함"},
                "reader_tool": DISC_READER_TOOL if filesystem in DISC_FILESYSTEMS else FAT_READER_TOOL,
                **extracted,
            }
        # WHY: format: a damaged partition table can state more than the image has.
        held_size = min(partition_size, max(int(handle.get_media_size()) - byte_offset, 0))
        reader = EwfSectorReader(handle, base=byte_offset, size=held_size)
        if filesystem != "ntfs":
            check_start(handle, sector_size, start_sector, byte_offset)
            raise _unsupported_filesystem(selected, reader.read(512), partitions)
        require_ntfs_engine()
        try:
            volume = NtfsMetadataStreams(reader)
        except NativeImageError as exc:
            raise DamagedImageError(f"시작 섹터 {start_sector}의 NTFS 파티션에서 {exc}. 그 자리가 손상되었습니다.") from exc
        stats = _new_extract_stats(volume.mft_record_count, guard)
        if volume.mft_records_not_there:
            stats["mft_records_not_there"] = volume.mft_records_not_there
        extract_engine = e01_extract_engine_status()
        collisions: list[dict[str, object]] = []
        uninitialized: list[dict[str, object]] = []
        if converted:
            lazy, lazy_reason = False, "다른 형식에서 바꾼 이미지는 바로 읽지 못함"
        elif raw and len(segments) > 1:
            lazy, lazy_reason = False, "나뉜 raw 이미지는 바로 읽지 못함"
        else:
            lazy, lazy_reason = lazy_materialization_choice(extract_dir)
        materialization: dict[str, object] = {"mode": "full", "reason": lazy_reason}
        mft_path = system_dir / "MFT.bin" if system_dir is not None else None
        if lazy:
            materialization = _plan_on_demand_tree(
                extract_dir,
                stats,
                lazy_reason,
                segments=segments,
                byte_offset=byte_offset,
                partition_size=held_size,
                include_deleted=include_deleted,
                mft_path=mft_path if mft_path is not None and guard.has_room(volume.mft_size, replacing=mft_path) else None,
                collisions=collisions,
                uninitialized=uninitialized,
                on_progress=on_progress,
            )
            lazy = "catalog" in materialization
        names = None
        if not lazy and not (
            extract_engine["active"] == "rust"
            and _run_rust_engine(
                extract_engine,
                stats,
                handle=handle,
                segments=segments,
                byte_offset=byte_offset,
                size=held_size,
                extract_dir=extract_dir,
                collisions=collisions,
                uninitialized=uninitialized,
                include_deleted=include_deleted,
                priority_paths=PRIORITY_RECOVERY_PATHS,
                on_progress=on_progress,
                free_at_start=guard.free_at_start,
                min_free_bytes=guard.reserve,
                free_space_probe=guard._probe,
            )
        ):
            names = _extract_with_python_walk(
                NTFS(reader), extract_dir, stats, include_deleted=include_deleted, on_progress=on_progress, guard=guard, mft_size=volume.mft_size
            )
            collisions, uninitialized = names.report, names.uninitialized
        system_artifacts: dict[str, str] = {}
        file_logs: dict[str, dict[str, object]] = {"deleted_files": {}}
        if mft_path is not None:
            # Dump $MFT (record 0) outside the recovered tree so reference-diff
            # tooling can compare the native view with ils/fls -rp output.
            # WHY: the on-demand plan already wrote the $MFT stream through the Rust EWF reader.
            if _dump_mft(volume, mft_path, stats, guard, written_bytes=cast("int | None", materialization.get("mft_bytes"))):
                system_artifacts["mft"] = str(mft_path)
                file_logs = _log_files(
                    volume, mft_path, extract_dir, system_artifacts, collisions, guard, include_deleted=include_deleted, walked=names
                )
        if system_dir is not None:
            write_vss_volume_copy(extract_dir, lambda: contextlib.nullcontext(reader))
        named_streams = recover_named_streams(volume, extract_dir.parent)
        damage_fields = _damage_fields(handle, volume, byte_offset, partition_size)
        read_errors = _read_error_fields(handle, lambda unread: _lost_of_ntfs(volume, byte_offset, unread))
        if lazy:
            # WHY: the on-demand tree lists and reads the evidence with the Rust engine, whatever was requested.
            extract_engine = {**extract_engine, "active": "rust"}
        # Recorded when the Rust engine ran or a requested/attempted one could not (auto without a
        # build runs Python as requested and leaves the result unchanged).
        engine_ran_or_fell_back = extract_engine["active"] == "rust" or bool(extract_engine.get("notice_ko"))
        engine_fields = {"extract_engine": extract_engine} if engine_ran_or_fell_back else {}
        return {
            **engine_fields,
            **image_facts,
            **damage_fields,
            **read_errors,
            "stats": stats,
            # Records written under another name than their own (or not at all) because the name
            # was taken: source path and MFT identity per entry (first 1,000; stats count all).
            "output_name_collisions": collisions,
            "uninitialized_tails": uninitialized,
            "system_artifacts": system_artifacts,
            **file_logs,
            "named_streams": {key: value for key, value in named_streams.items() if key != "streams"},
            "materialization": materialization,
            "volume_name": volume.volume_name,
            "serial": volume.serial,
        }
    finally:
        with contextlib.suppress(Exception):
            handle.close()
