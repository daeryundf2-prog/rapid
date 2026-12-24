"""In-process extraction: an NTFS engine (Rust rapid-extract, or the dissect.ntfs reference) or the FAT/exFAT reader."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .. import e01_native
from ..e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    E01_PYTHON_EXTRACT_ENGINE_LABEL,
    E01_RUST_EXTRACT_ENGINE_LABEL,
    SELECTIVE_EXTRACT_SKIP_EXTENSIONS,
    e01_selective_enabled,
    extract_engine_metadata,
    run_e01_catalog,
)
from ..e01_native import (
    FAT_READER_TOOL,
    MAX_NATIVE_EXTRACT_FILES,
    NATIVE_EXTRACT_FILES_CEILING,
    NATIVE_MAX_EXTRACT_FILES_ENV,
    NATIVE_MIN_FREE_GB_ENV,
    NATIVE_MOUNT_STRATEGY,
    ExtractProgress,
    default_native_partition,
    fat_extraction_notes,
    ntfs_engine_choice,
    ntfs_engine_label,
)
from ..e01_native.partitions import select_native_partition
from .checkpoint import (
    build_e01_resume_status,
    build_tsk_recover_recovery_scope,
    set_checkpoint_stage,
    write_e01_stage_checkpoint,
)
from .context import ExtractionContext
from .contract import E01ExtractionError
from .damage_warnings import container_damage_warnings
from .partitions import (
    _enrich_native_partitions,
    build_partition_selection_metadata,
    mark_selected_partition,
    unextracted_partitions_note,
)
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)
from .result import E01ExtractionResult
from .segments import describe_source_integrity, discover_e01_segments


def native_start_sector(open_image: Callable[[], Any], requested: int | None) -> int | None:
    """The partition ``extract_e01_native`` takes from this image; ``None`` when it cannot take any."""
    try:
        with contextlib.closing(open_image()) as handle:
            partitions, _sector_size = e01_native.native_partition_table(handle)
            e01_native.identify_partition_filesystems(handle, partitions)
            return select_native_partition(partitions, preferred_start_sector=requested)
    except (OSError, ValueError, RuntimeError, e01_native.NativeImageError):
        # WHY: evidence extracted where pyewf is installed can be resumed on a machine without it (RuntimeError).
        return None


def _extract_e01_native_fallback(
    context: ExtractionContext,
    *,
    engine_note: str,
    on_progress: ExtractProgress | None = None,
) -> E01ExtractionResult:
    """Recover the files of one partition with pyewf and the built-in readers (in-process, no external tools).

    ``engine_note``: ``preferred`` (auto mode) or ``requested`` (native engine forced).
    """
    source_path, extract_dir = context.source_path, context.extract_dir
    checkpoint_path, command_history = context.checkpoint_path, context.command_history
    checkpoint_payload = _native_checkpoint_payload(context, engine_note, ntfs_engine_label(ntfs_engine_choice()[0]))
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)

    try:
        segments = discover_e01_segments(source_path)
        result = e01_native.extract_e01_native(
            source_path,
            segments,
            extract_dir,
            partition_start_sector=context.requested_start_sector,
            system_dir=context.stage / "_system",
            on_progress=on_progress,
        )
    except Exception as exc:
        set_checkpoint_stage(checkpoint_payload, "native-filesystem-recovery", {"status": "failed", "error": str(exc)})
        write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
        raise E01ExtractionError(f"native E01 extraction failed: {exc}") from exc

    partition_table = _enrich_native_partitions(list(result.get("partition_table") or []))
    selected_start_sector = int(result.get("selected_start_sector") or 0)
    recommended_sector = default_native_partition(partition_table)
    partition_selection = build_partition_selection_metadata(
        partition_table,
        selected_start_sector=selected_start_sector,
        recommended_start_sector=recommended_sector,
        requested_start_sector=context.requested_start_sector,
    )
    marked = mark_selected_partition(
        partition_table,
        selected_start_sector,
        recommended_start_sector=recommended_sector,
    )
    stats = dict(result.get("stats") or {})
    extract_engine = dict(result.get("extract_engine") or {})
    engine_label = (
        f"pyewf+{FAT_READER_TOOL}"
        if result.get("fat_extraction")
        else E01_RUST_EXTRACT_ENGINE_LABEL
        if extract_engine.get("active") == "rust"
        else E01_PYTHON_EXTRACT_ENGINE_LABEL
    )
    recovery_scope = native_recovery_scope(engine_label)
    checkpoint_payload.update(
        recovery_scope=recovery_scope,
        tool_inputs=_native_tool_inputs(context, engine_note, engine_label, recovery_scope),
    )
    selected_partition = dict(result.get("selected_partition") or {})
    partition_offset = int(selected_partition.get("byte_offset") or 0)
    partition_size = int(selected_partition.get("size_bytes") or 0)
    catalog_status = (
        {"written": False, "reason": "FAT/exFAT partition"}
        if result.get("fat_extraction")
        else _catalog_status(
            dict(result.get("materialization") or {}),
            segments,
            extract_dir,
            partition_offset=partition_offset,
            partition_size=partition_size,
        )
    )
    # WHY: the on-demand tree lists every evidence file, so no file is catalog-only there.
    on_demand = dict(result.get("materialization") or {}).get("mode") == "lazy"
    selective_status = _selective_status(rust_engine=engine_label == E01_RUST_EXTRACT_ENGINE_LABEL and not on_demand)
    if selective_status["active"]:
        # WHY: collection_index reads a catalog-only file's full bytes back from this same
        # image/partition on demand, since no real path for it exists under extract_dir.
        from ..collection_index import register_e01_image_source

        register_e01_image_source(
            extract_dir.parent, segments=segments, partition_offset=partition_offset, partition_size=partition_size
        )
    recovered_manifest = {
        **native_recovered_manifest(extract_dir, result, marked),
        "engine": engine_label,
        # WHY: e01_catalog records the catalog JSONL pass's stats (files/bytes/errors/seconds) when
        # written, else {"written": False, "reason": ...}, for the recovered-root manifest's provenance.
        "e01_catalog": catalog_status,
        "e01_selective": selective_status,
    }
    command_history.append(
        {"stage": "native-filesystem-recovery", "engine": engine_label, **native_recovery_counts(stats)}
    )
    set_checkpoint_stage(checkpoint_payload, "partition-enumeration", {"status": "completed", "engine": "native-mbr-gpt"})
    set_checkpoint_stage(checkpoint_payload, "native-filesystem-recovery", {"status": "completed"})
    checkpoint_payload.update(
        {
            "partition_table": marked,
            "partition_selection": partition_selection,
            "completed": True,
            "resume_ready": True,
            "extract_dir": str(extract_dir),
            "raw_image_path": str(source_path),
            "recovered_root_manifest": recovered_manifest,
            "recovered_inventory_fingerprint": recovered_inventory_fingerprint(recovered_manifest),
        }
    )
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    warnings = native_extraction_warnings(result, engine_label, recovered_manifest, engine_note=engine_note)
    return E01ExtractionResult(
        source_path=source_path,
        stage_dir=context.stage,
        mount_dir=context.mount_dir,
        raw_image_path=source_path,
        extract_dir=extract_dir,
        partition_start_sector=selected_start_sector,
        source_integrity=describe_source_integrity(source_path),
        tool_preflight=tuple(context.tool_preflight),
        partition_table=tuple(marked),
        partition_selection=partition_selection,
        command_history=tuple(command_history),
        warnings=tuple(warnings),
        resume_status=build_e01_resume_status(checkpoint_path, checkpoint_payload, resumed=False),
        recovered_root_manifest=recovered_manifest,
        segment_set_profile=context.segment_set_profile,
        recovery_scope=recovery_scope,
        mount_strategy=NATIVE_MOUNT_STRATEGY,
    )


def native_recovered_manifest(
    extract_dir: Path, result: Mapping[str, object], partitions: Sequence[Mapping[str, object]]
) -> dict[str, object]:
    """Recovered-root manifest of an ``extract_e01_native`` result, with what it left out; the caller adds ``engine``."""
    stats = dict(result.get("stats") or {})
    # Present only when the Rust engine ran or a requested/attempted one fell back (e01_native).
    extract_engine = dict(result.get("extract_engine") or {})
    fat_extraction = result.get("fat_extraction")
    notes = [note] if (note := unextracted_partitions_note(partitions)) else []
    if isinstance(fat_extraction, Mapping):
        notes.extend(fat_extraction_notes(fat_extraction, stats))
    reused = dict(result.get("deleted_reused") or {})
    notes.extend(reused_deleted_files_notes(reused))
    undecoded = [dict(row) for row in result.get("undecoded_compressed") or ()]
    if stats.get("undecoded_compressed_files"):
        notes.append(undecoded_compressed_note(int(stats["undecoded_compressed_files"]), undecoded))
    return {
        **build_recovered_root_manifest(extract_dir),
        "native_extraction_stats": stats,
        **({"extract_engine": extract_engine} if extract_engine else {}),
        # native_e01_extract_engine* (engine used, requested, version, fallback reason, notice).
        **extract_engine_metadata(extract_engine),
        "system_artifacts": dict(result.get("system_artifacts") or {}),
        # Records whose output name another record already took: tagged name (or none), source
        # path and MFT segment/sequence of each (first 1,000; stats count all).
        "native_output_name_collisions": list(result.get("output_name_collisions") or []),
        **({"container_damage": result["container_damage"]} if result.get("container_damage") else {}),
        "native_uninitialized_tails": list(result.get("uninitialized_tails") or []),
        "native_undecoded_compressed": undecoded,
        **({"deleted_reused": reused} if reused else {}),
        **({"fat_extraction": dict(fat_extraction)} if isinstance(fat_extraction, Mapping) else {}),
        "extraction_notes_ko": notes,
    }


def reused_deleted_files_notes(reused: Mapping[str, object]) -> list[str]:
    def named(key: str) -> str:
        rows = [row for row in reused[key] if isinstance(row, Mapping)]  # type: ignore[attr-defined]
        return ", ".join(str(row["name"]) for row in rows[:5]) + (" 등" if len(rows) > 5 else "")

    notes = []
    if reused.get("count"):
        notes.append(
            f"삭제 파일 {reused['count']:,}개는 저장 자리를 다른 파일이 쓰고 있거나, 나중에 다른 파일이 쓴 뒤 삭제됐습니다(전부 {reused['wholly_reused']:,}개). "
            "복구한 사본에는 나중에 쓰인 다른 파일의 내용이 들어 있으니 원래 내용으로 보지 마십시오. 이름과 시각은 삭제 기록 그대로입니다. "
            f"목록은 rapidtriage-e01.json의 deleted_reused에 있습니다: {named('files')}"
        )
    if reused.get("possible_count"):
        notes.append(
            f"삭제 파일 {reused['possible_count']:,}개는 다른 삭제 파일과 저장 자리가 겹치는데 어느 쪽이 나중에 썼는지 확인되지 않습니다. "
            f"내용이 다른 파일의 것일 수 있습니다. 목록은 deleted_reused의 possible_files에 있습니다: {named('possible_files')}"
        )
    return notes


def undecoded_compressed_note(count: int, rows: Sequence[Mapping[str, object]]) -> str:
    named = ", ".join(str(row["source_path"] or f"(삭제됨) {row['source_name']}") for row in rows[:5])
    where = (
        f"파일별 바이트 수와 첫 위치는 rapidtriage-e01.json의 native_undecoded_compressed에 있습니다(앞 1,000개): {named}{' 등' if count > 5 else ''}"
        if rows
        else f"{E01_CATALOG_FILE_NAME}의 undecoded_compressed_bytes가 있는 행이 그 파일입니다."
    )
    return (
        f"NTFS 압축 파일 {count:,}개는 일부를 풀지 못했습니다(압축 자료 손상, 이미지에 없는 자리, 또는 삭제 뒤 덮어쓴 자리). "
        f"못 푼 부분은 사본에 0으로 채웠으므로 그 부분의 내용과 파일 해시는 원본의 값이 아닙니다. {where}"
    )


def native_recovery_counts(stats: Mapping[str, object]) -> dict[str, object]:
    """The counts a command-history row carries."""
    keys = ("files", "deleted_files", "errors", "truncated", "name_collision_renames", "name_collisions_unresolved")
    return {key: stats.get(key) for key in keys}


def native_extraction_warnings(
    result: Mapping[str, object], engine_label: str, manifest: Mapping[str, object], *, engine_note: str
) -> list[str]:
    notes = [str(note) for note in manifest.get("extraction_notes_ko") or ()]
    fat_extraction = result.get("fat_extraction")
    damage = container_damage_warnings(dict(result.get("container_damage") or {}))
    if isinstance(fat_extraction, Mapping):
        return [
            f"외부 도구 없이 내장 판독기({engine_label})로 {fat_extraction.get('filesystem')} 파티션의 파일을 추출했습니다. "
            "보고에 쓰기 전에 신뢰할 수 있는 다른 도구의 결과와 비교하십시오.",
            *notes,
            *damage,
        ]
    warnings = [
        _native_lead_warning(engine_note, engine_label),
        "Native recovery walks the allocated NTFS tree and performs a "
        "best-effort deleted-record sweep; reparse targets, encrypted volumes and "
        "the alternate streams of deleted files are not expanded.",
    ]
    extract_engine = dict(result.get("extract_engine") or {})
    if extract_engine.get("notice_ko"):
        warnings.append(str(extract_engine["notice_ko"]))
    named_streams = dict(result.get("named_streams") or {})
    notes.extend(str(item) for item in named_streams.get("warnings") or ())
    return [*warnings, *notes, *_native_coverage_warnings(dict(result.get("stats") or {})), *damage]


def _catalog_status(
    materialization: Mapping[str, object],
    segments: list[Path],
    extract_dir: Path,
    *,
    partition_offset: int,
    partition_size: int,
) -> dict[str, object]:
    # WHY: the catalog JSONL pass runs over the same segments/partition extraction used, written
    # next to `extract_dir` (never inside it, so collectors never walk it); run_e01_catalog's own
    # flag check keeps it off by default, and a failure here is recorded, never failing the run.
    if materialization.get("mode") == "lazy":
        return dict(materialization["catalog"])
    return run_e01_catalog(
        segments=segments,
        byte_offset=partition_offset,
        size=partition_size,
        out_path=extract_dir.parent / E01_CATALOG_FILE_NAME,
    )


def _selective_status(*, rust_engine: bool) -> dict[str, object]:
    # WHY: provenance for whether this run kept SELECTIVE_EXTRACT_SKIP_EXTENSIONS catalog-only
    # (the Rust engine's own skipped_files/skipped_bytes land in the manifest's native_extraction_stats);
    # "active" is false on the Python fallback engine, which has no skip path (e01_native.py).
    requested = e01_selective_enabled()
    return {
        "requested": requested,
        "active": requested and rust_engine,
        "skip_extensions": sorted(SELECTIVE_EXTRACT_SKIP_EXTENSIONS),
    }


def _native_recovery_tool(engine_label: str) -> str:
    if engine_label.endswith(FAT_READER_TOOL):
        return FAT_READER_TOOL
    return "rapid-extract" if "rapid-extract" in engine_label else "dissect.ntfs"


def _native_opener(engine_label: str) -> str:
    return "The raw image is read as a file" if engine_label.startswith("raw+") else "The EWF segment set is opened with pyewf"


def native_recovery_scope(engine_label: str) -> dict[str, object]:
    walked = (
        "FAT or exFAT partition (allocated tree walk plus deleted directory entries, recovered under _deleted_mft/ "
        "on the assumption that their content is contiguous)"
        if engine_label.endswith(FAT_READER_TOOL)
        else "NTFS partition (allocated tree walk plus a best-effort deleted-record MFT sweep under _deleted_mft/)"
    )
    return {
        **build_tsk_recover_recovery_scope(),
        "tool": engine_label,
        "note": (
            f"Native in-process decode path. {_native_opener(engine_label)} and "
            f"{_native_recovery_tool(engine_label)} walks the selected {walked}. "
            "Engineering-grade path; not a trusted-tool substitute."
        ),
    }


def _native_tool_inputs(
    context: ExtractionContext, engine_note: str, engine_label: str, recovery_scope: Mapping[str, object]
) -> dict[str, object]:
    return {
        "mount_tool": "pyewf",
        "partition_tool": "native-mbr-gpt",
        "recovery_tool": _native_recovery_tool(engine_label),
        "recovery_scope": recovery_scope,
        "requested_start_sector": context.requested_start_sector,
        "engine_note": engine_note,
    }


def _native_checkpoint_payload(context: ExtractionContext, engine_note: str, engine_label: str) -> dict[str, object]:
    recovery_scope = native_recovery_scope(engine_label)
    return context.checkpoint_payload(
        recovery_scope=recovery_scope,
        mount_strategy=NATIVE_MOUNT_STRATEGY,
        tool_inputs=_native_tool_inputs(context, engine_note, engine_label, recovery_scope),
        stages={
            "dependency-preflight": {
                "status": "completed",
                "missing_tools": list(context.missing_tools),
                "mount_strategy": NATIVE_MOUNT_STRATEGY,
            },
            "mount-ewf": {
                "status": "completed",
                "engine": "pyewf",
            },
        },
        command_history=context.command_history,
    )


def _native_lead_warning(engine_note: str, engine_label: str) -> str:
    why = (
        "because the native engine was explicitly requested"
        if engine_note == "requested"
        else "(native engine preferred in auto mode)"
    )
    tool = _native_recovery_tool(engine_label)
    opened = f"{tool} read the raw image" if engine_label.startswith("raw+") else f"pyewf + {tool} decoded the E01/Ex01 segment set"
    return (
        f"{opened} in-process {why}. "
        "Validate recovered content against case requirements; this is an engineering-grade path, "
        "not a trusted-tool substitute."
    )


def _native_coverage_warnings(stats: Mapping[str, object]) -> list[str]:
    """What the walk did not write, or wrote under another name or time."""
    warnings: list[str] = []
    if stats.get("truncated"):
        # The active cap, applied separately to the allocated tree and to the deleted-record
        # sweep: RAPIDTRIAGE_NATIVE_MAX_EXTRACT_FILES when set, else sized from the $MFT.
        file_limit = int(stats.get("file_limit") or 0)
        if stats.get("file_limit_from_env"):
            origin = f"set by {NATIVE_MAX_EXTRACT_FILES_ENV}"
            remedy = f"raise or unset {NATIVE_MAX_EXTRACT_FILES_ENV}"
        else:
            origin = (
                f"default, sized from {int(stats.get('mft_record_count') or 0):,} $MFT records "
                f"(floor {MAX_NATIVE_EXTRACT_FILES:,}, ceiling {NATIVE_EXTRACT_FILES_CEILING:,})"
            )
            remedy = f"set {NATIVE_MAX_EXTRACT_FILES_ENV} above the cap"
        warnings.append(
            f"Native extraction hit the {file_limit:,}-file safety cap ({origin}; "
            f"{stats.get('truncated'):,} further entries skipped; the cap applies to allocated "
            "files and to deleted records separately; Windows forensic sources (hives, event "
            "logs, Prefetch, ...) are recovered first and never capped). Re-run with a narrower "
            f"partition selection or {remedy} if complete coverage is required."
        )
    if stats.get("disk_space_skips"):
        min_free_gib = int(stats.get("min_free_bytes") or 0) / (1 << 30)
        warnings.append(
            f"Native extraction stopped writing when the output drive reached its {min_free_gib:.0f} GB "
            f"free-space reserve ({stats.get('disk_space_skips'):,} entries not recovered). Free space "
            f"or choose another output drive, or lower {NATIVE_MIN_FREE_GB_ENV}, and re-run."
        )
    if stats.get("refused_reads"):
        warnings.append(
            f"손상된 NTFS 메타데이터가 비정상적으로 큰 읽기를 {stats.get('refused_reads'):,}번 요구해 그 항목을 읽지 않았습니다. "
            "나머지 파일은 계속 추출했습니다. 빠진 파일이 있을 수 있으니 이미지를 다른 도구로도 확인하십시오."
        )
    if stats.get("name_collision_renames"):
        warnings.append(
            f"{stats.get('name_collision_renames'):,} recovered files or folders would have reached a "
            "file or folder another record of the image was written to (names equal after the "
            "180-character cut or character replacement, or folded together by the output drive). "
            "Each was written as <name>~mft<record> instead; native_output_name_collisions lists the "
            "source path and MFT record of each renamed entry (the first 1,000)."
        )
    if stats.get("name_collisions_unresolved"):
        warnings.append(
            f"{stats.get('name_collisions_unresolved'):,} recovered files were not written because no "
            "free output name was left for them or their folder; they are listed as unresolved in "
            "native_output_name_collisions and counted as errors."
        )
    if stats.get("short_files"):
        warnings.append(
            f"{stats.get('short_files'):,} recovered files are shorter than the size their MFT record states: "
            "their data runs reach past the end of the partition or image (cut acquisition or damage). The missing "
            "end is not in the copies, so their hashes are not those of the original files."
        )
    if stats.get("uninitialized_tail_files"):
        warnings.append(
            f"{stats.get('uninitialized_tail_files'):,} recovered files are longer than their valid data length: "
            "nothing was written behind it through the file system, so the copies hold zeros there, as Windows shows "
            "them. The shadow copy catalog and stores, which Windows writes below the file system, are read from the "
            "volume instead. Clusters "
            "allocated behind that point can still hold data of earlier files. It is not in the copies or in the "
            "unallocated area; native_uninitialized_tails lists the MFT record and both lengths of each file (the first "
            "1,000), and icat -s reads those bytes from the image."
        )
    if stats.get("time_restore_skips"):
        warnings.append(
            f"{stats.get('time_restore_skips'):,} recovered files keep their extraction time as file "
            "time: their MFT record has no $STANDARD_INFORMATION or $FILE_NAME time from 1970 on, or "
            "the output drive refused it. Parser fields read from those copies' file times "
            "(source_file_mtime, ...) are not evidence times."
        )
    return warnings
