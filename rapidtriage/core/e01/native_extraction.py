"""In-process extraction: an NTFS engine (Rust rapid-extract, or the dissect.ntfs reference) or the FAT/exFAT/UDF reader."""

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
    DISC_READER_TOOL,
    FAT_READER_TOOL,
    NATIVE_MAX_EXTRACT_FILES_ENV,
    NATIVE_MOUNT_STRATEGY,
    ExtractProgress,
    default_native_partition,
    deleted_file_notes,
    existing_file_notes,
    fat_extraction_notes,
    ntfs_engine_choice,
    ntfs_engine_label,
)
from ..e01_native.media import failure_cause, with_parts_problem
from ..e01_native.partitions import select_native_partition
from ..failures import incomplete_image_error
from .checkpoint import (
    NATIVE_PARTITION_TOOL,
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
from .segments import describe_source_integrity

LOGFILE_UNREAD_NOTE = (
    "NTFS 볼륨의 변경 로그($LogFile)는 이 처리에서 읽지 않았습니다. 최근의 파일 생성·삭제·이름 변경 흔적이 필요하면 "
    "콘솔의 'NTFS 메타 분석'을 실행하세요."
)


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

    parts = context.image_parts
    try:
        if not parts.readable:
            raise e01_native.NativeImageError(parts.problem)
        segments = list(parts.readable)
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
        error = E01ExtractionError(f"native E01 extraction failed: {with_parts_problem(exc, parts.problem or parts.doubt)}")
        raise incomplete_image_error(error, parts.problem) from failure_cause(exc, parts.problem)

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
        f"pyewf+{result['reader_tool']}"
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
        {"written": False, "reason": "FAT, exFAT or UDF volume"}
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
        **native_recovered_manifest(extract_dir, result, marked, parts_problem=parts.problem, parts_doubt=parts.doubt),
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
    extract_dir: Path, result: Mapping[str, object], partitions: Sequence[Mapping[str, object]], *, parts_problem: str = "", parts_doubt: str = "",
) -> dict[str, object]:
    """Recovered-root manifest of an ``extract_e01_native`` result, with what it left out; the caller adds ``engine``.

    ``parts_problem``: the files of the image that are missing or not whole, ``parts_doubt``: that nothing proves them whole, in Korean.
    What the file system of a disc says about its missing end is added to both."""
    stats = dict(result.get("stats") or {})
    # Present only when the Rust engine ran or a requested/attempted one fell back (e01_native).
    extract_engine = dict(result.get("extract_engine") or {})
    fat_extraction = result.get("fat_extraction")
    if isinstance(fat_extraction, Mapping):
        parts_problem = " ".join(filter(None, (parts_problem, fat_extraction.get("disc_end_problem"))))
        parts_doubt = " ".join(filter(None, (parts_doubt, fat_extraction.get("disc_end_doubt"))))
    notes = [note for note in (parts_problem, unextracted_partitions_note(partitions)) if note]
    reading: list[str] = []
    if isinstance(fat_extraction, Mapping):
        notes.extend(fat_extraction_notes(fat_extraction, stats))
    else:
        missing, reading = native_coverage_notes(stats)
        notes.extend(missing)
        reading.append(LOGFILE_UNREAD_NOTE)
    deleted_files = dict(result.get("deleted_files") or {})
    existing_files, usn_journal = dict(result.get("existing_files") or {}), dict(result.get("usn_journal") or {})
    notes.extend([*deleted_file_notes(deleted_files), *existing_file_notes(existing_files, usn_journal)])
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
        **{key: result[key] for key in ("container_damage", "image_read_errors") if result.get(key)},
        "native_uninitialized_tails": list(result.get("uninitialized_tails") or []),
        **({"fat_extraction": dict(fat_extraction)} if isinstance(fat_extraction, Mapping) else {}),
        **({"deleted_files": deleted_files} if deleted_files else {}),
        **({"existing_files": existing_files} if existing_files else {}),
        **({"usn_journal": usn_journal} if usn_journal else {}),
        "image_parts_problem": parts_problem,
        "extraction_notes_ko": notes,
        "extraction_reading_notes_ko": [*([parts_doubt] if parts_doubt else []), *reading],
    }


def native_recovery_counts(stats: Mapping[str, object]) -> dict[str, object]:
    """The counts a command-history row carries."""
    keys = ("files", "deleted_files", "errors", "truncated", "name_collision_renames", "name_collisions_unresolved")
    return {key: stats.get(key) for key in keys}


def native_extraction_warnings(
    result: Mapping[str, object], engine_label: str, manifest: Mapping[str, object], *, engine_note: str
) -> list[str]:
    notes = [
        str(note) for key in ("extraction_notes_ko", "extraction_reading_notes_ko") for note in manifest.get(key) or ()
    ]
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
    return [*warnings, *notes, *damage]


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
    for tool in (FAT_READER_TOOL, DISC_READER_TOOL):
        if engine_label.endswith(tool):
            return tool
    return "rapid-extract" if "rapid-extract" in engine_label else "dissect.ntfs"


def _native_opener(engine_label: str) -> str:
    return "The raw image is read as a file" if engine_label.startswith("raw+") else "The EWF segment set is opened with pyewf"


def native_recovery_scope(engine_label: str) -> dict[str, object]:
    walked = (
        "FAT or exFAT partition (allocated tree walk plus deleted directory entries, recovered under _deleted_mft/ "
        "on the assumption that their content is contiguous)"
        if engine_label.endswith(FAT_READER_TOOL)
        else "UDF disc (its files as shown now, plus those of earlier states still recorded on a write-once disc, "
        "recovered under _deleted_mft/)"
        if engine_label.endswith(DISC_READER_TOOL)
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
        "partition_tool": NATIVE_PARTITION_TOOL,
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


def native_coverage_notes(stats: Mapping[str, object]) -> tuple[list[str], list[str]]:
    """What the NTFS walk left out of the copy, and what to know when reading the copies it wrote."""

    def count(key: str) -> int:
        return int(stats.get(key) or 0)

    missing: list[str] = []
    reading: list[str] = []
    if count("disk_space_skips"):
        missing.append(
            f"출력 드라이브의 남은 공간이 {count('min_free_bytes') / (1 << 30):.0f} GB에 가까워져 증거 이미지의 항목 "
            f"{count('disk_space_skips'):,}개를 꺼내지 못했습니다. 이 파일들은 분석하지 않았습니다. "
            "공간을 비우거나 다른 드라이브를 출력 폴더로 정해 다시 처리하세요."
        )
    if count("truncated"):
        origin = "" if not stats.get("file_limit_from_env") else f"({NATIVE_MAX_EXTRACT_FILES_ENV}로 정한 값)"
        missing.append(
            f"꺼내는 파일 수 상한 {count('file_limit'):,}개{origin}에 걸려 증거 이미지의 항목 {count('truncated'):,}개를 꺼내지 않았습니다. "
            f"모두 필요하면 {NATIVE_MAX_EXTRACT_FILES_ENV} 값을 올려 다시 처리하세요."
        )
    if count("mft_records_not_there"):
        missing.append(
            f"파일 목록($MFT)의 크기가 손상되어 실제로 있는 것보다 크게 적혀 있습니다. 기록이 있는 {count('mft_record_count'):,}개까지만 읽었습니다. "
            "빠진 파일이 있을 수 있으니 이미지를 다른 도구로도 확인하세요."
        )
    if count("mft_without_room_bytes"):
        missing.append(
            f"파일 목록($MFT)의 사본 {count('mft_without_room_bytes') / (1 << 30):,.1f} GB가 들어갈 공간이 출력 드라이브에 없어 만들지 않았습니다. "
            "지운 파일의 목록과 변경 기록이 결과에 없습니다. 공간을 비우거나 다른 드라이브를 출력 폴더로 정해 다시 처리하세요."
        )
    if count("refused_reads"):
        missing.append(
            f"손상된 NTFS 메타데이터가 비정상적으로 큰 읽기를 {count('refused_reads'):,}번 요구해 그 항목을 읽지 않았습니다. "
            "나머지 파일은 계속 추출했습니다. 빠진 파일이 있을 수 있으니 이미지를 다른 도구로도 확인하세요."
        )
    if count("name_collisions_unresolved"):
        missing.append(f"이름이 겹쳐 저장하지 못한 파일이 {count('name_collisions_unresolved'):,}개 있습니다.")
    if count("short_files"):
        missing.append(
            f"파일 {count('short_files'):,}개는 기록된 크기보다 짧게 꺼냈습니다. 이미지가 중간에 끊겼거나 손상되어 뒷부분이 없으므로 "
            "이 파일의 해시는 원본 파일의 해시가 아닙니다."
        )
    if count("name_collision_renames"):
        reading.append(f"이름이 겹친 파일이나 폴더 {count('name_collision_renames'):,}개는 이름 뒤에 ~mft와 기록 번호를 붙여 저장했습니다.")
    if count("uninitialized_tail_files"):
        reading.append(
            f"파일 {count('uninitialized_tail_files'):,}개는 기록된 크기의 뒷부분에 아직 쓴 내용이 없어, Windows가 보여 주는 대로 0으로 채웠습니다. "
            "그 자리의 디스크에 남은 예전 내용은 사본과 미할당 영역 어느 쪽에도 들어 있지 않습니다."
        )
    if count("time_restore_skips"):
        reading.append(
            f"파일 {count('time_restore_skips'):,}개는 저장된 시각이 없거나 잘못되어 사본의 파일 시각이 꺼낸 시각입니다. 증거 시각으로 쓰면 안 됩니다."
        )
    return missing, reading
