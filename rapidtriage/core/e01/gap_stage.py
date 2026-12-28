"""What ``tsk_recover`` leaves out or cuts, recovered and disclosed the same way for E01 and RAW images."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..extraction_failures import (
    EXTRACTION_FAILURES_NAME,
    StreamRunner,
    default_stream_runner,
    gap_recovery_enabled,
    gap_recovery_workers,
    incomplete_copy_summary,
    record_tsk_recover_stderr,
    run_extraction_gap_recovery,
    text_runner_stream_adapter,
)
from .checkpoint import set_checkpoint_stage, write_e01_stage_checkpoint
from .contract import CommandRunner, ToolResolver, mapping_or_empty
from .fat_times import record_fat_times
from .recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
)
from .tools import default_runner

GAP_STAGE_NAME = "extraction-gap-recovery"


def resolve_stream_runner(runner: CommandRunner, stream_runner: StreamRunner | None) -> tuple[StreamRunner, int]:
    if stream_runner is not None:
        return stream_runner, 1
    if runner is default_runner:
        return default_stream_runner, gap_recovery_workers()
    return text_runner_stream_adapter(runner), 1


def gap_stage_done(checkpoint: Mapping[str, object]) -> bool:
    """Whether the run behind ``checkpoint`` already looked for what tsk_recover left out."""
    return mapping_or_empty(mapping_or_empty(checkpoint, "stages"), GAP_STAGE_NAME).get("status") in {"completed", "skipped"}


def recorded_recovery_stderr(checkpoint: Mapping[str, object]) -> str | None:
    """What a checkpoint without the gap stage kept of tsk_recover's messages (their first 2,000 characters)."""
    rows = checkpoint.get("command_history")
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, Mapping) and row.get("purpose") == "read-only-filesystem-recovery":
            return str(row.get("stderr_preview") or "")
    return None


def run_extraction_gap_stage(
    *,
    stage: Path,
    extract_dir: Path,
    image_paths: Sequence[Path],
    start_sector: int | None,
    sector_size: int,
    runner: CommandRunner,
    stream_runner: StreamRunner | None,
    tool_resolver: ToolResolver,
    tsk_stderr: str | None,
    checkpoint_payload: dict[str, object],
    checkpoint_path: Path,
    command_history: list[dict[str, object]],
    parts_problem: str = "",
    parts_doubt: str = "",
) -> list[str]:
    """P14/P15/P17: persist tsk_recover stderr, then recover coverage gaps.

    Never fails the extraction: errors become a ``failed`` stage row plus a warning. What stays
    unread is also a note of the recovered-root manifest, which the run report prints; so is ``parts_problem``,
    the files of the image that are missing or not whole. ``parts_doubt`` says that nothing proves them whole.
    """
    warnings: list[str] = []
    gap_row: dict[str, object]
    missing = [tool for tool in ("fls", "icat") if tool_resolver(tool) is None]
    if not gap_recovery_enabled() or missing:
        failures = record_tsk_recover_stderr(stage, extract_dir, tsk_stderr) if tsk_stderr is not None else []
        if missing and gap_recovery_enabled():
            gap_row = {"status": "skipped", "reason": "missing tools", "missing_tools": missing}
            warnings.append(
                "Sleuth Kit fls/icat not found; long-path, zero-byte, and ADS coverage gaps of tsk_recover were not recovered."
            )
        else:
            gap_row = {"status": "skipped", "reason": "disabled by RAPIDTRIAGE_E01_GAP_RECOVERY"}
        gap_row["incomplete_copies"] = incomplete_copy_summary(failures)
    else:
        effective_runner, workers = resolve_stream_runner(runner, stream_runner)
        try:
            summary = run_extraction_gap_recovery(
                stage=stage,
                extract_dir=extract_dir,
                image=image_paths,
                offset_sector=start_sector,
                sector_size=sector_size,
                stream_runner=effective_runner,
                tsk_stderr=tsk_stderr,
                workers=workers,
            )
        except Exception as exc:
            gap_row = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
            warnings.append(f"Extraction coverage-gap recovery failed: {type(exc).__name__}: {exc}")
        else:
            for row in summary.get("commands") or ():
                if isinstance(row, Mapping):
                    command_history.append({"stage": GAP_STAGE_NAME, **dict(row)})
            gap_row = {key: value for key, value in summary.items() if key != "commands"}
            gap_row["time_notes"] = record_fat_times(stage, image_paths[0], (start_sector or 0) * sector_size)
            warnings.extend(str(item) for item in summary.get("warnings") or ())
            recovered = mapping_or_empty(summary, "long_path").get("recovered_count")
            if recovered:
                warnings.append(
                    f"{recovered} files beyond Windows MAX_PATH were recovered with icat into "
                    f"{stage / 'long'}; the files index shows their original paths."
                )
    notes = [*([parts_problem] if parts_problem else []), *gap_notes(gap_row)]
    manifest = {
        **mapping_or_empty(checkpoint_payload, "recovered_root_manifest"),
        "image_parts_problem": parts_problem,
        "extraction_notes_ko": notes,
        **({"extraction_reading_notes_ko": [parts_doubt]} if parts_doubt else {}),
    }
    if mapping_or_empty(gap_row, "deleted_files").get("separated_path_count"):
        # WHY: a resume compares the evidence tree with this manifest's digests, and separating the versions rewrote files.
        manifest.update(build_recovered_root_manifest(extract_dir))
        checkpoint_payload["recovered_inventory_fingerprint"] = recovered_inventory_fingerprint(manifest)
    checkpoint_payload["recovered_root_manifest"] = manifest
    set_checkpoint_stage(checkpoint_payload, GAP_STAGE_NAME, gap_row)
    checkpoint_payload["command_history"] = command_history
    write_e01_stage_checkpoint(checkpoint_path, checkpoint_payload)
    return [*warnings, *notes, *([parts_doubt] if parts_doubt else [])]


def gap_notes(gap_row: Mapping[str, object]) -> list[str]:
    """Korean sentences of the run report about evidence the external extraction could not read."""
    notes: list[str] = []
    if gap_row["status"] != "completed":
        missing = gap_row.get("missing_tools")
        reason = (
            f"{', '.join(map(str, missing))} 없음" if isinstance(missing, list) else str(gap_row.get("error") or gap_row.get("reason") or "fls 실패")
        )
        notes.append(
            "대체 스트림(다운로드 출처 Zone.Identifier 등), 경로가 긴 파일, 0바이트 파일은 확인하지 못했습니다. "
            f"결과에 없다고 해서 증거에 없는 것은 아닙니다(이유: {reason})."
        )
    copies = mapping_or_empty(gap_row, "incomplete_copies")
    count, deleted = int(str(copies.get("count") or 0)), int(str(copies.get("deleted_count") or 0))
    if count:
        examples = [str(item) for item in copies.get("examples") or ()]  # type: ignore[attr-defined]
        names = f": {', '.join(examples)}{f' 외 {count - len(examples):,}개' if count > len(examples) else ''}" if examples else ""
        notes.append(
            f"파일 {count:,}개는 내용을 끝까지 꺼내지 못했습니다(확인 못 함). 결과에 보이는 크기와 해시는 원본의 값이 아닙니다{names}. "
            f"이유는 {EXTRACTION_FAILURES_NAME}에 있습니다."
        )
    if deleted:
        notes.append(f"삭제된 파일 {deleted:,}개도 내용을 끝까지 꺼내지 못했습니다. 이유는 {EXTRACTION_FAILURES_NAME}에 있습니다.")
    lost = int(str(mapping_or_empty(gap_row, "long_path").get("failed_count") or 0)) + int(str(gap_row.get("unlisted_create_failures") or 0))
    if lost:
        notes.append(f"만들지 못한 파일 {lost:,}개는 내용이 결과에 없습니다. 이유는 {EXTRACTION_FAILURES_NAME}에 있습니다.")
    nameless = int(str(mapping_or_empty(gap_row, "failure_reason_counts").get("metadata-unavailable") or 0))
    if nameless:
        notes.append(f"이름만 있고 크기와 내용을 알 수 없는 파일이 {nameless:,}개 있습니다. 목록은 {EXTRACTION_FAILURES_NAME}에 있습니다.")
    streams = mapping_or_empty(gap_row, "ads")
    if streams.get("failed_count"):
        notes.append(f"대체 스트림 {streams['failed_count']:,}개를 읽지 못했습니다. 이유는 ads-map.json에 있습니다.")
    if streams.get("skipped_size_cap_count"):
        notes.append(f"크기 제한을 넘은 대체 스트림 {streams['skipped_size_cap_count']:,}개는 복구하지 않았습니다. 목록은 ads-map.json에 있습니다.")
    notes.extend(str(note) for note in gap_row.get("time_notes") or ())  # type: ignore[attr-defined]
    if gap_row.get("ntfs_metadata_not_extracted"):
        notes.append(
            "Sleuth Kit으로 추출해 $MFT, $UsnJrnl, $LogFile 기록은 이 결과에 없습니다. 필요하면 ntfs-meta 분석을 따로 실행하세요."
        )
    return notes
