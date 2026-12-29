"""Artifact export workbook of a run and its hash manifest."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path

from ....core.audit import audit_path_for, staged_files, write_audit_record
from ....core.evidence_display import EvidenceDisplay
from ....core.files.recorded_times import is_copy_time
from ....core.jobs import RunJob, RunJobStore
from ....core.report_evidence import evidence_timezone, file_name, source_parts
from ....core.report_run_record import (
    HASH_STATUS_TEXT,
    UNKNOWN,
    load_run_audit,
    mapping,
    rows,
)
from ....core.submission import case_identity
from ..evidence_times import (
    EVIDENCE_ORIGIN,
    TIMESTAMP_ORIGIN_KEY,
    EvidenceFileTimes,
    RowChange,
    file_time_change,
    file_time_origins,
    with_mail_times,
)
from ..finished_runs import get_finished_job
from ..row_conditions import artifact_display_time, parse_tz
from .submission import case_of_run

EVIDENCE_TIME_TEXT = "증거에 기록된 시각"
COPY_TIME_TEXT = "사본의 시각(증거에 기록된 시각인지 알 수 없음)"


def _integrity_state(summary: Mapping[str, object], audit: Mapping[str, object] | None) -> str:
    """What the run recorded about the hash of the evidence (표지 sheet).

    A recorded hash is not called verified: no record here compares it with the acquisition hash.
    """
    parts = source_parts(summary, audit)
    if not parts:
        return "미확인"
    integrity = mapping(summary.get("source")).get("source_integrity")
    reasons = {
        str(part.get("path") or "").casefold(): HASH_STATUS_TEXT.get(str(part.get("hash_status")), UNKNOWN)
        for part in rows(integrity if isinstance(integrity, list) else [integrity])
    }
    listed = "; ".join(f"{file_name(path)} {digest or f'({reasons.get(path.casefold(), UNKNOWN)})'}" for path, _size, digest in parts)
    computed = sum(bool(digest) for _path, _size, digest in parts)
    return f"원본 SHA-256 기록 {computed}/{len(parts)}개 파일(취득 해시와의 대조 여부는 기록 없음): {listed}"


def _export_rows(
    path: Path, head: Mapping[str, object], records: Path | None, on_invalid: Callable[[int], None] | None = None
) -> Iterator[dict[str, object]]:
    from ....core.artifact_profiles import (
        PROFILE_REF_KEY,
        MissingRecordsError,
        expand_profile,
        iter_artifact_output_rows,
        payload_record_count,
        payload_row_kernels,
    )
    from ....core.artifact_profiles.output_rows import STREAM_INDEX
    from ..jsonl_records import iter_jsonl_records, payload_profiles

    if records is None:
        yield from iter_artifact_output_rows(path)
        return
    profiles = payload_profiles(head)
    native = payload_row_kernels(head) if profiles else None
    positions = 0
    for index, _, row, line in iter_jsonl_records(records):
        positions = index + 1
        if row is not None:
            # WHY: A shifted JSONL line remains readable but its new position cannot serve as the original citation.
            if row.pop(STREAM_INDEX, index) != index and on_invalid is not None:
                on_invalid(line)
            yield expand_profile(row, profiles, copy_templates=False, native=native) if profiles and row.get(PROFILE_REF_KEY) else row
        elif on_invalid is not None:
            on_invalid(line)
    recorded = payload_record_count(head)
    if positions < recorded:
        raise MissingRecordsError(records, positions, recorded)


def _with_file_times(rows: Iterable[dict[str, object]], change: RowChange, *, recorded_times: bool) -> Iterator[dict[str, object]]:
    """``rows`` with the file time the console shows, and where it comes from in words beside it."""
    for row in rows:
        row = with_mail_times(row)
        details = row.get("details")
        origins = file_time_origins(details) if isinstance(details, dict) else {}
        if not origins:
            yield row
            continue
        shown = change(row)
        fields = shown["details"]
        labels = {
            key: EVIDENCE_TIME_TEXT if fields.get(key) == EVIDENCE_ORIGIN or (recorded_times and not is_copy_time(fields, name))
            else COPY_TIME_TEXT
            for name, key in origins.items()
        }
        yield {**shown, "details": {**fields, **labels}}


def _display_time(row: Mapping[str, object], zone: dt.tzinfo) -> str | None:
    """The time the console's list shows for ``row``, in ``zone``; a time of the copy says so, as it is none of the evidence."""
    shown = artifact_display_time(row, zone)
    details = row.get("details")
    if shown and isinstance(details, Mapping) and details.get("timestamp") and details.get(TIMESTAMP_ORIGIN_KEY) == COPY_TIME_TEXT:
        return f"{shown} (사본의 시각)"
    return shown


def build_run_artifact_export(
    store: RunJobStore,
    run_id: str,
    *,
    generated_by: str | None,
    progress: Callable[[int], None] | None = None,
    tz: str | None = None,
) -> dict[str, object]:
    """The workbook of :func:`_write_workbook`, whose file times are those the console's lists show."""
    job = get_finished_job(store, run_id)
    with file_time_change(EvidenceFileTimes.of_run(store, run_id)) as change:
        return _write_workbook(store, job, generated_by=generated_by, progress=progress, change=change, tz=tz)


def _write_workbook(
    store: RunJobStore,
    job: RunJob,
    *,
    generated_by: str | None,
    progress: Callable[[int], None] | None,
    change: RowChange,
    tz: str | None,
) -> dict[str, object]:
    """Export every artifact of the run into one workbook + hash manifest (core/artifact_export.py).

    Reuses the run's own ``artifacts_<kind>`` outputs and their JSONL-backed row streams
    (``core.artifact_profiles.iter_artifact_output_rows``) so a run with hundreds of thousands
    of rows across many types never loads them all into memory at once — the same streaming
    reader the search/listing routes already use for one type at a time.
    """
    from ....core.artifact_export import (
        ARTIFACT_EXPORT_MANIFEST_NAME,
        ArtifactTypeSource,
        build_artifact_export_workbook,
        build_cover_fields,
        infer_header_pairs,
        rows_with_detail_columns,
        rows_with_evidence_paths,
        with_evidence_paths,
        write_artifact_export_manifest,
    )
    from ....core.artifact_profiles import (
        MissingRecordsError,
        read_artifact_output_head,
        resolve_records_path,
    )
    from ....core.json_stream import JsonStreamError
    from ....core.report_sections import lacking_evidence
    from ....core.run_summary_file import OUTPUTS_LEFT_OUT
    from ..helpers import default_artifact_export_path, served_run_output_dir

    display_zone = parse_tz(tz)[0] if tz else None
    run_id = job.run_id
    display = EvidenceDisplay.for_run(job.summary)
    outputs = job.summary.get("outputs")
    outputs = outputs if isinstance(outputs, Mapping) else {}
    output_dir = served_run_output_dir(job)

    type_sources: list[ArtifactTypeSource] = []
    unread: list[str] = []
    total_rows = 0
    for output_name in (*(job.summary.get(OUTPUTS_LEFT_OUT) or ()), *outputs):  # type: ignore[misc]
        if not str(output_name).startswith("artifacts_"):
            continue
        kind = str(output_name).removeprefix("artifacts_")
        try:
            path = store.output_path(run_id, str(output_name))
        except PermissionError:
            unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 파일이라 읽지 않음")
            continue
        except FileNotFoundError:
            unread.append(f"{kind}: 파일 없음")
            continue
        # WHY: legacy inline evidence can lack a row count and only later records may have
        # matched_rules or ioc_hits. Count the stream and keep just its keys before writing headers.
        fields: set[str] = set()
        detail_rows: Counter[str] = Counter()
        head: Mapping[str, object] = {}
        row_count = invalid = first_invalid = 0

        recorded_times = job.file_times_recorded

        def note_invalid(line: int) -> None:
            nonlocal invalid, first_invalid
            invalid += 1
            if invalid == 1:
                first_invalid = line

        try:
            head = read_artifact_output_head(path)
            try:
                records = resolve_records_path(head, path)
            except PermissionError:
                unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 행 파일이라 읽지 않음")
                continue
            for row_count, row in enumerate(_with_file_times(_export_rows(path, head, records, note_invalid), change, recorded_times=job.file_times_recorded), start=1):
                details = row.get("details")
                if isinstance(details, Mapping):
                    detail_rows.update(details.keys())
                    if details.get("source_file_mtime_origin") == EVIDENCE_TIME_TEXT:
                        recorded_times = True
                        detail_rows["source_file_mtime_origin"] -= 1
                    row = {key: None for key in row if key != "details"}
                fields.update(row)
                if progress is not None and row_count % 5000 == 0:
                    progress(0)  # WHY: allow cancellation while scanning evidence before any rows are written.
        except MissingRecordsError as exc:
            unread.append(f"{kind}: 기록된 {exc.recorded:,}행 중 {row_count:,}행만 읽음")
        except (JsonStreamError, UnicodeDecodeError, OSError) as exc:
            # WHY: one damaged artifact output must not stop the export; the rows before the damage go in and the cover names the output.
            unread.append(f"{kind}: {row_count}행까지만 읽음 ({type(exc).__name__})")
        if invalid:
            unread.append(f"{kind}: {row_count:,}행 읽음, JSONL {invalid:,}행 판독 불가 (첫 위치: {first_invalid:,}번째 줄)")
        if not row_count:
            continue
        type_id = str(head.get("kind") or kind)
        header_pairs = with_evidence_paths(infer_header_pairs(dict.fromkeys(fields), detail_rows, recorded_times=recorded_times), extracted=bool(display.stage))
        shown_rows = _with_file_times(_export_rows(path, head, records), change, recorded_times=job.file_times_recorded)
        if display_zone is not None:
            header_pairs.insert(0, ("_display_time", f"표시 시각 ({tz})"))
            shown_rows = ({**row, "_display_time": _display_time(row, display_zone)} for row in shown_rows)
        rows = rows_with_evidence_paths(rows_with_detail_columns(shown_rows, header_pairs), display)
        type_sources.append(ArtifactTypeSource(type_id, rows, row_count, header_pairs))
        total_rows += row_count

    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    recorded = case_of_run(store, run_id, job)
    case = case_identity(recorded.details, recorded.evidence)
    cover = build_cover_fields(
        run_id=run_id,
        case_id=" ".join(filter(None, (case.get("case_number"), case.get("case_name")))) or str(job.summary.get("case_id") or run_id),
        generated_at=generated_at,
        generated_by=generated_by,
        total_rows=total_rows,
        time_zone_label=f"표시 시각: {tz}, 원본 시각은 별도 열" if tz else f"행마다 다를 수 있음, 증거의 시간대: {evidence_timezone(job.summary) or '증거에서 확인되지 않음'}",
        evidence_name=" ".join(filter(None, (case.get("evidence_number"), case.get("evidence_name")))) or display.evidence,
        evidence_integrity_state=_integrity_state(job.summary, load_run_audit(output_dir)),
    )
    cover["읽지 못한 산출물"] = "; ".join(unread) or "없음"
    cover["증거에서 읽지 못한 자료"] = " / ".join(lacking_evidence(job.summary)) or "기록된 것 없음"
    output_path = default_artifact_export_path(store, run_id)
    # WHY: the background artifact-export job (analysis_kinds.py) reads this per-row callback to advance its progress.
    manifest_path = output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)
    # WHY: a cancelled or failed export must leave the earlier evidence workbook with its own hash list.
    with staged_files([output_path, manifest_path]) as (staged_workbook, staged_manifest):
        stats = build_artifact_export_workbook(staged_workbook, cover=cover, type_sources=type_sources, progress=progress)
        write_artifact_export_manifest(staged_manifest, [staged_workbook])
        if progress is not None:
            progress(total_rows)
    write_audit_record(
        audit_path_for(output_path),
        command="artifact-export",
        options={"generated_by": generated_by},
        input_files=[],
        output_files=[("artifact-export-xlsx", output_path), ("artifact-export-manifest", manifest_path)],
    )
    return {
        "output": str(output_path),
        "manifest": str(manifest_path),
        "generated_at": generated_at,
        "generated_by": generated_by,
        "stats": stats,
        "unread_outputs": unread,
    }
