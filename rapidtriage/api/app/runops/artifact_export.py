"""Artifact export workbook of a run and its hash manifest."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Callable, Mapping

from ....core.audit import audit_path_for, staged_files, write_audit_record
from ....core.evidence_display import EvidenceDisplay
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
from ..finished_runs import get_finished_job
from ..helpers import served_run_output_dir
from .submission import case_of_run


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


def run_export_cover(
    store: RunJobStore, run_id: str, job: RunJob, *, generated_by: str | None, total_rows: int, scope: str = "전체 아티팩트"
) -> dict[str, object]:
    """The cover of an export of rows of the run: which case and evidence, by whom, and what the run could not read."""
    from ....core.artifact_export import build_cover_fields
    from ....core.report_sections import lacking_evidence

    recorded = case_of_run(store, run_id, job)
    case = case_identity(recorded.details, recorded.evidence)
    cover = build_cover_fields(
        run_id=run_id,
        case_id=" ".join(filter(None, (case.get("case_number"), case.get("case_name")))) or str(job.summary.get("case_id") or run_id),
        generated_at=dt.datetime.now(dt.timezone.utc).isoformat(),
        generated_by=generated_by,
        total_rows=total_rows,
        time_zone_label=f"행마다 다를 수 있음, 증거의 시간대: {evidence_timezone(job.summary) or '증거에서 확인되지 않음'}",
        evidence_name=" ".join(filter(None, (case.get("evidence_number"), case.get("evidence_name")))) or EvidenceDisplay.for_run(job.summary).evidence,
        evidence_integrity_state=_integrity_state(job.summary, load_run_audit(served_run_output_dir(job))),
        scope=scope,
    )
    cover["증거에서 읽지 못한 자료"] = " / ".join(lacking_evidence(job.summary)) or "기록된 것 없음"
    return cover


def build_run_artifact_export(
    store: RunJobStore,
    run_id: str,
    *,
    generated_by: str | None,
    progress: Callable[[int], None] | None = None,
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
        infer_header_pairs,
        rows_with_detail_columns,
        rows_with_evidence_paths,
        with_evidence_paths,
        write_artifact_export_manifest,
    )
    from ....core.artifact_profiles import (
        MissingRecordsError,
        iter_artifact_output_rows,
        read_artifact_output_head,
        resolve_records_path,
    )
    from ....core.json_stream import JsonStreamError
    from ....core.run_summary_file import OUTPUTS_LEFT_OUT
    from ..helpers import default_artifact_export_path

    job = get_finished_job(store, run_id)
    display = EvidenceDisplay.for_run(job.summary)
    outputs = job.summary.get("outputs")
    outputs = outputs if isinstance(outputs, Mapping) else {}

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
        row_count = 0
        try:
            head = read_artifact_output_head(path)
            try:
                resolve_records_path(head, path)
            except PermissionError:
                unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 행 파일이라 읽지 않음")
                continue
            for row_count, row in enumerate(iter_artifact_output_rows(path), start=1):
                details = row.get("details")
                if isinstance(details, Mapping):
                    detail_rows.update(details.keys())
                    row = {key: None for key in row if key != "details"}
                fields.update(row)
                if progress is not None and row_count % 5000 == 0:
                    progress(0)  # WHY: allow cancellation while scanning evidence before any rows are written.
        except MissingRecordsError as exc:
            unread.append(f"{kind}: 기록된 {exc.recorded:,}행 중 {exc.given:,}행만 읽음")
        except (JsonStreamError, UnicodeDecodeError, OSError) as exc:
            # WHY: one damaged artifact output must not stop the export; the rows before the damage go in and the cover names the output.
            unread.append(f"{kind}: {row_count}행까지만 읽음 ({type(exc).__name__})")
        if not row_count:
            continue
        type_id = str(head.get("kind") or kind)
        header_pairs = with_evidence_paths(infer_header_pairs(dict.fromkeys(fields), detail_rows, recorded_times=job.file_times_recorded), extracted=bool(display.stage))
        rows = rows_with_evidence_paths(rows_with_detail_columns(iter_artifact_output_rows(path), header_pairs), display)
        type_sources.append(ArtifactTypeSource(type_id, rows, row_count, header_pairs))
        total_rows += row_count

    cover = run_export_cover(store, run_id, job, generated_by=generated_by, total_rows=total_rows)
    cover["읽지 못한 산출물"] = "; ".join(unread) or "없음"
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
        "generated_at": cover["내보낸 시각"],
        "generated_by": generated_by,
        "stats": stats,
        "unread_outputs": unread,
    }
