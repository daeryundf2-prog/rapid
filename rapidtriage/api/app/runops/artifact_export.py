"""Artifact export workbook of a run and its hash manifest."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Mapping

from ....core.audit import audit_path_for, staged_files, write_audit_record
from ....core.evidence_display import EvidenceDisplay
from ....core.jobs import RunJobStore
from ....core.report_evidence import file_name, source_parts
from ....core.report_run_record import (
    HASH_STATUS_TEXT,
    UNKNOWN,
    load_run_audit,
    mapping,
    rows,
)
from ..finished_runs import get_finished_job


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


def _time_basis_label(summary: Mapping[str, object]) -> str:
    """표지 time basis: each row keeps the zone its own time column records, and the evidence
    system's zone is named as the run recorded it (``disclosures.timezone``)."""
    evidence = mapping(mapping(mapping(summary.get("disclosures")).get("timezone")).get("evidence_timezone"))
    name = evidence.get("name") or evidence.get("label")
    offset = evidence.get("utc_offset")
    zone = f"{name} ({offset})" if name and offset else str(name or offset or UNKNOWN)
    return f"행마다 다름(각 행의 시각 열에 적힌 시간대, 열 이름에 UTC가 있으면 UTC). 증거 시스템 시간대: {zone}"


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
        build_cover_fields,
        flatten_artifact_row,
        infer_header_pairs,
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
    from ..helpers import default_artifact_export_path, served_run_output_dir

    job = get_finished_job(store, run_id)
    display = EvidenceDisplay.for_run(job.summary)
    outputs = job.summary.get("outputs")
    outputs = outputs if isinstance(outputs, Mapping) else {}
    output_dir = served_run_output_dir(job)

    type_sources: list[ArtifactTypeSource] = []
    unread: list[str] = []
    total_rows = 0
    for output_name in outputs:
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
        head: Mapping[str, object] = {}
        row_count = 0
        try:
            head = read_artifact_output_head(path)
            records = resolve_records_path(head, path)
            if records is not None and not records.resolve().is_relative_to(output_dir):
                unread.append(f"{kind}: 처리 작업 결과 폴더 밖의 행 파일이라 읽지 않음")
                continue
            for row_count, row in enumerate(iter_artifact_output_rows(path), start=1):
                fields.update(flatten_artifact_row(row))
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
        header_pairs = with_evidence_paths(infer_header_pairs(dict.fromkeys(fields)), extracted=bool(display.stage))
        rows = rows_with_evidence_paths(map(flatten_artifact_row, iter_artifact_output_rows(path)), display)
        type_sources.append(ArtifactTypeSource(type_id, rows, row_count, header_pairs))
        total_rows += row_count

    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    cover = build_cover_fields(
        run_id=run_id,
        case_id=str(job.summary.get("case_id") or run_id),
        generated_at=generated_at,
        generated_by=generated_by,
        total_rows=total_rows,
        time_zone_label=_time_basis_label(job.summary),
        evidence_name=display.evidence,
        evidence_integrity_state=_integrity_state(job.summary, load_run_audit(output_dir)),
    )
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
        "generated_at": generated_at,
        "generated_by": generated_by,
        "stats": stats,
        "unread_outputs": unread,
    }
