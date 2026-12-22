"""Artifact export workbook of a run and its hash manifest."""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Mapping
from pathlib import Path

from fastapi import HTTPException

from ....core.audit import audit_path_for, write_audit_record
from ....core.jobs import RunJobStore
from ..helpers import get_job, run_not_finished_message


def _run_evidence_identity(summary: Mapping[str, object]) -> tuple[str, str]:
    """Evidence name + its integrity state (표지 sheet fields) from the run summary.

    # WHY: the run validation package (core/run_validation.py, served at
    # /api/runs/{run_id}/validation-package) already records whether the source was hash-verified;
    # this reads the same ``validation`` block the case report's accuracy gates read rather than
    # recomputing a hash here.
    """
    root = str(summary.get("root") or summary.get("scan_scope_root") or "")
    evidence_name = Path(root).name if root else ""
    validation = summary.get("validation")
    if isinstance(validation, Mapping) and validation.get("commercial_grade_ready"):
        integrity_state = "검증됨(commercial_grade_ready)"
    elif isinstance(validation, Mapping) and validation.get("validation_required"):
        integrity_state = "추가 검증 필요"
    else:
        integrity_state = "미확인"
    return evidence_name, integrity_state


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
        infer_header_pairs,
        write_artifact_export_manifest,
    )
    from ....core.artifact_profiles import (
        iter_artifact_output_rows,
        read_artifact_output_head,
    )
    from ..helpers import default_artifact_export_path

    job = get_job(store, run_id)
    if job.summary is None:
        raise HTTPException(status_code=409, detail=run_not_finished_message(job))
    outputs = job.summary.get("outputs")
    outputs = outputs if isinstance(outputs, Mapping) else {}

    type_sources: list[ArtifactTypeSource] = []
    total_rows = 0
    for output_name, raw_path in outputs.items():
        if not str(output_name).startswith("artifacts_"):
            continue
        path = Path(str(raw_path)).expanduser().resolve()
        if not path.is_file():
            continue
        head = read_artifact_output_head(path)
        # WHY: legacy inline evidence can lack a row count and only later records may have
        # matched_rules or ioc_hits. Count the stream and keep just its keys before writing headers.
        fields: set[str] = set()
        row_count = 0
        for row_count, row in enumerate(iter_artifact_output_rows(path), start=1):
            fields.update(row)
            if progress is not None and row_count % 5000 == 0:
                progress(0)  # WHY: allow cancellation while scanning evidence before any rows are written.
        if not row_count:
            continue
        type_id = str(head.get("kind") or str(output_name).removeprefix("artifacts_"))
        header_pairs = infer_header_pairs(dict.fromkeys(fields))
        rows = iter_artifact_output_rows(path)
        type_sources.append(ArtifactTypeSource(type_id, rows, row_count, header_pairs))
        total_rows += row_count

    generated_at = dt.datetime.now(dt.timezone.utc).isoformat()
    evidence_name, evidence_integrity_state = _run_evidence_identity(job.summary)
    cover = build_cover_fields(
        run_id=run_id,
        case_id=str(job.summary.get("case_id") or run_id),
        generated_at=generated_at,
        generated_by=generated_by,
        total_rows=total_rows,
        time_zone_label=str(job.summary.get("time_zone") or "UTC"),
        evidence_name=evidence_name,
        evidence_integrity_state=evidence_integrity_state,
    )
    output_path = default_artifact_export_path(store, run_id)
    # WHY: the background artifact-export job (analysis_kinds.py) reads this per-row callback to advance its progress.
    stats = build_artifact_export_workbook(output_path, cover=cover, type_sources=type_sources, progress=progress)
    manifest_path = output_path.with_name(ARTIFACT_EXPORT_MANIFEST_NAME)
    # WHY: the CSV can list only the finished workbook's digests. The audit hashes both files after the CSV closes.
    write_artifact_export_manifest(manifest_path, [output_path])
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
    }
