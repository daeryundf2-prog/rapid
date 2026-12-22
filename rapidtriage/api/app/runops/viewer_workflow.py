"""Viewer workflow validation of a completed run: source candidates, routes and item coverage."""

from __future__ import annotations

import mimetypes
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import quote

from ....core.jobs import RunJobStore, is_relative_to
from ....core.source_paths import (
    candidate_source_paths,
    source_path_resolution_diagnostics,
)
from ..constants import (
    IMAGE_GALLERY_DEFAULT_LIMIT,
    RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT,
    RUN_VIEWER_WORKFLOW_REQUIRED_ROUTES,
    RUN_VIEWER_WORKFLOW_VALIDATION_VERSION,
    SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS,
    STAGE10_CAPABILITY_SPECS,
    VIRTUAL_TABLE_ROW_LIMIT,
)
from ..email import first_email_attachment_count
from ..helpers import allowed_source_roots, get_job, stable_payload_sha256
from ..media import collect_media_transcript_sidecars
from ..sqlite import first_sqlite_table_name
from ..viewer_core import (
    build_run_viewer_route_coverage,
    build_run_viewer_workflow_accuracy_gates,
    build_workbench_large_result_evidence,
    build_workbench_smoke_contract,
    collect_bounded_viewer_candidate_path_strings,
    run_viewer_candidate_sort_key,
    source_stage10_capability_matrix,
    source_viewer_family,
    source_viewer_family_for_path,
    stage10_viewer_item_number,
)


def build_run_viewer_workflow_validation(
    store: RunJobStore,
    run_id: str,
    run_summary: Mapping[str, object],
) -> dict[str, object]:
    """Summarize source-viewer route coverage for one completed run."""
    candidates, candidate_diagnostics = collect_run_viewer_workflow_source_candidates(
        store,
        run_id,
        run_summary,
    )
    allowed_roots = allowed_source_roots(dict(run_summary), job=get_job(store, run_id))
    source_rows = [
        build_run_viewer_source_validation_row(
            run_id=run_id,
            source_path=source_path,
            allowed_roots=allowed_roots,
        )
        for source_path in candidates
    ]
    route_coverage_by_id = build_run_viewer_route_coverage(source_rows)
    item_coverage = build_run_viewer_item_coverage(source_rows, route_coverage_by_id=route_coverage_by_id)
    family_counts: dict[str, int] = {}
    for row in source_rows:
        family = str(row.get("viewer_family") or "unknown")
        family_counts[family] = family_counts.get(family, 0) + 1
    smoke_contract = build_workbench_smoke_contract()
    large_result_evidence = build_workbench_large_result_evidence(record_count=100_000)
    core_accuracy_gates = build_run_viewer_workflow_accuracy_gates(item_coverage)
    payload: dict[str, object] = {
        "command": "viewer-workflow-validation",
        "profile_version": RUN_VIEWER_WORKFLOW_VALIDATION_VERSION,
        "commercial_batch_id": "commercial-uplift-051-060",
        "item_numbers": list(range(51, 61)),
        "run_id": run_id,
        "summary_path": str(run_summary.get("outputs", {}).get("summary") or "")
        if isinstance(run_summary.get("outputs"), Mapping)
        else "",
        "candidate_summary": {
            "total_candidate_count": len(source_rows),
            "candidate_limit": RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT,
            "viewer_family_counts": family_counts,
            "candidate_collection": candidate_diagnostics,
        },
        "source_viewer_rows": source_rows,
        "route_coverage": list(route_coverage_by_id.values()),
        "route_coverage_by_id": route_coverage_by_id,
        "item_coverage": item_coverage,
        "browser_e2e_contract": {
            "profile_version": "viewer-workflow-browser-e2e-contract-v1",
            "workbench_smoke_contract_hash": smoke_contract["manifest_sha256"],
            "required_routes": list(RUN_VIEWER_WORKFLOW_REQUIRED_ROUTES),
            "required_actions": [
                "open result row",
                "open source preview",
                "open specialized viewer route when applicable",
                "save review state",
                "pin compare candidate",
                "export citation or report candidate",
            ],
            "external_browser_run_required": True,
        },
        "large_data_controls": {
            "source_candidate_collection_bounded": True,
            "source_candidate_limit": RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT,
            "inline_preview_bounded": True,
            "specialized_routes_are_cursor_or_range_bounded": True,
            "virtualized_table_row_limit": VIRTUAL_TABLE_ROW_LIMIT,
            "large_result_evidence_hash": large_result_evidence["evidence_manifest_hash"],
            "browser_trace_attached": False,
        },
        "core_accuracy_gates": core_accuracy_gates,
        "reportability_decision": {
            "decision": "viewer-workflow-validation-is-routing-proof-not-commercial-certification",
            "allowed_use": "single-run-review-route-and-source-locator-qc",
            "required_before_report": [
                "open source row and verify locator/hash",
                "save review state for selected evidence",
                "attach viewer-specific manifest for cited rows",
                "run external browser e2e and trusted viewer corpus before commercial-grade claim",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "browser-e2e-viewer-route-run-required",
            "trusted-viewer-corpus-diff-required",
            "persistent-review-server-and-conflict-tests-required",
            "large-file-real-browser-performance-trace-required",
        ],
    }
    payload["manifest_hash"] = stable_payload_sha256(payload)
    return payload


def collect_run_viewer_workflow_source_candidates(
    store: RunJobStore,
    run_id: str,
    run_summary: Mapping[str, object],
) -> tuple[list[Path], dict[str, object]]:
    allowed_roots = allowed_source_roots(dict(run_summary), job=get_job(store, run_id))
    raw_paths: list[str] = []
    load_errors: list[str] = []
    try:
        files_payload = store.read_output(run_id, "files")
    except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError) as exc:
        files_payload = {}
        load_errors.append(f"files:{exc.__class__.__name__}")
    candidates = files_payload.get("candidates") if isinstance(files_payload, Mapping) else None
    if isinstance(candidates, Sequence) and not isinstance(candidates, (str, bytes)):
        for candidate in candidates:
            if not isinstance(candidate, Mapping):
                continue
            raw_path = str(candidate.get("path") or "")
            if raw_path:
                raw_paths.append(raw_path)
    docs_payload: Mapping[str, object] = {}
    try:
        docs_payload = store.read_output(run_id, "docs")
    except (KeyError, RuntimeError, PermissionError, FileNotFoundError, OSError) as exc:
        load_errors.append(f"docs:{exc.__class__.__name__}")
    doc_rows = docs_payload.get("results") if isinstance(docs_payload, Mapping) else None
    if isinstance(doc_rows, Sequence) and not isinstance(doc_rows, (str, bytes)):
        for row in doc_rows:
            if not isinstance(row, Mapping):
                continue
            raw_path = str(row.get("path") or "")
            if raw_path:
                raw_paths.append(raw_path)
    supplemental_paths, supplemental_scan = collect_bounded_viewer_candidate_path_strings(
        allowed_roots,
        existing_raw_paths=raw_paths,
    )
    raw_paths.extend(supplemental_paths)

    deduped: list[Path] = []
    skipped_outside_roots = 0
    missing_files = 0
    for raw_path in raw_paths:
        resolved: Path | None = None
        for candidate in candidate_source_paths(raw_path, allowed_roots):
            if not any(is_relative_to(candidate, root) for root in allowed_roots):
                continue
            if candidate.is_file():
                resolved = candidate
                break
        if resolved is None:
            scoped = [
                candidate
                for candidate in candidate_source_paths(raw_path, allowed_roots)
                if any(is_relative_to(candidate, root) for root in allowed_roots)
            ]
            if scoped:
                missing_files += 1
            else:
                skipped_outside_roots += 1
            continue
        if resolved not in deduped:
            deduped.append(resolved)

    ranked = sorted(deduped, key=run_viewer_candidate_sort_key)
    selected: list[Path] = []
    selected_families: set[str] = set()
    for source_path in ranked:
        family = source_viewer_family_for_path(source_path)
        if family in selected_families:
            continue
        selected.append(source_path)
        selected_families.add(family)
        if len(selected) >= RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT:
            break
    for source_path in ranked:
        if len(selected) >= RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT:
            break
        if source_path not in selected:
            selected.append(source_path)

    diagnostics = {
        "profile_version": "run-viewer-source-candidate-collection-v1",
        "raw_path_count": len(raw_paths),
        "deduped_candidate_count": len(deduped),
        "selected_candidate_count": len(selected),
        "candidate_limit": RUN_VIEWER_WORKFLOW_CANDIDATE_LIMIT,
        "allowed_roots": [str(root) for root in allowed_roots],
        "skipped_outside_allowed_roots": skipped_outside_roots,
        "missing_file_count": missing_files,
        "load_errors": load_errors,
        "supplemental_root_scan": supplemental_scan,
        "bounded": True,
    }
    diagnostics["collection_hash"] = stable_payload_sha256(diagnostics)
    return selected, diagnostics


def build_run_viewer_source_validation_row(
    *,
    run_id: str,
    source_path: Path,
    allowed_roots: Sequence[Path],
) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    viewer_family = source_viewer_family(source_path, suffix=suffix, mime_type=mime_type)
    quoted_path = quote(str(source_path))
    matrix = source_stage10_capability_matrix(
        run_id=run_id,
        source_path=source_path,
        quoted_path=quoted_path,
        viewer_family=viewer_family,
    )
    stat = source_path.stat()
    route_rows = build_run_viewer_route_rows(
        run_id=run_id,
        source_path=source_path,
        viewer_family=viewer_family,
    )
    source_resolution = source_path_resolution_diagnostics(str(source_path), allowed_roots)
    return {
        "source_path": str(source_path),
        "source_name": source_path.name,
        "extension": suffix,
        "mime_type": mime_type,
        "size": stat.st_size,
        "viewer_family": viewer_family,
        "primary_item_number": stage10_viewer_item_number(viewer_family),
        "source_exists": True,
        "source_preview_url": f"/api/runs/{run_id}/source-preview?path={quoted_path}",
        "source_file_url": f"/api/runs/{run_id}/source-file?path={quoted_path}",
        "source_locator_validation": {
            "profile_version": "source-locator-run-validation-v1",
            "status": "resolved-inside-allowed-root"
            if source_resolution["status"] == "matched"
            else "source-resolution-needs-review",
            "path_resolution_status": source_resolution["status"],
            "inside_allowed_root_count": source_resolution["inside_allowed_root_count"],
            "existing_file_count": source_resolution["existing_file_count"],
            "source_locator_hash": stable_payload_sha256(
                {
                    "run_id": run_id,
                    "source_path": str(source_path),
                    "viewer_family": viewer_family,
                    "size": stat.st_size,
                }
            ),
        },
        "stage10_capability_matrix_hash": stable_payload_sha256(matrix),
        "routes": route_rows,
    }


def build_run_viewer_route_rows(
    *,
    run_id: str,
    source_path: Path,
    viewer_family: str,
) -> list[dict[str, object]]:
    quoted_path = quote(str(source_path))
    rows: list[dict[str, object]] = [
        {
            "route_id": "source-preview",
            "item_numbers": [51, 52],
            "url": f"/api/runs/{run_id}/source-preview?path={quoted_path}",
            "sample_ready": True,
            "purpose": "Open the adaptive source viewer and review/compare controls.",
        },
        {
            "route_id": "source-hex-range",
            "item_numbers": [53],
            "url": f"/api/runs/{run_id}/source-hex-range?path={quoted_path}&offset=0&length=256&include_hashes=true",
            "sample_ready": True,
            "purpose": "Export a bounded byte-range citation package.",
        },
    ]
    if viewer_family == "sqlite-table-preview":
        table_name = first_sqlite_table_name(source_path)
        rows.append(
            {
                "route_id": "source-sqlite-table",
                "item_numbers": [54],
                "url": f"/api/runs/{run_id}/source-sqlite-table?path={quoted_path}&table={quote(table_name)}&offset=0&limit=100"
                if table_name
                else f"/api/runs/{run_id}/source-sqlite-table?path={quoted_path}&table={{table}}&offset=0&limit=100",
                "sample_ready": bool(table_name),
                "purpose": "Open a read-only paged SQLite table view.",
                "route_parameter_source": "first_table" if table_name else "analyst-selected-table-required",
            }
        )
    if viewer_family == "email-thread-preview":
        attachment_count = first_email_attachment_count(source_path)
        rows.append(
            {
                "route_id": "source-email-attachment",
                "item_numbers": [55],
                "url": f"/api/runs/{run_id}/source-email-attachment?path={quoted_path}&message_index=1&attachment_index=1",
                "sample_ready": attachment_count > 0,
                "purpose": "Open a bounded email attachment proof package when an attachment exists.",
                "attachment_count": attachment_count,
            }
        )
    if viewer_family == "image-gallery-preview":
        rows.extend(
            [
                {
                    "route_id": "source-image-gallery",
                    "item_numbers": [56],
                    "url": f"/api/runs/{run_id}/source-image-gallery?path={quoted_path}&offset=0&limit={IMAGE_GALLERY_DEFAULT_LIMIT}",
                    "sample_ready": True,
                    "purpose": "Open nearby-image review and gallery triage.",
                },
                {
                    "route_id": "source-ocr-queue",
                    "item_numbers": [58],
                    "url": f"/api/runs/{run_id}/source-ocr-queue?path={quoted_path}&max_items={SOURCE_OCR_QUEUE_DEFAULT_MAX_ITEMS}",
                    "sample_ready": True,
                    "purpose": "Open OCR work queue candidates around the selected image.",
                },
                {
                    "route_id": "source-ocr-translation",
                    "item_numbers": [59],
                    "url": f"/api/runs/{run_id}/source-ocr-translation?path={quoted_path}&include_text=true",
                    "sample_ready": True,
                    "purpose": "Open side-by-side OCR and translation review.",
                },
            ]
        )
    if viewer_family == "media-preview":
        sidecar_count = len(collect_media_transcript_sidecars(source_path))
        rows.append(
            {
                "route_id": "source-media-cue",
                "item_numbers": [57],
                "url": f"/api/runs/{run_id}/source-media-cue?path={quoted_path}&sidecar_index=1&cue_index=1&include_source_hashes=true",
                "sample_ready": sidecar_count > 0,
                "purpose": "Open a selected transcript cue citation package.",
                "sidecar_count": sidecar_count,
            }
        )
    for row in rows:
        row["route_hash"] = stable_payload_sha256(
            {
                "route_id": row["route_id"],
                "url": row["url"],
                "source_path": str(source_path),
            }
        )
    return rows


def build_run_viewer_item_coverage(
    source_rows: Sequence[Mapping[str, object]],
    *,
    route_coverage_by_id: Mapping[str, object],
) -> list[dict[str, object]]:
    route_to_items = {
        "source-preview": [51, 52],
        "source-hex-range": [53],
        "source-sqlite-table": [54],
        "source-email-attachment": [55],
        "source-image-gallery": [56],
        "source-media-cue": [57],
        "source-ocr-queue": [58],
        "source-ocr-translation": [59],
    }
    item_counts = {item: 0 for item in range(51, 61)}
    item_sample_ready = {item: 0 for item in range(51, 61)}
    for route_id, items in route_to_items.items():
        coverage = route_coverage_by_id.get(route_id)
        if not isinstance(coverage, Mapping):
            continue
        for item in items:
            item_counts[item] += int(coverage.get("candidate_count") or 0)
            item_sample_ready[item] += int(coverage.get("sample_ready_count") or 0)
    duplicate_group_count = 0
    for row in source_rows:
        if source_viewer_family_for_path(Path(str(row.get("source_path") or ""))) in {
            "document-text-preview",
            "text-or-hex-preview",
            "json-structured-preview",
            "xml-structured-preview",
        }:
            duplicate_group_count += 1
    item_counts[60] = duplicate_group_count
    item_sample_ready[60] = duplicate_group_count
    labels = {int(spec["item_number"]): str(spec["label"]) for spec in STAGE10_CAPABILITY_SPECS}
    rows: list[dict[str, object]] = []
    for item in range(51, 61):
        row = {
            "item_number": item,
            "gap_id": f"#{item}",
            "label": labels[item],
            "implemented": True,
            "candidate_count": item_counts[item],
            "sample_ready_count": item_sample_ready[item],
            "validated_in_this_run": item_sample_ready[item] > 0,
            "commercial_grade_ready": False,
        }
        row["coverage_hash"] = stable_payload_sha256(row)
        rows.append(row)
    return rows
