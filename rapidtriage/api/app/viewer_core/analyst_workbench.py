"""Analyst workbench profile and the stage 10 capability matrix."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.evidence_text import quote_path as quote
from ..constants import (
    HEX_PREVIEW_MAX_BYTES,
    STAGE10_CAPABILITY_SPECS,
    STAGE10_VIEWER_ITEM_BY_FAMILY,
    STRUCTURED_PREVIEW_MAX_BYTES,
)
from ..helpers import stable_payload_sha256
from .families import source_viewer_family


def source_analyst_workbench_profile(
    *,
    run_id: str,
    source_path: Path,
    suffix: str,
    mime_type: str,
    max_chars: int,
) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    viewer_family = source_viewer_family(source_path, suffix=suffix, mime_type=mime_type)
    stage10_matrix = source_stage10_capability_matrix(
        run_id=run_id,
        source_path=source_path,
        quoted_path=quoted_path,
        viewer_family=viewer_family,
    )
    return {
        "profile_version": "analyst-workbench-source-review-v1",
        "commercial_batch_id": "commercial-uplift-051-060",
        "item_numbers": list(range(51, 61)),
        "source_path": str(source_path),
        "viewer_family": viewer_family,
        "workflow_contract": {
            "current_file_search": {
                "implemented": True,
                "supporting_capability": "current-file-verification-search",
                "url": f"/api/runs/{run_id}/source-search?path={quoted_path}",
                "bounded": True,
            },
            "specialized_viewer": {
                "implemented": True,
                "item_number": stage10_viewer_item_number(viewer_family),
                "viewer_family": viewer_family,
                "metadata_hidden_by_default": True,
                "max_inline_text_chars": max_chars,
                "specialization_profile": "source-viewer-specialization-v1",
            },
            "review_board": {
                "implemented": True,
                "item_number": 51,
                "fields": ["status", "verification_status", "tags", "note", "assignee", "priority", "include_in_report"],
            },
            "compare_workflow": {
                "implemented": True,
                "item_number": 52,
                "max_pinned_items": 3,
                "supports": ["A/B/C pinned evidence", "bounded text diff", "hash comparison"],
            },
            "hex_viewer": {
                "implemented": True,
                "item_number": 53,
                "available_when": "binary-or-large-text-fallback",
            },
            "sqlite_viewer": {
                "implemented": viewer_family == "sqlite-table-preview",
                "item_number": 54,
                "endpoint": "/api/runs/{run_id}/source-sqlite-table",
            },
            "email_viewer": {
                "implemented": viewer_family == "email-thread-preview",
                "item_number": 55,
                "endpoint": "/api/runs/{run_id}/source-email-attachment",
            },
            "image_gallery": {
                "implemented": viewer_family == "image-gallery-preview",
                "item_number": 56,
                "endpoint": "/api/runs/{run_id}/source-image-gallery",
            },
            "media_transcript": {
                "implemented": viewer_family == "media-preview",
                "item_number": 57,
                "endpoint": "/api/runs/{run_id}/source-media-cue",
            },
            "ocr_queue": {
                "implemented": True,
                "item_number": 58,
                "endpoint": "/api/runs/{run_id}/source-ocr-queue",
            },
            "korean_ocr_translation": {
                "implemented": True,
                "item_number": 59,
                "endpoint": "/api/runs/{run_id}/source-ocr-translation",
            },
            "dedup_review": {
                "implemented": True,
                "item_number": 60,
                "source": "analysis_analyst_review_profile.dedup_review",
            },
        },
        "stage10_capability_matrix": stage10_matrix,
        "stage10_capability_matrix_hash": stable_payload_sha256(stage10_matrix),
        "large_data_controls": {
            "inline_preview_bounded": True,
            "structured_preview_max_bytes": STRUCTURED_PREVIEW_MAX_BYTES,
            "hex_preview_max_bytes": HEX_PREVIEW_MAX_BYTES,
            "full_file_download_is_explicit_action": True,
            "large_result_navigation": "cursor-or-bounded-preview-required",
            "dedup_collapse_expected": True,
        },
        "reportability_decision": {
            "decision": "review-workbench-output-requires-source-citation-before-report",
            "allowed_use": "single-case-source-verification-workbench",
            "required_before_report": [
                "save review decision for report candidates",
                "compute source hash where needed",
                "preserve citation, locator, and parser/viewer limitation",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "browser-e2e-workbench-validation-required",
            "persistent-compare-notes-not-yet-implemented",
            "role-based-review-server-not-yet-implemented",
            "trusted-viewer-and-dedup-corpus-required",
        ],
    }


def stage10_viewer_item_number(viewer_family: str) -> int:
    return STAGE10_VIEWER_ITEM_BY_FAMILY.get(viewer_family, 53)


def source_stage10_capability_matrix(
    *,
    run_id: str,
    source_path: Path,
    quoted_path: str,
    viewer_family: str,
) -> dict[str, object]:
    """Expose the #51-#60 review/viewer workbench as one UI contract."""
    entries = [
        stage10_capability_entry_from_spec(
            spec,
            run_id=run_id,
            quoted_path=quoted_path,
            viewer_family=viewer_family,
        )
        for spec in STAGE10_CAPABILITY_SPECS
    ]
    implemented_count = sum(1 for entry in entries if entry["implemented"])
    primary_count = sum(1 for entry in entries if entry["primary_for_current_source"])
    return {
        "profile_version": "stage10-review-viewer-capability-matrix-v1",
        "commercial_batch_id": "commercial-uplift-051-060",
        "source_path": str(source_path),
        "source_name": source_path.name,
        "viewer_family": viewer_family,
        "implemented_count": implemented_count,
        "primary_for_current_source_count": primary_count,
        "capability_count": len(entries),
        "entries": entries,
        "reportability_decision": {
            "decision": "do-not-claim-stage10-commercial-grade-without-trusted-viewer-corpora",
            "allowed_use": "single-case-review-viewer-navigation-contract",
            "required_before_report": [
                "save review mark and source locator",
                "compute source hash or record why not",
                "attach viewer-specific citation manifest",
                "disclose unsupported native recovery or corpus gaps",
            ],
        },
    }


def stage10_capability_entry_from_spec(
    spec: Mapping[str, object],
    *,
    run_id: str,
    quoted_path: str,
    viewer_family: str,
) -> dict[str, object]:
    route_template = spec.get("route_template")
    route = (
        str(route_template).format(run_id=run_id, quoted_path=quoted_path)
        if isinstance(route_template, str)
        else None
    )
    primary_families = spec.get("primary_families")
    primary = isinstance(primary_families, tuple) and viewer_family in primary_families
    return stage10_capability_entry(
        int(spec["item_number"]),
        str(spec["label"]),
        implemented=True,
        primary=primary,
        route=route,
        evidence_refs=tuple(str(item) for item in spec.get("evidence_refs", ())),
        blockers=tuple(str(item) for item in spec.get("blockers", ())),
    )


def stage10_capability_entry(
    item_number: int,
    label: str,
    *,
    implemented: bool,
    primary: bool,
    route: str | None,
    evidence_refs: Sequence[str],
    blockers: Sequence[str],
) -> dict[str, object]:
    return {
        "item_number": item_number,
        "gap_id": f"#{item_number}",
        "label": label,
        "implemented": implemented,
        "primary_for_current_source": primary,
        "route": route,
        "evidence_refs": list(evidence_refs),
        "commercial_grade_ready": False,
        "commercial_blockers": list(blockers),
    }
