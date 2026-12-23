"""Source viewer actions, review workflow, evidence tray and compare profiles."""

from __future__ import annotations

import mimetypes
from pathlib import Path
from urllib.parse import quote

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.pst.msg import MSG_SUFFIXES
from ..constants import VIEWER_WORKFLOW_GAP_IDS
from ..helpers import stable_payload_sha256
from .assessment import viewer_workflow_commercial_uplift_evidence
from .families import source_viewer_family


def source_viewer_actions(run_id: str, source_path: Path) -> list[dict[str, object]]:
    quoted_path = quote(str(source_path))
    return [
        {
            "id": "download",
            "label": "Open original source",
            "url": f"/api/runs/{run_id}/source-file?path={quoted_path}",
            "purpose": "Open or download the authoritative file for manual verification.",
            "heavy": False,
        },
        {
            "id": "hash",
            "label": "Compute MD5/SHA1/SHA256",
            "url": f"/api/runs/{run_id}/source-metadata?path={quoted_path}&hash=true",
            "purpose": "Calculate submission-friendly hashes only when the analyst requests them.",
            "heavy": True,
        },
        {
            "id": "search-current-file",
            "label": "Search inside this file",
            "url": f"/api/runs/{run_id}/source-search?path={quoted_path}",
            "purpose": "Run keyword search against the current file without re-searching the whole case.",
            "heavy": False,
        },
        {
            "id": "pin-compare",
            "label": "Pin for A/B/C compare",
            "url": None,
            "purpose": "Keep this file available while opening one or two more results for side-by-side review.",
            "heavy": False,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["compare"]],
            "max_pinned_items": 3,
        },
        {
            "id": "save-review",
            "label": "Save review decision",
            "url": None,
            "purpose": "Mark the result as relevant, rejected, needs-review, and optionally include it in reports.",
            "heavy": False,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["review"]],
            "status_fields": ["status", "verification_status", "reviewer", "assignee", "priority", "due_at", "include_in_report"],
        },
    ]


def archived_source_viewer_actions(run_id: str, archive_path: Path, display_path: str) -> list[dict[str, object]]:
    quoted_archive_path = quote(str(archive_path))
    quoted_display_path = quote(display_path)
    return [
        {
            "id": "download-container",
            "label": "Open original ZIP container",
            "url": f"/api/runs/{run_id}/source-file?path={quoted_archive_path}",
            "purpose": "Open or download the authoritative archive for manual verification.",
            "heavy": False,
        },
        {
            "id": "hash-container",
            "label": "Compute ZIP MD5/SHA1/SHA256",
            "url": f"/api/runs/{run_id}/source-metadata?path={quoted_archive_path}&hash=true",
            "purpose": "Calculate submission-friendly hashes for the original archive.",
            "heavy": True,
        },
        {
            "id": "search-current-entry",
            "label": "Search inside this ZIP entry",
            "url": f"/api/runs/{run_id}/source-search?path={quoted_display_path}",
            "purpose": "Search only the currently opened archive member without expanding the ZIP or re-searching the whole case.",
            "heavy": False,
            "source_preview_path": display_path,
        },
        {
            "id": "pin-compare",
            "label": "Pin entry for A/B/C compare",
            "url": None,
            "purpose": "Keep this ZIP entry available while opening one or two more results for side-by-side review.",
            "heavy": False,
            "source_preview_path": display_path,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["compare"]],
            "max_pinned_items": 3,
        },
        {
            "id": "save-review",
            "label": "Save review decision",
            "url": None,
            "purpose": "Mark the ZIP entry as relevant, rejected, needs-review, and optionally include it in reports.",
            "heavy": False,
            "source_preview_path": display_path,
            "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["review"]],
            "status_fields": ["status", "verification_status", "reviewer", "assignee", "priority", "due_at", "include_in_report"],
        },
    ]


def source_review_workflow_metadata() -> dict[str, object]:
    satisfied = [
        "review status fields persisted",
        "assignment and priority captured",
        "verification status captured",
        "report inclusion state captured",
        "history/audit limitation warning",
    ]
    blockers = [
        "single-user-local-workflow-until-role-based-case-server-is-enabled",
        "review-decisions-still-require-source-hash-and-parser-limitation-verification",
        "review-workflow-trusted-audit-diff-required",
    ]
    core_accuracy_gates = [
        build_accuracy_gate(
            51,
            satisfied_checks=satisfied,
            evidence_refs=["source-preview:review_workflow", "case-db:review_mark", "case-db:review_mark_history"],
        )
    ]
    return {
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["review"]],
        "status": "implemented-baseline-validation-required",
        "supports": [
            "review-status",
            "verification-status",
            "reviewer",
            "assignee",
            "priority",
            "due-date",
            "include-in-report",
            "immutable-history",
        ],
        "ready_for_court_report": False,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": viewer_workflow_commercial_uplift_evidence(
            item_number=51,
            component="reviewer-assignment-status-workflow",
            core_accuracy_gates=core_accuracy_gates,
            blockers=blockers,
            source_refs=["source-preview:review_workflow", "case-db:review_mark", "case-db:review_mark_history"],
            controls={
                "single_user_local_workflow": True,
                "assignment_fields_present": True,
                "audit_history_linked": True,
                "role_based_queue_enabled": False,
                "notification_sla_enabled": False,
            },
        ),
        "blockers": blockers,
    }


def source_review_evidence_tray_profile(*, run_id: str, source_path: Path) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    sidecar_contract = source_evidence_tray_sidecar_contract(run_id=run_id, source_path=source_path)
    return {
        "profile_version": "review-evidence-tray-profile-v1",
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 19,
        "qc_prep_item": 13,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "tray_item_contract": {
            "source_path": True,
            "source_name": True,
            "review_status": True,
            "verification_status": True,
            "tags": True,
            "note": True,
            "include_in_report": True,
            "citation_or_locator": True,
        },
        "sidecar_viewer_contract": sidecar_contract,
        "sidecar_viewer_contract_hash": stable_payload_sha256(sidecar_contract),
        "default_review_states": ["unreviewed", "needs-review", "relevant", "not-relevant", "excluded"],
        "default_verification_states": ["unverified", "source_opened", "hash_verified", "cross_tool_verified"],
        "source_actions": {
            "save_review": "POST /api/runs/{run_id}/bookmarks",
            "hash_source": f"/api/runs/{run_id}/source-metadata?path={quoted_path}&hash=true",
            "search_current_file": f"/api/runs/{run_id}/source-search?path={quoted_path}",
        },
        "reportability_decision": {
            "decision": "do-not-export-review-tray-as-final-report-without-hash-and-citation",
            "allowed_use": "single-case-review-selection-and-report-staging",
            "required_before_report": [
                "mark include_in_report intentionally",
                "verify source hash or explain limitation",
                "preserve citation/locator and analyst note",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "role-based-review-queue-not-enabled",
            "multi-user-conflict-resolution-required",
            "review-tray-audit-diff-required",
        ],
    }


def source_evidence_tray_sidecar_contract(*, run_id: str, source_path: Path) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    quoted_path = quote(str(source_path))
    links: list[dict[str, object]] = []
    if mime_type.startswith("image/"):
        links.extend(
            [
                {
                    "id": "image-gallery",
                    "label": "Image gallery / similarity",
                    "viewer": "source-image-gallery",
                    "url": f"/api/runs/{run_id}/source-image-gallery?path={quoted_path}",
                    "sidecar_type": "nearby-image-review",
                },
                {
                    "id": "ocr-queue",
                    "label": "OCR queue",
                    "viewer": "source-ocr-queue",
                    "url": f"/api/runs/{run_id}/source-ocr-queue?path={quoted_path}",
                    "sidecar_type": "ocr-work-queue",
                },
                {
                    "id": "ocr-translation",
                    "label": "OCR / translation review",
                    "viewer": "source-ocr-translation",
                    "url": f"/api/runs/{run_id}/source-ocr-translation?path={quoted_path}",
                    "sidecar_type": "ocr-translation-sidecar",
                },
            ]
        )
    if mime_type.startswith(("audio/", "video/")):
        links.append(
            {
                "id": "media-cue",
                "label": "Transcript cue package",
                "viewer": "source-media-cue",
                "url": f"/api/runs/{run_id}/source-media-cue?path={quoted_path}&sidecar_index=1&cue_index=1",
                "sidecar_type": "media-transcript-cue",
            }
        )
    if suffix in {".eml", ".mbox"} | MSG_SUFFIXES:
        links.append(
            {
                "id": "email-attachment",
                "label": "Email attachment package",
                "viewer": "source-email-attachment",
                "url": f"/api/runs/{run_id}/source-email-attachment?path={quoted_path}&message_index=1&attachment_index=1",
                "sidecar_type": "email-attachment",
            }
        )
    return {
        "profile_version": "evidence-tray-sidecar-viewer-contract-v1",
        "qc_prep_item": 13,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "viewer_family_hint": source_viewer_family(source_path, suffix=suffix, mime_type=mime_type),
        "sidecar_link_count": len(links),
        "sidecar_links": links,
        "supports_sidecar_selection": bool(links),
        "supports_report_candidate_promotion": True,
        "required_before_report": [
            "open sidecar viewer package",
            "verify source hash or sidecar hash",
            "save analyst review note",
            "mark include_in_report intentionally",
        ],
        "commercial_grade_blockers": [
            "browser-e2e-sidecar-tray-selection-required",
            "trusted-sidecar-rendering-diff-required",
        ],
    }


def source_compare_workflow_metadata() -> dict[str, object]:
    blockers = [
        "binary-structure-aware-diff-not-implemented",
        "visual-diff-and-table-aware-diff-require-dedicated-viewers",
        "compare-trusted-expected-diff-required",
    ]
    core_accuracy_gates = [
        build_accuracy_gate(
            52,
            satisfied_checks=[
                "A/B/C baseline compare",
                "hash comparison",
                "bounded text diff",
                "status counts",
                "specialized diff limitation warning",
            ],
            evidence_refs=["source-preview:compare_workflow", "command:compare"],
        )
    ]
    return {
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["compare"]],
        "status": "implemented-baseline-validation-required",
        "supports": ["a-b-compare", "a-b-c-baseline-compare", "hash-compare", "bounded-text-diff", "report-pivot"],
        "ready_for_court_report": False,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": viewer_workflow_commercial_uplift_evidence(
            item_number=52,
            component="source-preview-compare-workflow",
            core_accuracy_gates=core_accuracy_gates,
            blockers=blockers,
            source_refs=["source-preview:compare_workflow", "command:compare"],
            controls={
                "max_pinned_items": 3,
                "a_b_c_baseline_compare": True,
                "bounded_text_diff": True,
                "persistent_compare_notes": False,
                "binary_structure_aware_diff": False,
            },
        ),
        "blockers": blockers,
    }


def source_compare_pin_profile(*, run_id: str, source_path: Path) -> dict[str, object]:
    quoted_path = quote(str(source_path))
    return {
        "profile_version": "source-compare-pin-profile-v1",
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 20,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "max_pinned_items": 3,
        "pin_contract": {
            "path": True,
            "name": True,
            "viewer_family": True,
            "source_hash_optional": True,
            "source_search_citation_optional": True,
            "analyst_note_required_before_report": True,
        },
        "compare_actions": {
            "open_source": f"/api/runs/{run_id}/source-file?path={quoted_path}",
            "preview_source": f"/api/runs/{run_id}/source-preview?path={quoted_path}",
            "hash_source": f"/api/runs/{run_id}/source-metadata?path={quoted_path}&hash=true",
        },
        "supported_comparison_modes": [
            "metadata-side-by-side",
            "hash-comparison",
            "bounded-text-diff",
            "source-search-snippet-compare",
        ],
        "unsupported_comparison_modes": [
            "semantic-binary-diff",
            "sqlite-row-aware-diff",
            "image-visual-diff",
            "email-thread-semantic-diff",
        ],
        "reportability_decision": {
            "decision": "do-not-report-compare-selection-without-persistent-note-and-source-citation",
            "allowed_use": "analyst-side-by-side-review-pivot",
            "required_before_report": [
                "save analyst comparison rationale",
                "verify source hashes for selected items",
                "cite each compared source or search locator",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "persistent-compare-notes-not-yet-implemented",
            "binary-table-visual-diff-not-yet-implemented",
            "compare-trusted-expected-diff-required",
        ],
    }
