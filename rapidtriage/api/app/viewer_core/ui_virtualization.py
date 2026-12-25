"""UI row-window virtualization manifest, validation plan and trusted diff."""

from __future__ import annotations

import json
from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ....core.independent_reference import not_validated
from ....core.validation_state import move_unrecorded_slots
from ..constants import (
    FUNCTIONAL_UI_BATCH_ID,
    MAX_PAGE_LIMIT,
    UI_VIRTUALIZATION_REPORT_GRADE_BLOCKERS,
    UI_VIRTUALIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    UI_VIRTUALIZATION_TRUSTED_DIFF_BLOCKER_79,
    UI_VIRTUALIZATION_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
    VIRTUAL_TABLE_ROW_LIMIT,
)
from ..helpers import ascii_json_sha256


def ui_virtualization_metadata(
    *,
    label: str,
    total: int,
    visible: int,
    api_pagination: bool,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = [
        "web-ui-uses-bounded-row-windows-and-api-pagination-not-a-full-recycling-virtual-scroller",
        "viewport-persistence-and-keyboard-navigation-require-browser-e2e-validation",
    ]
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(UI_VIRTUALIZATION_TRUSTED_DIFF_BLOCKER_79)
    row_window_manifest = build_ui_virtualization_manifest(
        label=label,
        total=total,
        visible=visible,
        api_pagination=api_pagination,
    )
    functional_priority_profile = browser_e2e_performance_profile(
        label=label,
        total=total,
        visible=visible,
        api_pagination=api_pagination,
    )
    validation_plan = build_ui_virtualization_report_grade_validation_plan(
        label=label,
        total=total,
        visible=visible,
        api_pagination=api_pagination,
        row_window_manifest=row_window_manifest,
        trusted_diff=trusted_diff,
        performance_profile=functional_priority_profile,
    )
    return {
        "component": "ui-virtualization",
        "status": "bounded-visible-row-window",
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ui_virtualization"]],
        "label": label,
        "total_rows": total,
        "visible_rows": visible,
        "api_pagination": api_pagination,
        "row_window_id": row_window_manifest["row_window_id"],
        "manifest_hash": row_window_manifest["manifest_hash"],
        "row_window_manifest": row_window_manifest,
        "functional_priority_profile": functional_priority_profile,
        "ui_virtualization_report_grade_validation_plan": validation_plan,
        "ui_virtualization_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "ready_for_court_report": False,
        "trusted_ui_virtualization_diff": dict(trusted_diff) if trusted_diff else missing_ui_virtualization_trusted_diff(),
        "core_accuracy_gates": ui_virtualization_core_accuracy_gates(
            label=label,
            total=total,
            visible=visible,
            api_pagination=api_pagination,
            row_window_manifest=row_window_manifest,
            trusted_diff=trusted_diff,
            validation_plan=validation_plan,
        ),
        "blockers": blockers,
    }


def build_ui_virtualization_manifest(
    *,
    label: str,
    total: int,
    visible: int,
    api_pagination: bool,
    row_limit: int = VIRTUAL_TABLE_ROW_LIMIT,
) -> dict[str, object]:
    row_window_core = {
        "label": label,
        "total_rows": max(0, int(total)),
        "visible_rows": max(0, int(visible)),
        "row_limit": max(0, int(row_limit)),
        "api_pagination": bool(api_pagination),
    }
    row_window_id = ascii_json_sha256(row_window_core)
    manifest_core = {
        "profile": "ui-virtualization-manifest-v1",
        "profile_version": "ui-virtualization-manifest-v1",
        "item_number": 79,
        "row_window_id": row_window_id,
        **row_window_core,
        "viewport_state_policy": {
            "keyboard_navigation": True,
            "previous_next_controls": True,
            "persisted_viewport_restoration": False,
            "dom_recycling_virtual_scroller": False,
        },
        "bounded_dom_window": True,
        "client_windowing": True,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ui_virtualization"]],
        "commercial_claim_allowed": False,
    }
    manifest_hash = ascii_json_sha256(manifest_core)
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_ui_virtualization_report_grade_validation_plan(
    *,
    label: str,
    total: int,
    visible: int,
    api_pagination: bool,
    row_window_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
    performance_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else missing_ui_virtualization_trusted_diff()
    performance_profile = performance_profile if isinstance(performance_profile, Mapping) else {}
    ready_slots = [
        {
            "slot": "row-window-manifest",
            "status": "ready",
            "evidence": row_window_manifest.get("manifest_hash", ""),
            "description": "Stable manifest hash binds the visible row window, row count, and pagination controls.",
        },
        {
            "slot": "visible-row-disclosure",
            "status": "ready",
            "evidence": f"{max(0, int(visible))}/{max(0, int(total))}",
            "description": "The UI/API discloses that only a bounded subset is rendered at once.",
        },
        {
            "slot": "bounded-dom-api-pagination-contract",
            "status": "ready",
            "evidence": f"api_pagination:{bool(api_pagination)}",
            "description": "Large result sets are navigated through API windows instead of a full DOM dump.",
        },
        {
            "slot": "keyboard-and-window-controls",
            "status": "ready",
            "evidence": json.dumps(row_window_manifest.get("viewport_state_policy", {}), sort_keys=True),
            "description": "Previous/next controls and keyboard navigation are part of the row-window contract.",
        },
        {
            "slot": "commercial-limitation-disclosure",
            "status": "ready",
            "evidence": "dom_recycling_virtual_scroller:false",
            "description": "The output explicitly prevents overstating bounded windows as a full recycling virtual scroller.",
        },
        {
            "slot": "functional-profile-linkage",
            "status": "ready",
            "evidence": performance_profile.get("component", "browser-e2e-performance-validation"),
            "description": "Browser E2E performance blockers are linked to the same virtualization evidence.",
        },
    ]
    blocking_slots = [
        {
            "slot": "trusted-browser-row-window-manifest",
            "status": "blocked",
            "blocker": UI_VIRTUALIZATION_TRUSTED_DIFF_BLOCKER_79
            if trusted_diff.get("status") != "pass"
            else "trusted-diff-present-but-commercial-retest-required",
        },
        {
            "slot": "true-recycling-virtual-scroller",
            "status": "blocked",
            "blocker": "true-recycling-virtual-scroller-required",
        },
        {
            "slot": "persisted-viewport-restoration",
            "status": "blocked",
            "blocker": "persisted-viewport-restoration-required",
        },
        {
            "slot": "browser-e2e-100k-row-window-validation",
            "status": "blocked",
            "blocker": "browser-e2e-100k-row-window-validation-required",
        },
        {
            "slot": "browser-memory-profile",
            "status": "blocked",
            "blocker": "browser-memory-profile-required",
        },
        {
            "slot": "cross-client-virtualization-compatibility",
            "status": "blocked",
            "blocker": "cross-client-virtualization-compatibility-required",
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    plan_core = {
        "profile": UI_VIRTUALIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "profile_version": UI_VIRTUALIZATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 79,
        "gap_id": "#79",
        "label": label,
        "total_rows": max(0, int(total)),
        "visible_rows": max(0, int(visible)),
        "api_pagination": bool(api_pagination),
        "row_window_id": row_window_manifest.get("row_window_id", ""),
        "row_window_manifest_hash": row_window_manifest.get("manifest_hash", ""),
        "trusted_diff_status": trusted_diff.get("status", "missing"),
        "performance_profile_component": performance_profile.get("component", "browser-e2e-performance-validation"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "commercial_claim_allowed": False,
        "blockers": list(UI_VIRTUALIZATION_REPORT_GRADE_BLOCKERS),
    }
    validation_plan_sha256 = ascii_json_sha256(plan_core)
    return {**plan_core, "validation_plan_sha256": validation_plan_sha256}


def browser_e2e_performance_profile(
    *,
    label: str,
    total: int,
    visible: int,
    api_pagination: bool,
    performance_contract_hash: str = "",
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_UI_BATCH_ID,
        "item_number": 25,
        "gap_id": "#25",
        "component": "browser-e2e-performance-validation",
        "status": "implemented-usable-browser-e2e-evidence-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "collection": label,
            "total_rows": total,
            "visible_rows": visible,
            "api_pagination": api_pagination,
            "bounded_dom_window_contract": visible <= MAX_PAGE_LIMIT,
            "large_table_supported_by_api_windowing": True,
            "browser_100k_record_e2e_attached": False,
            "performance_contract_hash": performance_contract_hash,
        },
        "blockers": [
            "browser-e2e-100k-record-run-not-attached",
            "browser-memory-profile-not-attached",
            "keyboard-navigation-viewport-persistence-e2e-not-attached",
        ],
        "recommended_actions": [
            "Run the browser e2e suite with a 100k+ row fixture before making commercial performance claims.",
            "Capture DOM node count, memory, p95 interaction latency, and screenshot evidence for the report package.",
        ],
        "validation_evidence": [
            "api-pagination-response-carries-bounded-visible-window",
            "unit-test-asserts-functional-priority-profile",
        ],
    }


def ui_virtualization_core_accuracy_gates(
    *,
    label: str,
    total: int,
    visible: int,
    api_pagination: bool,
    row_window_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    manifest = row_window_manifest or build_ui_virtualization_manifest(
        label=label,
        total=total,
        visible=visible,
        api_pagination=api_pagination,
    )
    satisfied = [
        "bounded DOM row window",
        "visible row count disclosed",
        "keyboard/filter workflow preserved",
        "UI row-window manifest hash emitted",
        "UI row-window id emitted",
        "true virtual scroller limitation warning",
    ]
    if api_pagination:
        satisfied.append("API pagination link preserved")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted UI virtualization manifest diff pass")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("UI virtualization report-grade validation plan emitted")
        satisfied.append("UI virtualization report-grade ready slots emitted")
    return [
        build_accuracy_gate(
            79,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"label:{label}",
                f"total_rows:{total}",
                f"visible_rows:{visible}",
                f"manifest_hash:{manifest.get('manifest_hash', '')}",
                f"row_window_id:{manifest.get('row_window_id', '')}",
                f"ui_virtualization_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
                f"ui_virtualization_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}",
                f"ui_virtualization_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}",
            ],
        )
    ]


def missing_ui_virtualization_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ui_virtualization"]],
        "blocker": UI_VIRTUALIZATION_TRUSTED_DIFF_BLOCKER_79,
        "required_trusted_tools": sorted(UI_VIRTUALIZATION_TRUSTED_TOOLS),
    }


def build_ui_virtualization_trusted_diff(
    rapid_metadata: Mapping[str, object],
    trusted_metadata: Mapping[str, object],
    *,
    trusted_tool: str = "ui-virtualization-manifest",
) -> dict[str, object]:
    compared_fields = ["label", "total_rows", "visible_rows", "api_pagination", "row_window_id", "manifest_hash"]
    mismatches = [
        {"field": field, "rapid": rapid_metadata.get(field), "trusted": trusted_metadata.get(field)}
        for field in compared_fields
        if rapid_metadata.get(field) != trusted_metadata.get(field)
    ]
    status = "pass" if trusted_metadata and not mismatches and trusted_tool in UI_VIRTUALIZATION_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [VIEWER_WORKFLOW_GAP_IDS["ui_virtualization"]],
        "compared_fields": compared_fields,
        "mismatches": mismatches,
        "blocker": None if status == "pass" else UI_VIRTUALIZATION_TRUSTED_DIFF_BLOCKER_79,
    }
