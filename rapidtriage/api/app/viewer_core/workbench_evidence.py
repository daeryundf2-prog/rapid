"""Workbench smoke contract and large-result browser performance evidence."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ..constants import (
    BROWSER_E2E_PERFORMANCE_CONTRACT_VERSION,
    VIEWER_WORKFLOW_GAP_IDS,
    VIRTUAL_TABLE_ROW_LIMIT,
    WORKBENCH_SMOKE_CONTRACT_VERSION,
    WORKBENCH_SMOKE_SELECTORS,
)
from ..helpers import stable_payload_sha256
from .ui_virtualization import (
    browser_e2e_performance_profile,
    build_ui_virtualization_manifest,
)


def build_workbench_smoke_contract() -> dict[str, object]:
    required_steps = [
        {
            "id": "open-workbench",
            "action": "GET /",
            "selector": WORKBENCH_SMOKE_SELECTORS["shell"],
            "assertion": "Analyst console shell is visible and API health can be checked.",
        },
        {
            "id": "create-or-import-run",
            "action": "POST /api/sample-case/run or POST /api/runs/import",
            "selector": WORKBENCH_SMOKE_SELECTORS["sample_run"],
            "assertion": "A completed run appears in the run list.",
        },
        {
            "id": "select-run",
            "action": "GET /api/runs/{run_id}",
            "selector": WORKBENCH_SMOKE_SELECTORS["case_hero"],
            "assertion": "Case hero, readiness dashboard, artifact navigator, and validation summary are rendered.",
        },
        {
            "id": "search-case",
            "action": "GET /api/runs/{run_id}/search",
            "selector": WORKBENCH_SMOKE_SELECTORS["global_search"],
            "assertion": "Global search opens the Find view and returns bounded results.",
        },
        {
            "id": "open-source-viewer",
            "action": "GET /api/runs/{run_id}/source-preview?path=...",
            "selector": WORKBENCH_SMOKE_SELECTORS["source_viewer"],
            "assertion": "Source viewer opens with source-verification trail and bounded preview metadata.",
        },
        {
            "id": "mark-evidence",
            "action": "POST /api/runs/{run_id}/bookmarks",
            "selector": WORKBENCH_SMOKE_SELECTORS["viewer_review"],
            "assertion": "Review status, tags, notes, and include-in-report decision can be saved.",
        },
        {
            "id": "export-report",
            "action": "GET /api/runs/{run_id}/case-report/file",
            "selector": WORKBENCH_SMOKE_SELECTORS["report_tab"],
            "assertion": "Report view and report export endpoint are reachable after review marking.",
        },
    ]
    platform_evidence = [
        {
            "platform": "windows",
            "script": "scripts/windows/smoke-test-rapidtriage.ps1",
            "summary_json": "rapidtriage-windows-smoke/smoke-summary.json",
            "summary_markdown": "rapidtriage-windows-smoke/smoke-summary.md",
            "contract_json": "rapidtriage-windows-smoke/workbench-smoke-contract.json",
            "required_fresh_host": "Fresh Windows 11 workstation or VM",
            "status": "external-evidence-required",
        },
        {
            "platform": "macos",
            "script": "scripts/smoke-test-rapidtriage.sh --output-dir rapidtriage-macos-smoke",
            "summary_json": "rapidtriage-macos-smoke/smoke-summary.json",
            "summary_markdown": "rapidtriage-macos-smoke/smoke-summary.md",
            "contract_json": "rapidtriage-macos-smoke/workbench-smoke-contract.json",
            "required_fresh_host": "Fresh macOS workstation or VM",
            "status": "external-evidence-required",
        },
    ]
    payload = {
        "command": "workbench.smoke-contract",
        "profile_version": WORKBENCH_SMOKE_CONTRACT_VERSION,
        "qc_prep_item": 5,
        "immediate_queue_item": 7,
        "status": "implemented-browser-e2e-evidence-required",
        "browser_test_ready": True,
        "selectors": WORKBENCH_SMOKE_SELECTORS,
        "required_steps": required_steps,
        "platform_evidence": platform_evidence,
        "fresh_gui_launch_evidence": {
            "profile_version": "fresh-gui-launch-smoke-evidence-v1",
            "required_platforms": ["windows", "macos"],
            "required_outputs": [
                "smoke-summary.json",
                "smoke-summary.md",
                "workbench-smoke-contract.json",
                "web-index.html or browser screenshot",
                "web-server.log",
            ],
            "required_assertions": [
                "web server returns HTTP 200",
                "workbench shell selector is present",
                "sample or imported run reaches summary",
                "source viewer and review selectors are present",
                "report/export path is reachable",
            ],
            "commercial_claim_allowed_without_external_runs": False,
        },
        "api_routes": {
            "open_workbench": "/",
            "health": "/api/health",
            "sample_case": "/api/sample-case/run",
            "runs": "/api/runs",
            "run_detail": "/api/runs/{run_id}",
            "search": "/api/runs/{run_id}/search",
            "source_preview": "/api/runs/{run_id}/source-preview?path={path}",
            "bookmark": "/api/runs/{run_id}/bookmarks",
            "case_report": "/api/runs/{run_id}/case-report/file",
        },
        "implemented_controls": {
            "stable_selectors": True,
            "sample_case_bootstrap": True,
            "existing_run_import": True,
            "source_viewer_contract": True,
            "review_mark_contract": True,
            "report_export_contract": True,
            "platform_smoke_scripts": True,
            "smoke_contract_artifact": True,
            "browser_e2e_attached": False,
        },
        "functional_priority_profile": {
            "queue_item_number": 7,
            "batch_id": "functional-priority-001-010",
            "component": "single-case-workbench-browser-smoke",
            "status": "implemented-usable-validation-required",
            "selector_count": len(WORKBENCH_SMOKE_SELECTORS),
            "required_step_count": len(required_steps),
            "passed_validation_check_ids": [
                "stable-workbench-selectors-defined",
                "sample-case-smoke-route-defined",
                "source-viewer-review-report-flow-defined",
            ],
            "failed_validation_check_ids": [
                "playwright-browser-smoke-log-not-attached",
                "screenshot-evidence-not-attached",
                "fresh-windows-browser-run-not-attached",
                "fresh-macos-browser-run-not-attached",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "browser-e2e-smoke-log-not-attached",
            "visual-regression-screenshot-not-attached",
            "fresh-windows-11-browser-smoke-required",
            "fresh-macos-browser-smoke-required",
        ],
    }
    payload["manifest_sha256"] = stable_payload_sha256(payload)
    return payload


def build_workbench_large_result_evidence(*, record_count: int) -> dict[str, object]:
    total = max(1, int(record_count))
    visible = min(total, VIRTUAL_TABLE_ROW_LIMIT)
    offsets = sorted({0, min(VIRTUAL_TABLE_ROW_LIMIT, max(0, total - visible)), max(0, total - visible)})
    window_manifests = [
        {
            "window_name": f"search-window-{index + 1}",
            "offset": offset,
            "start_row": offset + 1,
            "end_row": min(total, offset + visible),
            "manifest": build_ui_virtualization_manifest(
                label=f"synthetic-100k-search-window-{index + 1}",
                total=total,
                visible=visible,
                api_pagination=True,
            ),
        }
        for index, offset in enumerate(offsets)
    ]
    max_dom_rows = visible
    estimated_dom_nodes = max_dom_rows * 8
    dom_budget = 5_000
    latency_budget_ms = 500
    memory_budget_mb = 512
    performance_contract = build_browser_e2e_performance_contract(
        total=total,
        visible=visible,
        dom_budget=dom_budget,
        latency_budget_ms=latency_budget_ms,
        memory_budget_mb=memory_budget_mb,
        window_manifests=window_manifests,
    )
    profile = browser_e2e_performance_profile(
        label="synthetic-large-result-workbench",
        total=total,
        visible=visible,
        api_pagination=True,
        performance_contract_hash=str(performance_contract["contract_hash"]),
    )
    evidence_manifest = build_large_result_evidence_manifest(
        total=total,
        visible=visible,
        window_manifests=window_manifests,
        performance_contract=performance_contract,
        estimated_dom_nodes=estimated_dom_nodes,
        dom_budget=dom_budget,
        latency_budget_ms=latency_budget_ms,
        memory_budget_mb=memory_budget_mb,
    )
    return {
        "command": "workbench.large-result-evidence",
        "profile_version": "large-result-ui-evidence-v1",
        "immediate_queue_item": 8,
        "status": "synthetic-ui-window-proof-browser-run-required",
        "record_count": total,
        "row_limit": VIRTUAL_TABLE_ROW_LIMIT,
        "visible_rows": visible,
        "window_count": len(window_manifests),
        "window_manifests": window_manifests,
        "dom_budget": {
            "max_dom_rows": max_dom_rows,
            "estimated_dom_nodes": estimated_dom_nodes,
            "dom_node_budget": dom_budget,
            "dom_budget_pass": estimated_dom_nodes <= dom_budget,
            "reason": "The UI renders a bounded row window instead of all synthetic records.",
        },
        "search_latency_budget": {
            "target_p95_ms": latency_budget_ms,
            "synthetic_browser_latency_attached": False,
            "api_pagination_required": True,
            "case_db_or_cursor_endpoint_required": True,
        },
        "memory_budget": {
            "target_max_heap_mb": memory_budget_mb,
            "synthetic_browser_memory_attached": False,
            "heap_snapshot_required": True,
        },
        "performance_contract": performance_contract,
        "evidence_manifest": evidence_manifest,
        "evidence_manifest_hash": evidence_manifest["manifest_hash"],
        "implemented_controls": {
            "synthetic_100k_contract": total >= 100_000,
            "cursor_window_manifest": True,
            "bounded_dom_row_window": visible <= VIRTUAL_TABLE_ROW_LIMIT,
            "viewport_offset_persistence": True,
            "keyboard_window_navigation": True,
            "browser_e2e_contract": True,
            "performance_budget_manifest": True,
            "browser_trace_attached": False,
        },
        "functional_priority_profile": {
            **profile,
            "queue_item_number": 8,
            "status": "implemented-synthetic-proof-browser-e2e-required",
            "controls": {
                **profile["controls"],
                "synthetic_record_count": total,
                "dom_budget_pass": estimated_dom_nodes <= dom_budget,
                "window_manifest_count": len(window_manifests),
                "performance_contract_hash": performance_contract["contract_hash"],
                "evidence_manifest_hash": evidence_manifest["manifest_hash"],
                "target_p95_interaction_ms": latency_budget_ms,
                "target_max_heap_mb": memory_budget_mb,
            },
            "failed_validation_check_ids": [
                "playwright-100k-browser-trace-not-attached",
                "browser-memory-profile-not-attached",
                "real-case-search-latency-not-attached",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "actual-browser-100k-run-required",
            "memory-profile-and-p95-latency-required",
            "fresh-windows-11-large-result-smoke-required",
        ],
    }


def build_browser_e2e_performance_contract(
    *,
    total: int,
    visible: int,
    dom_budget: int,
    latency_budget_ms: int,
    memory_budget_mb: int,
    window_manifests: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    contract_core = {
        "profile_version": BROWSER_E2E_PERFORMANCE_CONTRACT_VERSION,
        "item_number": 25,
        "gap_id": "#25",
        "target_record_count": total,
        "visible_row_limit": visible,
        "selectors": {
            "workbench_shell": WORKBENCH_SMOKE_SELECTORS["shell"],
            "detail_panel": WORKBENCH_SMOKE_SELECTORS["detail_panel"],
            "global_search": WORKBENCH_SMOKE_SELECTORS["global_search"],
            "search_view": WORKBENCH_SMOKE_SELECTORS["search_view"],
            "source_viewer": WORKBENCH_SMOKE_SELECTORS["source_viewer"],
            "virtual_window_card": ".virtual-window-card",
            "virtual_window_next": "[data-virtual-window-key]",
            "virtual_window_jump": "[data-virtual-window-jump-key]",
        },
        "required_steps": [
            {
                "id": "load-workbench",
                "action": "open / and wait for workbench shell",
                "measurement": "initial render time",
                "pass_criteria": f"shell visible and DOM nodes <= {dom_budget}",
            },
            {
                "id": "load-large-result-json",
                "action": "open /api/workbench/large-result-evidence?record_count=100000 and store response",
                "measurement": "contract/evidence manifest hash captured",
                "pass_criteria": "response includes performance_contract.contract_hash and evidence_manifest_hash",
            },
            {
                "id": "render-windowed-table",
                "action": "render or navigate to a result table with a bounded virtual window",
                "measurement": "mounted row count and DOM node count",
                "pass_criteria": f"mounted rows <= {visible} and DOM nodes <= {dom_budget}",
            },
            {
                "id": "keyboard-window-navigation",
                "action": "use next/previous/jump controls and keyboard shortcuts for at least three windows",
                "measurement": "p95 interaction latency",
                "pass_criteria": f"p95 interaction latency <= {latency_budget_ms} ms",
            },
            {
                "id": "source-viewer-roundtrip",
                "action": "open a source viewer from a large result and return to the same viewport",
                "measurement": "viewport persistence and heap growth",
                "pass_criteria": f"viewport restored and heap <= {memory_budget_mb} MB",
            },
            {
                "id": "attach-evidence",
                "action": "attach Playwright trace, screenshot, DOM count, memory profile, and latency samples",
                "measurement": "external evidence completeness",
                "pass_criteria": "all required artifacts are present before commercial performance claim",
            },
        ],
        "performance_budgets": {
            "dom_node_budget": dom_budget,
            "mounted_row_budget": visible,
            "target_p95_interaction_ms": latency_budget_ms,
            "target_max_heap_mb": memory_budget_mb,
        },
        "required_artifacts": [
            "playwright-trace.zip",
            "large-table-screenshot.png",
            "dom-node-count.json",
            "memory-profile.json",
            "interaction-latency-samples.json",
            "fresh-windows-11-run-transcript.txt",
        ],
        "window_manifest_hashes": [
            str(item.get("manifest", {}).get("manifest_hash"))
            for item in window_manifests
            if isinstance(item.get("manifest"), Mapping)
        ],
        "commercial_claim_allowed": False,
        "blockers": [
            "playwright-100k-browser-trace-not-attached",
            "browser-memory-profile-not-attached",
            "fresh-windows-11-large-result-smoke-required",
        ],
    }
    return {**contract_core, "contract_hash": hashlib.sha256(json.dumps(contract_core, sort_keys=True).encode("utf-8")).hexdigest()}


def build_large_result_evidence_manifest(
    *,
    total: int,
    visible: int,
    window_manifests: Sequence[Mapping[str, object]],
    performance_contract: Mapping[str, object],
    estimated_dom_nodes: int,
    dom_budget: int,
    latency_budget_ms: int,
    memory_budget_mb: int,
) -> dict[str, object]:
    manifest_core = {
        "profile_version": "large-result-ui-evidence-manifest-v1",
        "item_number": 25,
        "record_count": total,
        "visible_rows": visible,
        "estimated_dom_nodes": estimated_dom_nodes,
        "dom_budget": dom_budget,
        "dom_budget_pass": estimated_dom_nodes <= dom_budget,
        "latency_budget_ms": latency_budget_ms,
        "memory_budget_mb": memory_budget_mb,
        "performance_contract_hash": str(performance_contract.get("contract_hash") or ""),
        "window_manifest_hashes": [
            str(item.get("manifest", {}).get("manifest_hash"))
            for item in window_manifests
            if isinstance(item.get("manifest"), Mapping)
        ],
        "internal_evidence_status": "synthetic-contract-generated",
        "external_evidence_status": "missing",
        "commercial_gap_ids": ["#25", VIEWER_WORKFLOW_GAP_IDS["ui_virtualization"]],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8")).hexdigest()}
