"""Accuracy gates and comparison with trusted provider rows."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from ...core.forensic_accuracy import build_accuracy_gate
from .._shared import mapping_field
from .constants import (
    CLOUD_PROVIDER_EXPORTS,
    CLOUD_TRUSTED_DIFF_CHECKS,
)
from .evidence_refs import cloud_manifest_refs, review_viewer_controls_present

PROVIDER_GATES: dict[int, dict[str, Any]] = {
    37: {
        "family": "google",
        "service_terms": ("google", "gmail"),
        "detected": "Google service/profile detection",
        "strategy": "Google Takeout product matrix strategy",
        "review_profile": "Google Takeout product review profile",
        "row_pivot_check": "google_takeout_row_pivot_present",
        "row_pivot": "Google Takeout row pivot inventory",
        "artifact_types": {"cloud-mail", "cloud-file", "cloud-activity", "cloud-location"},
        "normalized": "Gmail/Drive/Activity/Location normalization",
        "source_hash": "source hash and export-scope warning",
        "limitations": ("sidecar/media/linkage limitation", "provider schema/timezone warning"),
        "parser_manifest": "Google Takeout parser manifest",
        "row_citation": "Google Takeout source row citation",
        "viewer_controls": "Google Takeout review viewer controls",
        "validation_plan": "Google Takeout report-grade validation plan",
        "ready_slots": "Google Takeout report-grade ready slots",
    },
    38: {
        "family": "apple-icloud",
        "service_terms": ("icloud", "apple"),
        "detected": "Apple/iCloud service profile detection",
        "strategy": "iCloud export scope strategy",
        "review_profile": "iCloud account/file/photo review profile",
        "row_pivot_check": "icloud_row_pivot_present",
        "row_pivot": "iCloud row pivot inventory",
        "artifact_types": {"cloud-account", "cloud-file", "cloud-mail"},
        "normalized": "account/file/photo metadata normalization",
        "source_hash": "source hash and export-scope warning",
        "limitations": ("ADP/shared-album limitation warning", "provider retention/schema warning"),
        "parser_manifest": "iCloud export parser manifest",
        "row_citation": "iCloud export source row citation",
        "viewer_controls": "iCloud export review viewer controls",
        "validation_plan": "iCloud export report-grade validation plan",
        "ready_slots": "iCloud export report-grade ready slots",
    },
    39: {
        "family": "microsoft-365",
        "service_terms": ("microsoft", "teams", "onedrive"),
        "detected": "Microsoft 365 service profile detection",
        "strategy": "M365/Teams eDiscovery strategy",
        "review_profile": "M365 workload review profile",
        "row_pivot_check": "m365_row_pivot_present",
        "row_pivot": "M365 row pivot inventory",
        "artifact_types": {"cloud-mail", "cloud-file", "cloud-message", "cloud-audit"},
        "normalized": "mail/file/message/audit normalization",
        "source_hash": "source hash and eDiscovery/export warning",
        "limitations": ("permissions/retention/deleted limitation", "provider schema/timestamp warning"),
        "parser_manifest": "M365 export parser manifest",
        "row_citation": "M365 export source row citation",
        "viewer_controls": "M365 export review viewer controls",
        "validation_plan": "M365 export report-grade validation plan",
        "ready_slots": "M365 export report-grade ready slots",
    },
}


def cloud_core_accuracy_gates(
    *,
    gap_ids: list[str],
    family: str,
    service: str,
    artifact_type: str,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    source_index: int,
    source_path: str,
) -> list[dict[str, object]]:
    evidence_refs = [
        f"source_path:{source_path}",
        f"source_index:{source_index}",
        f"service:{service}",
        f"artifact_type:{artifact_type}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    evidence_refs.extend(cloud_manifest_refs(details))
    trusted_diff = mapping_field(details, "cloud_trusted_diff")
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    gates: list[dict[str, object]] = []
    for gap_id in gap_ids:
        number = int(gap_id.strip("#"))
        satisfied = (
            satisfied_provider_checks(
                number,
                family=family,
                service=service,
                artifact_type=artifact_type,
                source_hashes=source_hashes,
                details=details,
            )
            if number in PROVIDER_GATES
            else []
        )
        gates.append(build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs))
    return gates


def satisfied_provider_checks(
    number: int,
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> list[str]:
    """Checks of one provider gate (#37 Google, #38 iCloud, #39 Microsoft 365) that the row satisfies."""
    gate = PROVIDER_GATES[number]
    export = CLOUD_PROVIDER_EXPORTS[gate["family"]]
    validation = mapping_field(details, "validation_checks")
    export_manifest = mapping_field(details, "cloud_export_import_manifest")
    parser_manifest = mapping_field(details, f"{export}_parser_manifest")
    validation_plan = mapping_field(details, f"{export}_report_grade_validation_plan")
    trusted_diff = mapping_field(details, "cloud_trusted_diff")
    satisfied: list[str] = []
    if family == gate["family"] or any(term in service for term in gate["service_terms"]):
        satisfied.append(gate["detected"])
    if details.get("cloud_provider_strategy_profile"):
        satisfied.append(gate["strategy"])
    if details.get(f"{export}_review_profile"):
        satisfied.append(gate["review_profile"])
    if validation.get(gate["row_pivot_check"]):
        satisfied.append(gate["row_pivot"])
    if artifact_type in gate["artifact_types"]:
        satisfied.append(gate["normalized"])
    if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
        satisfied.append(gate["source_hash"])
    if details.get("commercial_grade_blockers"):
        satisfied.extend(gate["limitations"])
    if export_manifest:
        satisfied.append("cloud export import manifest")
        if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
            satisfied.append("cloud export source locator")
    if mapping_field(details, "cloud_archive_manifest"):
        satisfied.append("cloud provider archive manifest")
    if parser_manifest:
        satisfied.append(gate["parser_manifest"])
        if mapping_field(parser_manifest, "row_citation").get("row_hash"):
            satisfied.append(gate["row_citation"])
        if review_viewer_controls_present(details, export):
            satisfied.append(gate["viewer_controls"])
    if validation_plan:
        satisfied.append(gate["validation_plan"])
        if int(validation_plan.get("ready_slot_count") or 0) >= 4:
            satisfied.append(gate["ready_slots"])
    if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == number:
        satisfied.append(CLOUD_TRUSTED_DIFF_CHECKS[number])
    return satisfied
