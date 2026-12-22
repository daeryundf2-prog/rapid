"""Accuracy gates and comparison with trusted provider rows."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ...core.forensic_accuracy import build_accuracy_gate
from .constants import CLOUD_TRUSTED_DIFF_BLOCKERS, CLOUD_TRUSTED_DIFF_TOOLS
from .values import sha256_text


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
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    evidence_refs = [
        f"source_path:{source_path}",
        f"source_index:{source_index}",
        f"service:{service}",
        f"artifact_type:{artifact_type}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    export_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    if export_manifest.get("manifest_sha256"):
        evidence_refs.append(f"cloud_export_manifest_sha256:{export_manifest['manifest_sha256']}")
    google_manifest = (
        details.get("google_takeout_parser_manifest")
        if isinstance(details.get("google_takeout_parser_manifest"), Mapping)
        else {}
    )
    if google_manifest.get("manifest_sha256"):
        evidence_refs.append(f"google_takeout_parser_manifest_sha256:{google_manifest['manifest_sha256']}")
    google_report_plan = (
        details.get("google_takeout_report_grade_validation_plan")
        if isinstance(details.get("google_takeout_report_grade_validation_plan"), Mapping)
        else {}
    )
    if google_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"google_takeout_report_grade_validation_plan_sha256:{google_report_plan['manifest_sha256']}"
        )
    icloud_manifest = (
        details.get("icloud_export_parser_manifest")
        if isinstance(details.get("icloud_export_parser_manifest"), Mapping)
        else {}
    )
    if icloud_manifest.get("manifest_sha256"):
        evidence_refs.append(f"icloud_export_parser_manifest_sha256:{icloud_manifest['manifest_sha256']}")
    icloud_report_plan = (
        details.get("icloud_export_report_grade_validation_plan")
        if isinstance(details.get("icloud_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if icloud_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"icloud_export_report_grade_validation_plan_sha256:{icloud_report_plan['manifest_sha256']}"
        )
    m365_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    if m365_manifest.get("manifest_sha256"):
        evidence_refs.append(f"m365_export_parser_manifest_sha256:{m365_manifest['manifest_sha256']}")
    m365_report_plan = (
        details.get("m365_export_report_grade_validation_plan")
        if isinstance(details.get("m365_export_report_grade_validation_plan"), Mapping)
        else {}
    )
    if m365_report_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"m365_export_report_grade_validation_plan_sha256:{m365_report_plan['manifest_sha256']}"
        )
    archive_manifest = (
        details.get("cloud_archive_manifest")
        if isinstance(details.get("cloud_archive_manifest"), Mapping)
        else {}
    )
    if archive_manifest.get("manifest_sha256"):
        evidence_refs.append(f"cloud_archive_manifest_sha256:{archive_manifest['manifest_sha256']}")
    trusted_diff = details.get("cloud_trusted_diff") if isinstance(details.get("cloud_trusted_diff"), Mapping) else {}
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    gates: list[dict[str, object]] = []
    for gap_id in gap_ids:
        number = int(gap_id.strip("#"))
        satisfied: list[str] = []
        if number == 37:
            if family == "google" or "google" in service or "gmail" in service:
                satisfied.append("Google service/profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("Google Takeout product matrix strategy")
            if details.get("google_takeout_review_profile"):
                satisfied.append("Google Takeout product review profile")
            if validation.get("google_takeout_row_pivot_present"):
                satisfied.append("Google Takeout row pivot inventory")
            if artifact_type in {"cloud-mail", "cloud-file", "cloud-activity", "cloud-location"}:
                satisfied.append("Gmail/Drive/Activity/Location normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and export-scope warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("sidecar/media/linkage limitation")
                satisfied.append("provider schema/timezone warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if google_manifest:
                satisfied.append("Google Takeout parser manifest")
                if isinstance(google_manifest.get("row_citation"), Mapping) and google_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("Google Takeout source row citation")
                if isinstance(google_manifest.get("large_data_controls"), Mapping) and google_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("Google Takeout review viewer controls")
            if google_report_plan:
                satisfied.append("Google Takeout report-grade validation plan")
                if int(google_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("Google Takeout report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 37:
                satisfied.append("trusted Google Takeout/provider diff pass")
        elif number == 38:
            if family == "apple-icloud" or "icloud" in service or "apple" in service:
                satisfied.append("Apple/iCloud service profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("iCloud export scope strategy")
            if details.get("icloud_export_review_profile"):
                satisfied.append("iCloud account/file/photo review profile")
            if validation.get("icloud_row_pivot_present"):
                satisfied.append("iCloud row pivot inventory")
            if artifact_type in {"cloud-account", "cloud-file", "cloud-mail"}:
                satisfied.append("account/file/photo metadata normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and export-scope warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("ADP/shared-album limitation warning")
                satisfied.append("provider retention/schema warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if icloud_manifest:
                satisfied.append("iCloud export parser manifest")
                if isinstance(icloud_manifest.get("row_citation"), Mapping) and icloud_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("iCloud export source row citation")
                if isinstance(icloud_manifest.get("large_data_controls"), Mapping) and icloud_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("iCloud export review viewer controls")
            if icloud_report_plan:
                satisfied.append("iCloud export report-grade validation plan")
                if int(icloud_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("iCloud export report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 38:
                satisfied.append("trusted iCloud/provider export diff pass")
        elif number == 39:
            if family == "microsoft-365" or "microsoft" in service or "teams" in service or "onedrive" in service:
                satisfied.append("Microsoft 365 service profile detection")
            if details.get("cloud_provider_strategy_profile"):
                satisfied.append("M365/Teams eDiscovery strategy")
            if details.get("m365_export_review_profile"):
                satisfied.append("M365 workload review profile")
            if validation.get("m365_row_pivot_present"):
                satisfied.append("M365 row pivot inventory")
            if artifact_type in {"cloud-mail", "cloud-file", "cloud-message", "cloud-audit"}:
                satisfied.append("mail/file/message/audit normalization")
            if source_hashes.get("sha256") and not validation.get("provider_scope_verified"):
                satisfied.append("source hash and eDiscovery/export warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("permissions/retention/deleted limitation")
                satisfied.append("provider schema/timestamp warning")
            if export_manifest:
                satisfied.append("cloud export import manifest")
                if isinstance(export_manifest.get("source_viewer_locator"), Mapping):
                    satisfied.append("cloud export source locator")
            if archive_manifest:
                satisfied.append("cloud provider archive manifest")
            if m365_manifest:
                satisfied.append("M365 export parser manifest")
                if isinstance(m365_manifest.get("row_citation"), Mapping) and m365_manifest.get("row_citation", {}).get("row_hash"):
                    satisfied.append("M365 export source row citation")
                if isinstance(m365_manifest.get("large_data_controls"), Mapping) and m365_manifest.get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("M365 export review viewer controls")
            if m365_report_plan:
                satisfied.append("M365 export report-grade validation plan")
                if int(m365_report_plan.get("ready_slot_count") or 0) >= 4:
                    satisfied.append("M365 export report-grade ready slots")
            if trusted_diff.get("status") == "pass" and int(trusted_diff.get("gap_number") or 0) == 39:
                satisfied.append("trusted M365/eDiscovery export diff pass")
        gates.append(build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs))
    return gates


def build_cloud_export_trusted_diff(
    gap_number: int,
    rapid_rows: Iterable[Mapping[str, object]],
    trusted_rows: Iterable[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "cloud-export-trusted-diff",
) -> dict[str, object]:
    accepted_tools = CLOUD_TRUSTED_DIFF_TOOLS.get(gap_number, set())
    rapid_index = {_cloud_diff_key(row): _cloud_diff_values(row) for row in rapid_rows}
    trusted_index = {_cloud_diff_key(row): _cloud_diff_values(row) for row in trusted_rows}
    rapid_index.pop("", None)
    trusted_index.pop("", None)
    missing_in_trusted = sorted(key for key in rapid_index if key not in trusted_index)
    unexpected_in_trusted = sorted(key for key in trusted_index if key not in rapid_index)
    mismatches: list[dict[str, object]] = []
    for key in sorted(set(rapid_index).intersection(trusted_index)):
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field in (
            "service",
            "event_type",
            "timestamp",
            "subject",
            "message_id",
            "file_id",
            "file_name",
            "chat_id",
            "operation",
            "account_email",
            "body_sha256",
            "message_text_sha256",
            "url_sha256",
        ):
            left = rapid.get(field)
            right = trusted.get(field)
            if left not in (None, "") and right not in (None, "") and str(left) != str(right):
                mismatches.append({"row_key": key, "field": field, "rapid": str(left), "trusted": str(right)})
    tool_key = trusted_tool.strip().lower()
    tool_accepted = tool_key in accepted_tools
    status = (
        "pass"
        if tool_accepted
        and rapid_index
        and trusted_index
        and not missing_in_trusted
        and not unexpected_in_trusted
        and not mismatches
        else "fail"
    )
    return {
        "profile_version": "cloud-export-trusted-diff-v1",
        "comparison_id": comparison_id,
        "gap_number": gap_number,
        "status": status,
        "blocker_id": "" if status == "pass" else CLOUD_TRUSTED_DIFF_BLOCKERS.get(gap_number, "cloud-provider-diff-required"),
        "trusted_tool": trusted_tool,
        "trusted_tool_accepted": tool_accepted,
        "accepted_trusted_tools": sorted(accepted_tools),
        "rapid_row_count": len(rapid_index),
        "trusted_row_count": len(trusted_index),
        "matched_row_count": len(set(rapid_index).intersection(trusted_index)),
        "missing_in_trusted": missing_in_trusted[:200],
        "unexpected_in_trusted": unexpected_in_trusted[:200],
        "mismatched_fields": mismatches[:200],
        "evidence_summary": "Rapid cloud rows match trusted provider/export rows" if status == "pass" else "Trusted provider/export diff is missing or mismatched",
    }


def _cloud_diff_key(row: Mapping[str, object]) -> str:
    values = _cloud_diff_values(row)
    for field in ("message_id", "file_id", "chat_id", "account_email"):
        if values.get(field):
            return f"{field}:{values[field]}"
    parts = [
        str(values.get("service") or ""),
        str(values.get("event_type") or ""),
        str(values.get("timestamp") or ""),
        str(values.get("subject") or values.get("file_name") or values.get("operation") or ""),
        str(values.get("source_index") or ""),
    ]
    return "cloud-fingerprint:" + sha256_text("|".join(parts))


def _cloud_diff_values(row: Mapping[str, object]) -> dict[str, object]:
    source = row.get("details") if isinstance(row.get("details"), Mapping) else row
    return {
        "source_index": source.get("source_index"),
        "service": source.get("service"),
        "event_type": source.get("event_type"),
        "timestamp": source.get("timestamp"),
        "subject": source.get("subject"),
        "message_id": source.get("message_id"),
        "file_id": source.get("file_id"),
        "file_name": source.get("file_name"),
        "chat_id": source.get("chat_id"),
        "operation": source.get("operation"),
        "account_email": source.get("account_email"),
        "body_sha256": source.get("body_sha256"),
        "message_text_sha256": source.get("message_text_sha256"),
        "url_sha256": source.get("url_sha256"),
    }
