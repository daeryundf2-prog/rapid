"""Microsoft 365 export review profile, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .constants import (
    CLOUD_QC_PREP_CONTRACTS,
    CLOUD_QC_PREP_GOALS,
    M365_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS,
    M365_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    PARSER_VERSION,
)
from .values import optional_text, stable_cloud_json_sha256


def build_m365_export_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#39 Microsoft 365/Teams/OneDrive/SharePoint export source manifest."""
    review_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    workload_family = optional_text(review_profile.get("workload_family")) or m365_workload_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    row_pivots = {
        key: optional_text(details.get(key))
        for key in (
            "message_id",
            "reply_to_message_id",
            "chat_id",
            "channel_id",
            "team_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "file_id",
            "file_name",
            "owner",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
            "operation",
            "actor",
            "ip_address",
            "object_id",
            "timestamp",
            "url_sha256",
            "message_text_sha256",
            "archive_entry_name",
            "archive_json_row_index",
            "archive_csv_row_index",
            "csv_row_index",
        )
        if optional_text(details.get(key))
    }
    row_payload = {
        "artifact_type": artifact_type,
        "service": service,
        "workload_family": workload_family,
        "source_index": source_index,
        "source_path": source_path,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_pivots": row_pivots,
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "url_sha256": optional_text(details.get("url_sha256")),
    }
    manifest: dict[str, object] = {
        "manifest_version": "m365-export-parser-manifest-v1",
        "item_number": 39,
        "batch_id": "commercial-uplift-036-040",
        "gap_id": "#39",
        "qc_prep_item_number": 45,
        "qc_prep_item_goal": CLOUD_QC_PREP_GOALS[45],
        "qc_prep_contract": dict(CLOUD_QC_PREP_CONTRACTS[45]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "workload_family": workload_family,
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "row_citation": {
            **row_payload,
            "row_hash": stable_cloud_json_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "m365-export-workload-row",
                "source_path": source_path,
                "source_index": source_index,
                "workload_family": workload_family,
                "row_pivots": row_pivots,
            },
        },
        "parser_tracks": [
            {
                "track": "purview-graph-exchange-teams-onedrive-audit-json-import",
                "status": "implemented",
                "reportable_as": "m365-export-triage-pivot",
            },
            {
                "track": "tenant-custodian-query-scope-retention-proof",
                "status": "operator-supplied-evidence-required",
                "reportable_as": "not-tenant-or-scope-complete",
            },
            {
                "track": "teams-compliance-sharepoint-permission-provider-diff",
                "status": "known-answer-and-provider-diff-required",
                "reportable_as": "not-provider-complete",
            },
        ],
        "workload_review": {
            "profile_version": optional_text(review_profile.get("profile_version")),
            "expected_primary_pivots": list(review_profile.get("expected_primary_pivots") or []),
            "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "source_path_hints": dict(review_profile.get("source_path_hints") or {}),
            "graph_api_scope_status": optional_text(review_profile.get("graph_api_scope_status")),
            "teams_compliance_record_status": optional_text(review_profile.get("teams_compliance_record_status")),
            "sharepoint_permission_graph_status": optional_text(review_profile.get("sharepoint_permission_graph_status")),
            "retention_hold_policy_status": optional_text(review_profile.get("retention_hold_policy_status")),
            "deleted_or_version_history_status": optional_text(review_profile.get("deleted_or_version_history_status")),
            "provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status")),
        },
        "import_manifest_ref": {
            "manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
            "source_viewer_locator_present": isinstance(import_manifest.get("source_viewer_locator"), Mapping),
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "primary_pivot_present": bool(review_profile.get("primary_pivot_present")),
            "purview_export_manifest_attached": False,
            "tenant_scope_verified": False,
            "teams_compliance_record_reconciled": False,
            "sharepoint_permission_graph_built": False,
            "retention_deleted_version_state_validated": False,
            "provider_native_diff_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "metadata_collapsed_by_default": True,
            "viewer_default": "m365-workload-virtualized-row-review",
            "raw_values_redacted_by_default": True,
            "row_pivot_count": len(row_pivots),
        },
        "commercial_blockers": [
            "m365-purview-ediscovery-export-scope-required",
            "m365-tenant-custodian-query-original-package-hash-required",
            "teams-compliance-record-reconciliation-required",
            "sharepoint-onedrive-permission-graph-required",
            "retention-hold-deleted-version-history-validation-required",
            "m365-provider-native-diff-required",
        ],
        "required_before_report": [
            "attach Purview/eDiscovery export manifest, tenant/custodian scope, query, export timestamp, and original package hash",
            "validate Graph API scopes, pagination, throttling, and workload coverage when Graph/API collection is used",
            "reconcile Teams messages with Exchange compliance records, attachments, reactions, edits, and deletes",
            "validate OneDrive/SharePoint permissions, file versions, retention holds, deleted state, and audit retention",
            "diff selected rows against Purview, Graph, Exchange eDiscovery, Teams admin, or provider known-answer output",
        ],
        "reporting_status": "m365-export-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_m365_export_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    """#39 report-grade evidence slots for M365/Teams/OneDrive/SharePoint rows."""

    review_profile = (
        details.get("m365_export_review_profile")
        if isinstance(details.get("m365_export_review_profile"), Mapping)
        else {}
    )
    parser_manifest = (
        details.get("m365_export_parser_manifest")
        if isinstance(details.get("m365_export_parser_manifest"), Mapping)
        else {}
    )
    import_manifest = (
        details.get("cloud_export_import_manifest")
        if isinstance(details.get("cloud_export_import_manifest"), Mapping)
        else {}
    )
    validation_checks = (
        details.get("validation_checks")
        if isinstance(details.get("validation_checks"), Mapping)
        else {}
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    row_pivots = row_citation.get("row_pivots") if isinstance(row_citation.get("row_pivots"), Mapping) else {}
    workload_family = optional_text(review_profile.get("workload_family")) or m365_workload_family(
        service=service,
        artifact_type=artifact_type,
        source_path=source_path,
    )
    is_teams = workload_family == "teams"
    is_file = workload_family == "onedrive-sharepoint"
    is_audit = workload_family == "audit"
    has_source_hash = bool(source_hashes.get("sha256"))
    has_row_citation = bool(row_citation.get("row_hash"))
    has_source_viewer = isinstance(row_citation.get("source_viewer_locator"), Mapping)
    has_workload_pivot = bool(review_profile.get("primary_pivot_present") or row_pivots)
    has_teams_message_pivot = bool(
        details.get("message_id")
        or details.get("chat_id")
        or details.get("channel_id")
        or details.get("team_id")
        or details.get("message_text_sha256")
    )
    has_teams_inventory = bool(
        validation_checks.get("teams_message_review_profile_emitted")
        or validation_checks.get("teams_attachment_inventory_emitted")
        or validation_checks.get("teams_reaction_inventory_emitted")
    )
    has_file_identity = bool(details.get("file_id") or details.get("file_name") or details.get("url_sha256"))
    has_permission_inventory = bool(
        validation_checks.get("m365_file_permission_review_profile_emitted")
        or isinstance(details.get("m365_file_permission_review_profile"), Mapping)
    )
    has_file_state_inventory = bool(
        validation_checks.get("m365_file_state_review_profile_emitted")
        or isinstance(details.get("m365_file_state_review_profile"), Mapping)
    )
    has_audit_pivot = bool(
        details.get("operation") or details.get("actor") or details.get("ip_address") or details.get("object_id")
    )

    def slot(
        slot_id: str,
        status: str,
        *,
        blocking: bool,
        evidence: Mapping[str, object] | None = None,
        required_before_report: Sequence[str] | None = None,
    ) -> dict[str, object]:
        return {
            "id": slot_id,
            "status": status,
            "blocking": blocking,
            "evidence": dict(evidence or {}),
            "required_before_report": list(required_before_report or []),
        }

    slots = [
        slot(
            "source-m365-export-hash-integrity",
            "complete" if has_source_hash else "missing",
            blocking=not has_source_hash,
            evidence={"source_sha256": source_hashes.get("sha256", "")},
            required_before_report=["preserve the original M365/Purview/Graph export or copied source hash"],
        ),
        slot(
            "m365-row-citation",
            "complete" if has_row_citation else "missing",
            blocking=not has_row_citation,
            evidence={
                "row_hash": optional_text(row_citation.get("row_hash")),
                "source_index": source_index,
                "artifact_type": artifact_type,
            },
            required_before_report=["cite row hash, source index, workload family, and source path"],
        ),
        slot(
            "m365-workload-pivot-inventory",
            "complete" if has_workload_pivot else "missing",
            blocking=not has_workload_pivot,
            evidence={
                "workload_family": workload_family,
                "present_primary_pivots": list(review_profile.get("present_primary_pivots") or []),
                "row_pivot_keys": sorted(str(key) for key in row_pivots.keys()),
            },
            required_before_report=["verify workload-specific pivots identify the mail/message/file/audit row"],
        ),
        slot(
            "m365-source-viewer-locator",
            "complete" if has_source_viewer else "missing",
            blocking=not has_source_viewer,
            evidence={"viewer": "m365-export-workload-row" if has_source_viewer else ""},
            required_before_report=["open the M365 workload-row viewer before report selection"],
        ),
        slot(
            "teams-message-thread-pivot",
            "complete" if is_teams and has_teams_message_pivot else ("not-applicable" if not is_teams else "missing"),
            blocking=is_teams and not has_teams_message_pivot,
            evidence={
                "message_id": optional_text(details.get("message_id")),
                "chat_id": optional_text(details.get("chat_id")),
                "channel_id": optional_text(details.get("channel_id")),
                "team_id": optional_text(details.get("team_id")),
                "reply_to_message_id": optional_text(details.get("reply_to_message_id")),
            },
            required_before_report=["tie Teams rows to chat/channel/thread/message identifiers before report use"],
        ),
        slot(
            "teams-attachment-reaction-inventory",
            "complete" if is_teams and has_teams_inventory else ("not-applicable" if not is_teams else "missing"),
            blocking=is_teams and not has_teams_inventory,
            evidence={
                "attachment_count": int(details.get("attachment_count") or 0),
                "reaction_count": int(details.get("reaction_count") or 0),
                "attachment_profile_present": isinstance(details.get("teams_attachment_review_profile"), Mapping),
                "reaction_profile_present": isinstance(details.get("teams_reaction_review_profile"), Mapping),
            },
            required_before_report=["validate Teams attachment bytes, hosted content, reactions, edits, and deletes against provider evidence"],
        ),
        slot(
            "onedrive-sharepoint-file-permission-pivot",
            "complete" if is_file and has_file_identity and has_permission_inventory else (
                "not-applicable" if not is_file else "missing"
            ),
            blocking=is_file and not (has_file_identity and has_permission_inventory),
            evidence={
                "file_id": optional_text(details.get("file_id")),
                "file_name": optional_text(details.get("file_name")),
                "permission_count": int(details.get("permission_count") or 0),
                "sharing_link_count": int(details.get("sharing_link_count") or 0),
            },
            required_before_report=["validate SharePoint/OneDrive permission graph and sharing link scope"],
        ),
        slot(
            "onedrive-sharepoint-version-deleted-retention-pivot",
            "complete" if is_file and has_file_state_inventory else ("not-applicable" if not is_file else "missing"),
            blocking=is_file and not has_file_state_inventory,
            evidence={
                "version_id": optional_text(details.get("version_id")),
                "version_count": int(details.get("version_count") or 0),
                "deleted_status": optional_text(details.get("deleted_status")),
                "retention_label": optional_text(details.get("retention_label")),
            },
            required_before_report=["validate version history, retention hold, recycle-bin, and deleted-state semantics"],
        ),
        slot(
            "m365-audit-operation-pivot",
            "complete" if is_audit and has_audit_pivot else ("not-applicable" if not is_audit else "missing"),
            blocking=is_audit and not has_audit_pivot,
            evidence={
                "operation": optional_text(details.get("operation")),
                "actor_present": bool(details.get("actor")),
                "ip_address_present": bool(details.get("ip_address")),
                "object_id": optional_text(details.get("object_id")),
            },
            required_before_report=["validate audit workload, retention window, actor/object attribution, and provider completeness"],
        ),
        slot(
            "m365-ediscovery-scope-manifest",
            "external-scope-manifest-required",
            blocking=True,
            evidence={
                "purview_export_manifest_attached": bool(review_profile.get("purview_export_manifest_attached")),
                "provider_scope_verified": bool(validation_checks.get("provider_scope_verified")),
            },
            required_before_report=["attach Purview/eDiscovery export manifest, tenant, custodian, query, and export timestamp"],
        ),
        slot(
            "m365-original-export-package-hash",
            "external-package-proof-required",
            blocking=True,
            evidence={
                "archive_entry_name": optional_text(details.get("archive_entry_name")),
                "archive_embedded_row": bool(validation_checks.get("archive_embedded_row")),
                "original_export_hash_verified": bool(validation_checks.get("original_export_hash_verified")),
            },
            required_before_report=["prove original eDiscovery/Graph export package completeness and SHA256"],
        ),
        slot(
            "m365-graph-scope-pagination-throttle",
            "external-api-run-required",
            blocking=True,
            evidence={"graph_api_scope_status": optional_text(review_profile.get("graph_api_scope_status"))},
            required_before_report=["validate Graph scopes, pagination cursors, throttling/backoff, and workload coverage"],
        ),
        slot(
            "teams-exchange-compliance-reconciliation",
            "pending-provider-reconcile" if is_teams else "not-applicable",
            blocking=is_teams,
            evidence={
                "teams_compliance_record_status": optional_text(
                    review_profile.get("teams_compliance_record_status")
                )
            },
            required_before_report=["reconcile Teams rows with Exchange compliance records and provider-native exports"],
        ),
        slot(
            "sharepoint-permission-graph-reconciliation",
            "pending-provider-graph" if is_file else "not-applicable",
            blocking=is_file,
            evidence={
                "sharepoint_permission_graph_status": optional_text(
                    review_profile.get("sharepoint_permission_graph_status")
                )
            },
            required_before_report=["build and validate SharePoint/OneDrive permission and sharing graph"],
        ),
        slot(
            "m365-retention-deleted-version-validation",
            "pending-retention-diff" if is_file or is_audit else "not-applicable",
            blocking=is_file or is_audit,
            evidence={
                "retention_hold_policy_status": optional_text(review_profile.get("retention_hold_policy_status")),
                "deleted_or_version_history_status": optional_text(
                    review_profile.get("deleted_or_version_history_status")
                ),
            },
            required_before_report=["validate retention holds, deleted items, recycle-bin state, and version history against provider evidence"],
        ),
        slot(
            "m365-provider-native-row-diff",
            "pending-cross-tool-validate",
            blocking=True,
            evidence={"provider_native_diff_status": optional_text(review_profile.get("provider_native_diff_status"))},
            required_before_report=["diff selected rows against Purview, Graph, Exchange eDiscovery, Teams admin, or known-answer output"],
        ),
        slot(
            "microsoft-provider-schema-version-tracking",
            "external-schema-matrix-required",
            blocking=True,
            evidence={"parser_version": PARSER_VERSION, "source_format": optional_text(details.get("source_format"))},
            required_before_report=["track M365/Purview/Graph export schema versions and parser compatibility by export date"],
        ),
        slot(
            "independent-m365-export-review",
            "independent-review-required",
            blocking=True,
            evidence={"gap_id": "#39"},
            required_before_report=["attach independent reviewer signoff before commercial/report-grade wording"],
        ),
    ]
    ready_slot_count = sum(1 for item in slots if item["status"] == "complete")
    blocking_slot_count = sum(1 for item in slots if item["blocking"])
    plan: dict[str, object] = {
        "profile_version": M365_EXPORT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 39,
        "gap_id": "#39",
        "batch_id": "commercial-uplift-036-040",
        "qc_prep_item_number": 45,
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "workload_family": workload_family,
        "source_format": optional_text(details.get("source_format")),
        "source_path": source_path,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "cloud_export_import_manifest_sha256": optional_text(import_manifest.get("manifest_sha256")),
        "m365_export_parser_manifest_sha256": optional_text(parser_manifest.get("manifest_sha256")),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "validation_commands": [
            "source-m365-purview-ediscovery-scope-manifest",
            "m365-provider-native-purview-graph-exchange-teams-diff",
            "m365-known-answer-run",
            "teams-compliance-attachment-reaction-reconciliation",
            "sharepoint-onedrive-permission-retention-version-validation",
            "independent-m365-export-review",
        ],
        "evidence_slots": slots,
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": blocking_slot_count,
        "blockers": list(M365_EXPORT_REPORT_GRADE_VALIDATION_BLOCKERS),
        "required_before_report": [
            "attach Purview/eDiscovery/Graph export scope, tenant/custodian/query proof, export timestamp, and original package hash",
            "diff high-value mail, Teams, OneDrive, SharePoint, and audit rows against Microsoft provider-native evidence",
            "validate Teams compliance records, attachments, reactions, edit/delete state, SharePoint permission graph, retention, deleted-state, version history, audit retention, and schema-version semantics",
            "attach independent review before commercial-grade or testimony-grade claims",
        ],
    }
    plan["manifest_sha256"] = stable_cloud_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


def m365_export_review_profile(
    *,
    family: str,
    service: str,
    artifact_type: str,
    source_path: str,
    details: Mapping[str, object],
) -> dict[str, object]:
    if family != "microsoft-365":
        return {}
    workload_family = m365_workload_family(service=service, artifact_type=artifact_type, source_path=source_path)
    primary_pivots = {
        "exchange": ["message_id", "subject", "from", "to", "body_sha256"],
        "teams": [
            "chat_id",
            "channel_id",
            "team_id",
            "message_id",
            "reply_to_message_id",
            "sender",
            "attachment_count",
            "reaction_count",
            "message_text_sha256",
        ],
        "onedrive-sharepoint": [
            "file_id",
            "file_name",
            "owner",
            "url_sha256",
            "size",
            "permission_count",
            "sharing_link_count",
            "version_id",
            "deleted_status",
        ],
        "audit": ["operation", "actor", "ip_address", "user_agent", "object_id"],
        "tenant-account": ["account_email", "account_name", "timestamp"],
    }
    expected = primary_pivots.get(workload_family, ["timestamp", "source_hashes"])
    present = [pivot for pivot in expected if optional_text(details.get(pivot)) or details.get(pivot) not in (None, "", [])]
    source_lower = source_path.lower()
    return {
        "profile_version": "m365-export-review-v1",
        "workload_family": workload_family,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_track": "m365-purview-graph-ediscovery-review",
        "source_path_hints": {
            "purview_or_ediscovery_path": "purview" in source_lower or "ediscovery" in source_lower,
            "teams_path": "teams" in source_lower,
            "onedrive_path": "onedrive" in source_lower,
            "sharepoint_path": "sharepoint" in source_lower,
            "exchange_path": "exchange" in source_lower or "mail" in source_lower,
            "audit_path": "audit" in source_lower,
        },
        "expected_primary_pivots": expected,
        "present_primary_pivots": present,
        "primary_pivot_present": bool(present),
        "purview_export_manifest_attached": False,
        "graph_api_scope_status": "not-validated",
        "teams_compliance_record_status": "not-validated",
        "sharepoint_permission_graph_status": "not-built",
        "retention_hold_policy_status": "not-validated",
        "deleted_or_version_history_status": "not-validated",
        "provider_native_diff_status": "not-attached",
        "review_display_mode": "m365-workload-row-with-ediscovery-retention-permission-metadata-collapsed",
        "required_before_report": [
            "attach Purview/eDiscovery export manifest, tenant/custodian scope, search query, export time, and original package hash",
            "validate Graph API scopes, pagination, throttling, and selected workload coverage when API collection is used",
            "reconcile Teams messages with Exchange compliance records, attachments, reactions, edits, and deletes",
            "validate OneDrive/SharePoint permissions, file versions, retention holds, deleted state, and audit retention before report-grade claims",
        ],
    }


def m365_workload_family(*, service: str, artifact_type: str, source_path: str) -> str:
    lowered = f"{service} {artifact_type} {source_path}".lower()
    if "teams" in lowered or artifact_type == "cloud-message":
        return "teams"
    if "onedrive" in lowered or "sharepoint" in lowered or artifact_type == "cloud-file":
        return "onedrive-sharepoint"
    if "audit" in lowered or artifact_type == "cloud-audit":
        return "audit"
    if "exchange" in lowered or "mail" in lowered or artifact_type == "cloud-mail":
        return "exchange"
    if artifact_type == "cloud-account":
        return "tenant-account"
    return "m365-export"
