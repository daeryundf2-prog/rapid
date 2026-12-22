"""Uplift evidence, functional profile and reportability decision for messenger rows."""

from __future__ import annotations

from collections.abc import Mapping

from ...review import build_forensic_review
from ..constants import (
    CHAT_APP_GAP_IDS,
    CHAT_APP_PROFILES,
    CHAT_APP_TRUSTED_DIFF_CHECKS,
    FUNCTIONAL_SOURCE_BATCH_ID,
    MAX_CHAT_DB_SAMPLE_ROWS,
    MAX_SQLITE_TABLES,
)
from ..detect import service_family
from ..helpers import (
    chat_app_blockers,
    chat_app_gap_ids,
    list_or_empty,
    mapping_or_empty,
    optional_text,
)
from ..validation_plans import manifest_refs
from .service_profiles import (
    MESSENGER_KEY_PREFIXES,
    MESSENGER_MANIFEST_REFS,
    chat_app_qc_prep_contracts,
    chat_app_qc_prep_item_numbers,
    chat_app_report_grade_assessment,
)


def chat_app_review_payload(
    artifact_type: str,
    details: Mapping[str, object],
    *,
    source_tool: str = "",
    source_format: str = "",
    source_index: int = 0,
    source_hashes: Mapping[str, str] | None = None,
) -> dict[str, object]:
    service = optional_text(details.get("service"))
    if artifact_type == "mobile-message" and service not in CHAT_APP_GAP_IDS:
        return {}
    if artifact_type != "mobile-chat-database" and service not in CHAT_APP_GAP_IDS:
        return {}
    gap_ids = chat_app_gap_ids(service)
    report_grade = chat_app_report_grade_assessment(service)
    hashes = source_hashes or {}
    return {
        "chat_app_forensic_review": build_forensic_review(
            gap_id=gap_ids[0] if gap_ids else "#31",
            artifact_goal=f"{service or 'Chat app'} authorized export/database message evidence",
            primary_evidence=[
                f"artifact_type={artifact_type}",
                f"service={service or 'unknown'}",
                f"conversation_id={optional_text(details.get('conversation_id'))}",
                f"message_id={optional_text(details.get('message_id'))}",
                f"schema_version={optional_text(details.get('schema_version'))}",
            ],
            validation_required=True,
            report_grade_assessment=report_grade,
            blockers=chat_app_blockers(service),
            caveats=[
                "Service-specific encrypted stores, deleted rows, attachment recovery, and sync semantics remain validation-gated.",
                "Use original acquisition/export logs, app version, timezone, and account ownership before reporting message conclusions.",
            ],
        ),
        "chat_app_commercial_uplift_evidence": chat_app_commercial_uplift_evidence(
            artifact_type=artifact_type,
            service=service,
            source_tool=source_tool,
            source_format=source_format,
            source_index=source_index,
            source_hashes=hashes,
            details=details,
            report_grade=report_grade,
        ),
    }


def chat_app_commercial_uplift_evidence(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    gap_ids = chat_app_gap_ids(service)
    item_numbers = sorted(
        int(gap_id.lstrip("#"))
        for gap_id in gap_ids
        if gap_id.startswith("#") and gap_id.lstrip("#").isdigit()
    )
    qc_prep_item_numbers = chat_app_qc_prep_item_numbers(service)
    issue_matrix = [
        item for item in details.get("chat_app_issue_matrix") or [] if isinstance(item, Mapping)
    ]
    table_summaries = list_or_empty(details.get("table_summaries"))
    objectives = {
        31: "Expose KakaoTalk export/database evidence, BigBang compatibility state, and schema/encryption/deleted-record blockers.",
        32: "Expose WhatsApp export/database evidence, msgstore/contact/media pivots, and crypt/deleted-row blockers.",
        33: "Expose Telegram export/database evidence, account/cache/media attribution, and encrypted local-store blockers.",
        34: "Expose Signal export/database evidence, thread/recipient inventory, and SQLCipher/key authority blockers.",
        35: "Expose extended messenger export evidence, service profile coverage, media/reaction pivots, and schema/ephemeral blockers.",
    }
    source_refs = [
        f"source_tool:{source_tool}",
        f"source_format:{source_format}",
        f"source_index:{source_index}",
        f"source_sha256:{source_hashes.get('sha256', '')}",
        f"artifact_type:{artifact_type}",
        f"service:{service or 'unknown'}",
    ]
    for key in ("conversation_id", "message_id", "database_name", "schema_version", "app_version"):
        value = optional_text(details.get(key))
        if value:
            source_refs.append(f"{key}:{value}")
    passed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if item.get("passed")]
    failed_issue_matrix_ids = [str(item.get("id")) for item in issue_matrix if not item.get("passed")]
    trusted_diff = (
        details.get("chat_app_trusted_diff")
        if isinstance(details.get("chat_app_trusted_diff"), Mapping)
        else {"status": "not-attached", "commercial_grade_evidence": False}
    )
    messenger_manifest = mapping_or_empty(details.get("messenger_export_framework_manifest"))
    source_refs.extend(manifest_refs(details, MESSENGER_MANIFEST_REFS))
    return {
        "batch_id": "commercial-uplift-031-035",
        "item_numbers": item_numbers,
        "qc_prep_item_numbers": qc_prep_item_numbers,
        "qc_prep_contracts": chat_app_qc_prep_contracts(service),
        "functional_priority_profile": messenger_export_functional_profile(
            artifact_type=artifact_type,
            service=service,
            source_tool=source_tool,
            source_format=source_format,
            source_hashes=source_hashes,
            details=details,
            item_numbers=item_numbers,
            failed_issue_matrix_ids=failed_issue_matrix_ids,
            trusted_diff=trusted_diff,
        ),
        "implementation_track": "messenger-service-parser-validation",
        "objective": " ".join(objectives[number] for number in item_numbers if number in objectives),
        "reportability_decision": chat_app_reportability_decision(
            service=service,
            item_numbers=item_numbers,
            source_tool=source_tool,
            artifact_type=artifact_type,
            failed_issue_matrix_ids=failed_issue_matrix_ids,
            report_grade=report_grade,
            details=details,
            trusted_diff=trusted_diff,
        ),
        "chat_app_trusted_diff": trusted_diff,
        "source_refs": source_refs,
        "passed_issue_matrix_ids": passed_issue_matrix_ids,
        "failed_issue_matrix_ids": failed_issue_matrix_ids,
        "report_grade_status": str(report_grade.get("status") or ""),
        "commercial_blockers": list(report_grade.get("blockers") or chat_app_blockers(service)),
        "large_data_controls": {
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "max_chat_db_sample_rows": MAX_CHAT_DB_SAMPLE_ROWS,
            "table_summary_count": len(table_summaries),
            "messenger_export_framework_manifest_hash": optional_text(messenger_manifest.get("manifest_sha256")),
            "messenger_row_citation_present": bool(
                mapping_or_empty(messenger_manifest.get("row_citation")).get("row_hash")
            ),
            "messenger_table_citation_count": int(messenger_manifest.get("table_citation_count") or 0),
            **_service_manifest_controls(details),
            "known_service_profile": service in CHAT_APP_GAP_IDS,
            **{
                f"{prefix}_{kind}_review_profile_present": bool(details.get(f"{prefix}_{kind}_review_profile"))
                for prefix in MESSENGER_KEY_PREFIXES
                for kind in ("message", "database")
            },
            "service_specific_native_database_decode": False,
            "encrypted_store_decryption": False,
            "deleted_record_recovery": False,
            "known_answer_service_corpus_required": True,
        },
        "next_internal_step": "Add service/version-specific schema mappers, encrypted-store authority workflows, attachment recovery checks, and known-answer corpora for each messenger.",
        "external_evidence_required": True,
    }


def _service_manifest_controls(details: Mapping[str, object]) -> dict[str, object]:
    controls: dict[str, object] = {}
    for prefix, (manifest, plan, row_citation) in _service_records(details).items():
        controls.update(
            {
                f"{prefix}_parser_manifest_hash": optional_text(manifest.get("manifest_sha256")),
                f"{prefix}_report_grade_validation_plan_hash": optional_text(plan.get("manifest_sha256")),
                f"{prefix}_report_grade_validation_ready_slot_count": int(plan.get("ready_slot_count") or 0),
                f"{prefix}_report_grade_validation_blocking_slot_count": int(plan.get("blocking_slot_count") or 0),
                f"{prefix}_source_row_citation_present": bool(row_citation.get("row_hash")),
                f"{prefix}_review_viewer_controls_present": bool(
                    mapping_or_empty(manifest.get("large_data_controls")).get("viewer_default")
                ),
            }
        )
    return controls


def messenger_export_functional_profile(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
    item_numbers: list[int],
    failed_issue_matrix_ids: list[str],
    trusted_diff: Mapping[str, object],
) -> dict[str, object]:
    table_summaries = list_or_empty(details.get("table_summaries"))
    messenger_manifest = mapping_or_empty(details.get("messenger_export_framework_manifest"))
    row_citation = mapping_or_empty(messenger_manifest.get("row_citation"))
    service_records = _service_records(details)
    failed_checks: list[str] = []
    if not service or service not in CHAT_APP_GAP_IDS:
        failed_checks.append("messenger-service-profile-not-known")
    if not source_hashes.get("sha256"):
        failed_checks.append("messenger-source-sha256-missing")
    if failed_issue_matrix_ids:
        failed_checks.extend(f"issue:{item}" for item in failed_issue_matrix_ids)
    if trusted_diff.get("status") != "pass":
        failed_checks.append("messenger-trusted-export-or-native-db-diff-required")
    if not messenger_manifest:
        failed_checks.append("messenger-export-framework-manifest-not-emitted")
    observed = _observed_service_prefix(service)
    if observed:
        slug = observed.replace("_", "-")
        manifest, plan, service_citation = service_records[observed]
        if not manifest:
            failed_checks.append(f"{slug}-parser-manifest-not-emitted")
        if not plan:
            failed_checks.append(f"{slug}-report-grade-validation-plan-not-emitted")
        if not service_citation.get("row_hash"):
            failed_checks.append(f"{slug}-source-row-citation-not-emitted")
    if not row_citation.get("row_hash"):
        failed_checks.append("messenger-source-row-citation-not-emitted")
    supported_services = [str(profile["service"]) for profile in CHAT_APP_PROFILES]
    table_citation_count = int(messenger_manifest.get("table_citation_count") or 0)
    passed_validation_check_ids = [
        "authorized-export-row-normalized",
        "messenger-service-profile-detected",
        "message-participant-media-reaction-fields-normalized",
        "chat-database-table-inventory-enabled",
        "secret-values-not-exposed-by-default",
    ]
    if messenger_manifest:
        passed_validation_check_ids.append("messenger-export-framework-manifest-emitted")
    if row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("messenger-source-locator-emitted")
    if table_citation_count:
        passed_validation_check_ids.append("messenger-table-citation-inventory-emitted")
    service_controls: dict[str, object] = {}
    for prefix, (manifest, plan, service_citation) in service_records.items():
        slug = prefix.replace("_", "-")
        if manifest:
            passed_validation_check_ids.append(f"{slug}-parser-manifest-emitted")
        if plan:
            passed_validation_check_ids.append(f"{slug}-report-grade-validation-plan-emitted")
        if service_citation.get("source_viewer_locator"):
            passed_validation_check_ids.append(f"{slug}-source-locator-emitted")
        service_controls[f"{prefix}_parser_manifest_hash"] = optional_text(manifest.get("manifest_sha256"))
        service_controls[f"{prefix}_report_grade_validation_plan_hash"] = optional_text(plan.get("manifest_sha256"))
        service_controls[f"{prefix}_row_citation_present"] = bool(service_citation.get("row_hash"))
    return {
        "item_number": 50,
        "batch_id": FUNCTIONAL_SOURCE_BATCH_ID,
        "qc_prep_item_numbers": chat_app_qc_prep_item_numbers(service),
        "qc_prep_contracts": chat_app_qc_prep_contracts(service),
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "artifact_type": artifact_type,
            "service": service,
            "service_family": service_family(service),
            "source_tool": source_tool,
            "source_format": source_format,
            "source_sha256_present": bool(source_hashes.get("sha256")),
            "known_service_profile": service in CHAT_APP_GAP_IDS,
            "supported_service_count": len(supported_services),
            "supported_services": supported_services,
            "conversation_id_present": bool(optional_text(details.get("conversation_id"))),
            "message_id_present": bool(optional_text(details.get("message_id"))),
            "message_text_hash_present": bool(optional_text(details.get("message_text_sha256"))),
            "media_reference_hash_present": bool(optional_text(details.get("media_reference_sha256"))),
            "reaction_present": bool(optional_text(details.get("reaction"))),
            "table_summary_count": len(table_summaries),
            "messenger_export_framework_manifest_hash": optional_text(messenger_manifest.get("manifest_sha256")),
            "messenger_row_citation_present": bool(row_citation.get("row_hash")),
            "messenger_table_citation_count": table_citation_count,
            **service_controls,
            "mapped_legacy_items": item_numbers,
            "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        },
        "passed_validation_check_ids": passed_validation_check_ids,
        "failed_validation_check_ids": sorted(set(failed_checks)),
        "reportability_decision": {
            "allowed_use": "messenger-authorized-export-or-database-triage-pivot",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Messenger content remains service/version/export scoped until schema, encryption, deleted-state, attachment, and trusted diff evidence are attached.",
        },
    }


def _service_records(
    details: Mapping[str, object],
) -> dict[str, tuple[Mapping[str, object], Mapping[str, object], Mapping[str, object]]]:
    """Parser manifest, validation plan and row citation of each messenger family, empty when not attached."""
    records = {}
    for prefix in MESSENGER_KEY_PREFIXES:
        manifest = mapping_or_empty(details.get(f"{prefix}_parser_manifest"))
        plan = mapping_or_empty(details.get(f"{prefix}_report_grade_validation_plan"))
        records[prefix] = (manifest, plan, mapping_or_empty(manifest.get("row_citation")))
    return records


def _observed_service_prefix(service: str) -> str:
    if service in {"KakaoTalk", "WhatsApp", "Telegram", "Signal"}:
        return service.lower()
    return "extended_messenger" if chat_app_gap_ids(service) == ["#35"] else ""


def chat_app_reportability_decision(
    *,
    service: str,
    item_numbers: list[int],
    source_tool: str,
    artifact_type: str,
    failed_issue_matrix_ids: list[str],
    report_grade: Mapping[str, object],
    details: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade.get("blockers") or chat_app_blockers(service) if str(item)}
    blockers.update(f"issue:{item}" for item in failed_issue_matrix_ids)
    if service == "KakaoTalk":
        compatibility = details.get("kakaotalk_compatibility_assessment")
        if isinstance(compatibility, Mapping) and not compatibility.get("report_grade_ready"):
            blockers.update(str(item) for item in compatibility.get("blockers") or [] if str(item))
    if not trusted_diff or trusted_diff.get("status") != "pass":
        for number in item_numbers:
            trusted_check = CHAT_APP_TRUSTED_DIFF_CHECKS.get(number)
            if trusted_check:
                blockers.add(trusted_check[1])
    primary = item_numbers[0] if item_numbers else 35
    decisions = {
        31: ("do-not-report-kakaotalk-message-content-as-decrypted-complete", "kakaotalk-export-or-inventory-triage-pivot"),
        32: ("do-not-report-whatsapp-message-content-as-crypt-or-deleted-complete", "whatsapp-export-or-db-inventory-triage-pivot"),
        33: ("do-not-report-telegram-message-content-as-local-store-complete", "telegram-export-or-cache-triage-pivot"),
        34: ("do-not-report-signal-message-content-as-sqlcipher-complete", "signal-export-or-inventory-triage-pivot"),
        35: ("do-not-report-extended-messenger-content-as-service-complete", "extended-messenger-export-triage-pivot"),
    }
    decision, allowed_use = decisions.get(primary, ("do-not-report-messenger-content-as-commercial-grade", "messenger-triage-pivot"))
    return {
        "profile_version": "messenger-reportability-decision-v1",
        "commercial_gap_ids": [f"#{number}" for number in item_numbers],
        "qc_prep_item_numbers": chat_app_qc_prep_item_numbers(service),
        "qc_prep_contracts": chat_app_qc_prep_contracts(service),
        "decision": decision,
        "allowed_use": allowed_use,
        "service": service or "unknown",
        "source_tool": source_tool,
        "artifact_type": artifact_type,
        "blockers": sorted(blockers),
        "failed_issue_matrix_ids": list(failed_issue_matrix_ids),
        "message_text_hash_only_default": True,
        "encrypted_store_decryption_complete": False,
        "deleted_record_recovery_complete": False,
        "ready_for_court_report": False,
        "required_before_report": [
            "attach app/service version, account ownership, timezone, and original acquisition/export logs",
            "validate service-specific schema and deleted/ephemeral semantics against known-answer corpora",
            "document encrypted-store or key/authority workflow before relying on message content",
            "cross-check important rows against the original forensic tool or service export view",
        ],
    }
