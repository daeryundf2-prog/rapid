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
from ..helpers import chat_app_blockers, chat_app_gap_ids, optional_text
from .service_profiles import (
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
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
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
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    kakaotalk_manifest = (
        details.get("kakaotalk_parser_manifest")
        if isinstance(details.get("kakaotalk_parser_manifest"), Mapping)
        else {}
    )
    kakaotalk_validation_plan = (
        details.get("kakaotalk_report_grade_validation_plan")
        if isinstance(details.get("kakaotalk_report_grade_validation_plan"), Mapping)
        else {}
    )
    whatsapp_manifest = (
        details.get("whatsapp_parser_manifest")
        if isinstance(details.get("whatsapp_parser_manifest"), Mapping)
        else {}
    )
    whatsapp_validation_plan = (
        details.get("whatsapp_report_grade_validation_plan")
        if isinstance(details.get("whatsapp_report_grade_validation_plan"), Mapping)
        else {}
    )
    telegram_manifest = (
        details.get("telegram_parser_manifest")
        if isinstance(details.get("telegram_parser_manifest"), Mapping)
        else {}
    )
    telegram_validation_plan = (
        details.get("telegram_report_grade_validation_plan")
        if isinstance(details.get("telegram_report_grade_validation_plan"), Mapping)
        else {}
    )
    signal_manifest = (
        details.get("signal_parser_manifest")
        if isinstance(details.get("signal_parser_manifest"), Mapping)
        else {}
    )
    signal_validation_plan = (
        details.get("signal_report_grade_validation_plan")
        if isinstance(details.get("signal_report_grade_validation_plan"), Mapping)
        else {}
    )
    extended_messenger_manifest = (
        details.get("extended_messenger_parser_manifest")
        if isinstance(details.get("extended_messenger_parser_manifest"), Mapping)
        else {}
    )
    extended_messenger_validation_plan = (
        details.get("extended_messenger_report_grade_validation_plan")
        if isinstance(details.get("extended_messenger_report_grade_validation_plan"), Mapping)
        else {}
    )
    manifest_hash = optional_text(messenger_manifest.get("manifest_sha256"))
    kakaotalk_manifest_hash = optional_text(kakaotalk_manifest.get("manifest_sha256"))
    kakaotalk_validation_plan_hash = optional_text(kakaotalk_validation_plan.get("manifest_sha256"))
    whatsapp_manifest_hash = optional_text(whatsapp_manifest.get("manifest_sha256"))
    whatsapp_validation_plan_hash = optional_text(whatsapp_validation_plan.get("manifest_sha256"))
    telegram_manifest_hash = optional_text(telegram_manifest.get("manifest_sha256"))
    telegram_validation_plan_hash = optional_text(telegram_validation_plan.get("manifest_sha256"))
    signal_manifest_hash = optional_text(signal_manifest.get("manifest_sha256"))
    signal_validation_plan_hash = optional_text(signal_validation_plan.get("manifest_sha256"))
    extended_messenger_manifest_hash = optional_text(extended_messenger_manifest.get("manifest_sha256"))
    extended_messenger_validation_plan_hash = optional_text(extended_messenger_validation_plan.get("manifest_sha256"))
    if manifest_hash:
        source_refs.append(f"messenger_manifest_sha256:{manifest_hash}")
    if kakaotalk_manifest_hash:
        source_refs.append(f"kakaotalk_parser_manifest_sha256:{kakaotalk_manifest_hash}")
    if kakaotalk_validation_plan_hash:
        source_refs.append(f"kakaotalk_report_grade_validation_plan_sha256:{kakaotalk_validation_plan_hash}")
    if whatsapp_manifest_hash:
        source_refs.append(f"whatsapp_parser_manifest_sha256:{whatsapp_manifest_hash}")
    if whatsapp_validation_plan_hash:
        source_refs.append(f"whatsapp_report_grade_validation_plan_sha256:{whatsapp_validation_plan_hash}")
    if telegram_manifest_hash:
        source_refs.append(f"telegram_parser_manifest_sha256:{telegram_manifest_hash}")
    if telegram_validation_plan_hash:
        source_refs.append(f"telegram_report_grade_validation_plan_sha256:{telegram_validation_plan_hash}")
    if signal_manifest_hash:
        source_refs.append(f"signal_parser_manifest_sha256:{signal_manifest_hash}")
    if signal_validation_plan_hash:
        source_refs.append(f"signal_report_grade_validation_plan_sha256:{signal_validation_plan_hash}")
    if extended_messenger_manifest_hash:
        source_refs.append(f"extended_messenger_parser_manifest_sha256:{extended_messenger_manifest_hash}")
    if extended_messenger_validation_plan_hash:
        source_refs.append(
            f"extended_messenger_report_grade_validation_plan_sha256:{extended_messenger_validation_plan_hash}"
        )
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
            "messenger_export_framework_manifest_hash": manifest_hash,
            "messenger_row_citation_present": bool(
                isinstance(messenger_manifest.get("row_citation"), Mapping)
                and messenger_manifest.get("row_citation", {}).get("row_hash")
            ),
            "messenger_table_citation_count": int(messenger_manifest.get("table_citation_count") or 0),
            "kakaotalk_parser_manifest_hash": kakaotalk_manifest_hash,
            "kakaotalk_report_grade_validation_plan_hash": kakaotalk_validation_plan_hash,
            "kakaotalk_report_grade_validation_ready_slot_count": int(
                kakaotalk_validation_plan.get("ready_slot_count") or 0
            ),
            "kakaotalk_report_grade_validation_blocking_slot_count": int(
                kakaotalk_validation_plan.get("blocking_slot_count") or 0
            ),
            "kakaotalk_source_row_citation_present": bool(
                isinstance(kakaotalk_manifest.get("row_citation"), Mapping)
                and kakaotalk_manifest.get("row_citation", {}).get("row_hash")
            ),
            "kakaotalk_review_viewer_controls_present": bool(
                isinstance(kakaotalk_manifest.get("large_data_controls"), Mapping)
                and kakaotalk_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "whatsapp_parser_manifest_hash": whatsapp_manifest_hash,
            "whatsapp_report_grade_validation_plan_hash": whatsapp_validation_plan_hash,
            "whatsapp_report_grade_validation_ready_slot_count": int(
                whatsapp_validation_plan.get("ready_slot_count") or 0
            ),
            "whatsapp_report_grade_validation_blocking_slot_count": int(
                whatsapp_validation_plan.get("blocking_slot_count") or 0
            ),
            "whatsapp_source_row_citation_present": bool(
                isinstance(whatsapp_manifest.get("row_citation"), Mapping)
                and whatsapp_manifest.get("row_citation", {}).get("row_hash")
            ),
            "whatsapp_review_viewer_controls_present": bool(
                isinstance(whatsapp_manifest.get("large_data_controls"), Mapping)
                and whatsapp_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "telegram_parser_manifest_hash": telegram_manifest_hash,
            "telegram_report_grade_validation_plan_hash": telegram_validation_plan_hash,
            "telegram_report_grade_validation_ready_slot_count": int(
                telegram_validation_plan.get("ready_slot_count") or 0
            ),
            "telegram_report_grade_validation_blocking_slot_count": int(
                telegram_validation_plan.get("blocking_slot_count") or 0
            ),
            "telegram_source_row_citation_present": bool(
                isinstance(telegram_manifest.get("row_citation"), Mapping)
                and telegram_manifest.get("row_citation", {}).get("row_hash")
            ),
            "telegram_review_viewer_controls_present": bool(
                isinstance(telegram_manifest.get("large_data_controls"), Mapping)
                and telegram_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "signal_parser_manifest_hash": signal_manifest_hash,
            "signal_report_grade_validation_plan_hash": signal_validation_plan_hash,
            "signal_report_grade_validation_ready_slot_count": int(
                signal_validation_plan.get("ready_slot_count") or 0
            ),
            "signal_report_grade_validation_blocking_slot_count": int(
                signal_validation_plan.get("blocking_slot_count") or 0
            ),
            "signal_source_row_citation_present": bool(
                isinstance(signal_manifest.get("row_citation"), Mapping)
                and signal_manifest.get("row_citation", {}).get("row_hash")
            ),
            "signal_review_viewer_controls_present": bool(
                isinstance(signal_manifest.get("large_data_controls"), Mapping)
                and signal_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "extended_messenger_parser_manifest_hash": extended_messenger_manifest_hash,
            "extended_messenger_report_grade_validation_plan_hash": extended_messenger_validation_plan_hash,
            "extended_messenger_report_grade_validation_ready_slot_count": int(
                extended_messenger_validation_plan.get("ready_slot_count") or 0
            ),
            "extended_messenger_report_grade_validation_blocking_slot_count": int(
                extended_messenger_validation_plan.get("blocking_slot_count") or 0
            ),
            "extended_messenger_source_row_citation_present": bool(
                isinstance(extended_messenger_manifest.get("row_citation"), Mapping)
                and extended_messenger_manifest.get("row_citation", {}).get("row_hash")
            ),
            "extended_messenger_review_viewer_controls_present": bool(
                isinstance(extended_messenger_manifest.get("large_data_controls"), Mapping)
                and extended_messenger_manifest.get("large_data_controls", {}).get("viewer_default")
            ),
            "known_service_profile": service in CHAT_APP_GAP_IDS,
            "kakaotalk_message_review_profile_present": bool(details.get("kakaotalk_message_review_profile")),
            "kakaotalk_database_review_profile_present": bool(details.get("kakaotalk_database_review_profile")),
            "whatsapp_message_review_profile_present": bool(details.get("whatsapp_message_review_profile")),
            "whatsapp_database_review_profile_present": bool(details.get("whatsapp_database_review_profile")),
            "telegram_message_review_profile_present": bool(details.get("telegram_message_review_profile")),
            "telegram_database_review_profile_present": bool(details.get("telegram_database_review_profile")),
            "signal_message_review_profile_present": bool(details.get("signal_message_review_profile")),
            "signal_database_review_profile_present": bool(details.get("signal_database_review_profile")),
            "extended_messenger_message_review_profile_present": bool(details.get("extended_messenger_message_review_profile")),
            "extended_messenger_database_review_profile_present": bool(details.get("extended_messenger_database_review_profile")),
            "service_specific_native_database_decode": False,
            "encrypted_store_decryption": False,
            "deleted_record_recovery": False,
            "known_answer_service_corpus_required": True,
        },
        "next_internal_step": "Add service/version-specific schema mappers, encrypted-store authority workflows, attachment recovery checks, and known-answer corpora for each messenger.",
        "external_evidence_required": True,
    }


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
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    kakaotalk_manifest = (
        details.get("kakaotalk_parser_manifest")
        if isinstance(details.get("kakaotalk_parser_manifest"), Mapping)
        else {}
    )
    kakaotalk_validation_plan = (
        details.get("kakaotalk_report_grade_validation_plan")
        if isinstance(details.get("kakaotalk_report_grade_validation_plan"), Mapping)
        else {}
    )
    whatsapp_manifest = (
        details.get("whatsapp_parser_manifest")
        if isinstance(details.get("whatsapp_parser_manifest"), Mapping)
        else {}
    )
    whatsapp_validation_plan = (
        details.get("whatsapp_report_grade_validation_plan")
        if isinstance(details.get("whatsapp_report_grade_validation_plan"), Mapping)
        else {}
    )
    telegram_manifest = (
        details.get("telegram_parser_manifest")
        if isinstance(details.get("telegram_parser_manifest"), Mapping)
        else {}
    )
    telegram_validation_plan = (
        details.get("telegram_report_grade_validation_plan")
        if isinstance(details.get("telegram_report_grade_validation_plan"), Mapping)
        else {}
    )
    signal_manifest = (
        details.get("signal_parser_manifest")
        if isinstance(details.get("signal_parser_manifest"), Mapping)
        else {}
    )
    signal_validation_plan = (
        details.get("signal_report_grade_validation_plan")
        if isinstance(details.get("signal_report_grade_validation_plan"), Mapping)
        else {}
    )
    extended_messenger_manifest = (
        details.get("extended_messenger_parser_manifest")
        if isinstance(details.get("extended_messenger_parser_manifest"), Mapping)
        else {}
    )
    extended_messenger_validation_plan = (
        details.get("extended_messenger_report_grade_validation_plan")
        if isinstance(details.get("extended_messenger_report_grade_validation_plan"), Mapping)
        else {}
    )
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
    if "KakaoTalk" == service and not kakaotalk_manifest:
        failed_checks.append("kakaotalk-parser-manifest-not-emitted")
    if "KakaoTalk" == service and not kakaotalk_validation_plan:
        failed_checks.append("kakaotalk-report-grade-validation-plan-not-emitted")
    if service == "WhatsApp" and not whatsapp_manifest:
        failed_checks.append("whatsapp-parser-manifest-not-emitted")
    if service == "WhatsApp" and not whatsapp_validation_plan:
        failed_checks.append("whatsapp-report-grade-validation-plan-not-emitted")
    if service == "Telegram" and not telegram_manifest:
        failed_checks.append("telegram-parser-manifest-not-emitted")
    if service == "Telegram" and not telegram_validation_plan:
        failed_checks.append("telegram-report-grade-validation-plan-not-emitted")
    if service == "Signal" and not signal_manifest:
        failed_checks.append("signal-parser-manifest-not-emitted")
    if service == "Signal" and not signal_validation_plan:
        failed_checks.append("signal-report-grade-validation-plan-not-emitted")
    if chat_app_gap_ids(service) == ["#35"] and not extended_messenger_manifest:
        failed_checks.append("extended-messenger-parser-manifest-not-emitted")
    if chat_app_gap_ids(service) == ["#35"] and not extended_messenger_validation_plan:
        failed_checks.append("extended-messenger-report-grade-validation-plan-not-emitted")
    row_citation = messenger_manifest.get("row_citation") if isinstance(messenger_manifest, Mapping) else {}
    kakaotalk_row_citation = kakaotalk_manifest.get("row_citation") if isinstance(kakaotalk_manifest, Mapping) else {}
    whatsapp_row_citation = whatsapp_manifest.get("row_citation") if isinstance(whatsapp_manifest, Mapping) else {}
    telegram_row_citation = telegram_manifest.get("row_citation") if isinstance(telegram_manifest, Mapping) else {}
    signal_row_citation = signal_manifest.get("row_citation") if isinstance(signal_manifest, Mapping) else {}
    extended_messenger_row_citation = (
        extended_messenger_manifest.get("row_citation") if isinstance(extended_messenger_manifest, Mapping) else {}
    )
    if not isinstance(row_citation, Mapping) or not row_citation.get("row_hash"):
        failed_checks.append("messenger-source-row-citation-not-emitted")
    if service == "KakaoTalk" and (
        not isinstance(kakaotalk_row_citation, Mapping) or not kakaotalk_row_citation.get("row_hash")
    ):
        failed_checks.append("kakaotalk-source-row-citation-not-emitted")
    if service == "WhatsApp" and (
        not isinstance(whatsapp_row_citation, Mapping) or not whatsapp_row_citation.get("row_hash")
    ):
        failed_checks.append("whatsapp-source-row-citation-not-emitted")
    if service == "Telegram" and (
        not isinstance(telegram_row_citation, Mapping) or not telegram_row_citation.get("row_hash")
    ):
        failed_checks.append("telegram-source-row-citation-not-emitted")
    if service == "Signal" and (
        not isinstance(signal_row_citation, Mapping) or not signal_row_citation.get("row_hash")
    ):
        failed_checks.append("signal-source-row-citation-not-emitted")
    if chat_app_gap_ids(service) == ["#35"] and (
        not isinstance(extended_messenger_row_citation, Mapping) or not extended_messenger_row_citation.get("row_hash")
    ):
        failed_checks.append("extended-messenger-source-row-citation-not-emitted")
    supported_services = [str(profile["service"]) for profile in CHAT_APP_PROFILES]
    manifest_hash = optional_text(messenger_manifest.get("manifest_sha256"))
    kakaotalk_manifest_hash = optional_text(kakaotalk_manifest.get("manifest_sha256"))
    kakaotalk_validation_plan_hash = optional_text(kakaotalk_validation_plan.get("manifest_sha256"))
    whatsapp_manifest_hash = optional_text(whatsapp_manifest.get("manifest_sha256"))
    whatsapp_validation_plan_hash = optional_text(whatsapp_validation_plan.get("manifest_sha256"))
    telegram_manifest_hash = optional_text(telegram_manifest.get("manifest_sha256"))
    telegram_validation_plan_hash = optional_text(telegram_validation_plan.get("manifest_sha256"))
    signal_manifest_hash = optional_text(signal_manifest.get("manifest_sha256"))
    signal_validation_plan_hash = optional_text(signal_validation_plan.get("manifest_sha256"))
    extended_messenger_manifest_hash = optional_text(extended_messenger_manifest.get("manifest_sha256"))
    extended_messenger_validation_plan_hash = optional_text(extended_messenger_validation_plan.get("manifest_sha256"))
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
    if isinstance(row_citation, Mapping) and row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("messenger-source-locator-emitted")
    if table_citation_count:
        passed_validation_check_ids.append("messenger-table-citation-inventory-emitted")
    if kakaotalk_manifest:
        passed_validation_check_ids.append("kakaotalk-parser-manifest-emitted")
    if kakaotalk_validation_plan:
        passed_validation_check_ids.append("kakaotalk-report-grade-validation-plan-emitted")
    if isinstance(kakaotalk_row_citation, Mapping) and kakaotalk_row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("kakaotalk-source-locator-emitted")
    if whatsapp_manifest:
        passed_validation_check_ids.append("whatsapp-parser-manifest-emitted")
    if whatsapp_validation_plan:
        passed_validation_check_ids.append("whatsapp-report-grade-validation-plan-emitted")
    if isinstance(whatsapp_row_citation, Mapping) and whatsapp_row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("whatsapp-source-locator-emitted")
    if telegram_manifest:
        passed_validation_check_ids.append("telegram-parser-manifest-emitted")
    if telegram_validation_plan:
        passed_validation_check_ids.append("telegram-report-grade-validation-plan-emitted")
    if isinstance(telegram_row_citation, Mapping) and telegram_row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("telegram-source-locator-emitted")
    if signal_manifest:
        passed_validation_check_ids.append("signal-parser-manifest-emitted")
    if signal_validation_plan:
        passed_validation_check_ids.append("signal-report-grade-validation-plan-emitted")
    if isinstance(signal_row_citation, Mapping) and signal_row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("signal-source-locator-emitted")
    if extended_messenger_manifest:
        passed_validation_check_ids.append("extended-messenger-parser-manifest-emitted")
    if extended_messenger_validation_plan:
        passed_validation_check_ids.append("extended-messenger-report-grade-validation-plan-emitted")
    if isinstance(extended_messenger_row_citation, Mapping) and extended_messenger_row_citation.get("source_viewer_locator"):
        passed_validation_check_ids.append("extended-messenger-source-locator-emitted")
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
            "messenger_export_framework_manifest_hash": manifest_hash,
            "messenger_row_citation_present": bool(isinstance(row_citation, Mapping) and row_citation.get("row_hash")),
            "messenger_table_citation_count": table_citation_count,
            "kakaotalk_parser_manifest_hash": kakaotalk_manifest_hash,
            "kakaotalk_report_grade_validation_plan_hash": kakaotalk_validation_plan_hash,
            "kakaotalk_row_citation_present": bool(
                isinstance(kakaotalk_row_citation, Mapping) and kakaotalk_row_citation.get("row_hash")
            ),
            "whatsapp_parser_manifest_hash": whatsapp_manifest_hash,
            "whatsapp_report_grade_validation_plan_hash": whatsapp_validation_plan_hash,
            "whatsapp_row_citation_present": bool(
                isinstance(whatsapp_row_citation, Mapping) and whatsapp_row_citation.get("row_hash")
            ),
            "telegram_parser_manifest_hash": telegram_manifest_hash,
            "telegram_report_grade_validation_plan_hash": telegram_validation_plan_hash,
            "telegram_row_citation_present": bool(
                isinstance(telegram_row_citation, Mapping) and telegram_row_citation.get("row_hash")
            ),
            "signal_parser_manifest_hash": signal_manifest_hash,
            "signal_report_grade_validation_plan_hash": signal_validation_plan_hash,
            "signal_row_citation_present": bool(
                isinstance(signal_row_citation, Mapping) and signal_row_citation.get("row_hash")
            ),
            "extended_messenger_parser_manifest_hash": extended_messenger_manifest_hash,
            "extended_messenger_report_grade_validation_plan_hash": extended_messenger_validation_plan_hash,
            "extended_messenger_row_citation_present": bool(
                isinstance(extended_messenger_row_citation, Mapping)
                and extended_messenger_row_citation.get("row_hash")
            ),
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
