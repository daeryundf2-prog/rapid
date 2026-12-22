"""Accuracy gates for messenger rows and database inventories."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ..constants import CHAT_APP_TRUSTED_DIFF_CHECKS
from ..helpers import chat_app_gap_ids, optional_text


def chat_app_core_accuracy_gates(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    service = optional_text(details.get("service"))
    gap_ids = chat_app_gap_ids(service)
    if artifact_type not in {"mobile-message", "mobile-chat-database"} or not gap_ids:
        return []
    evidence_refs = [
        f"source_path:{optional_text(details.get('source_path'))}",
        f"source_tool:{source_tool}",
        f"source_format:{source_format}",
        f"source_index:{source_index}",
        f"service:{service}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    manifest = details.get("messenger_export_framework_manifest")
    if isinstance(manifest, Mapping):
        manifest_hash = optional_text(manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"messenger_manifest_sha256:{manifest_hash}")
    kakaotalk_manifest = details.get("kakaotalk_parser_manifest")
    if isinstance(kakaotalk_manifest, Mapping):
        manifest_hash = optional_text(kakaotalk_manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"kakaotalk_parser_manifest_sha256:{manifest_hash}")
    kakaotalk_validation_plan = details.get("kakaotalk_report_grade_validation_plan")
    if isinstance(kakaotalk_validation_plan, Mapping):
        validation_plan_hash = optional_text(kakaotalk_validation_plan.get("manifest_sha256"))
        if validation_plan_hash:
            evidence_refs.append(f"kakaotalk_report_grade_validation_plan_sha256:{validation_plan_hash}")
    whatsapp_manifest = details.get("whatsapp_parser_manifest")
    if isinstance(whatsapp_manifest, Mapping):
        manifest_hash = optional_text(whatsapp_manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"whatsapp_parser_manifest_sha256:{manifest_hash}")
    whatsapp_validation_plan = details.get("whatsapp_report_grade_validation_plan")
    if isinstance(whatsapp_validation_plan, Mapping):
        validation_plan_hash = optional_text(whatsapp_validation_plan.get("manifest_sha256"))
        if validation_plan_hash:
            evidence_refs.append(f"whatsapp_report_grade_validation_plan_sha256:{validation_plan_hash}")
    telegram_manifest = details.get("telegram_parser_manifest")
    if isinstance(telegram_manifest, Mapping):
        manifest_hash = optional_text(telegram_manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"telegram_parser_manifest_sha256:{manifest_hash}")
    telegram_validation_plan = details.get("telegram_report_grade_validation_plan")
    if isinstance(telegram_validation_plan, Mapping):
        validation_plan_hash = optional_text(telegram_validation_plan.get("manifest_sha256"))
        if validation_plan_hash:
            evidence_refs.append(f"telegram_report_grade_validation_plan_sha256:{validation_plan_hash}")
    signal_manifest = details.get("signal_parser_manifest")
    if isinstance(signal_manifest, Mapping):
        manifest_hash = optional_text(signal_manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"signal_parser_manifest_sha256:{manifest_hash}")
    signal_validation_plan = details.get("signal_report_grade_validation_plan")
    if isinstance(signal_validation_plan, Mapping):
        validation_plan_hash = optional_text(signal_validation_plan.get("manifest_sha256"))
        if validation_plan_hash:
            evidence_refs.append(f"signal_report_grade_validation_plan_sha256:{validation_plan_hash}")
    extended_messenger_manifest = details.get("extended_messenger_parser_manifest")
    if isinstance(extended_messenger_manifest, Mapping):
        manifest_hash = optional_text(extended_messenger_manifest.get("manifest_sha256"))
        if manifest_hash:
            evidence_refs.append(f"extended_messenger_parser_manifest_sha256:{manifest_hash}")
    extended_messenger_validation_plan = details.get("extended_messenger_report_grade_validation_plan")
    if isinstance(extended_messenger_validation_plan, Mapping):
        validation_plan_hash = optional_text(extended_messenger_validation_plan.get("manifest_sha256"))
        if validation_plan_hash:
            evidence_refs.append(f"extended_messenger_report_grade_validation_plan_sha256:{validation_plan_hash}")
    messenger_schema_matrix = details.get("messenger_schema_compatibility_matrix")
    if isinstance(messenger_schema_matrix, Mapping):
        matrix_hash = optional_text(messenger_schema_matrix.get("manifest_sha256"))
        if matrix_hash:
            evidence_refs.append(f"messenger_schema_compatibility_matrix_sha256:{matrix_hash}")
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    trusted_diff = details.get("chat_app_trusted_diff") if isinstance(details.get("chat_app_trusted_diff"), Mapping) else {}
    issue_ids = {
        str(item.get("id"))
        for item in details.get("chat_app_issue_matrix", [])
        if isinstance(item, Mapping)
    }
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    gates: list[dict[str, object]] = []
    for gap_id in gap_ids:
        number = int(gap_id.strip("#"))
        satisfied: list[str] = []
        if isinstance(manifest, Mapping):
            satisfied.append("messenger export framework manifest")
            row_citation = manifest.get("row_citation")
            if isinstance(row_citation, Mapping) and row_citation.get("row_hash"):
                satisfied.append("messenger source row citation")
            if manifest.get("table_citation_count"):
                satisfied.append("messenger table citation inventory")
        if isinstance(messenger_schema_matrix, Mapping) and messenger_schema_matrix.get("matrix_rows"):
            satisfied.append("messenger schema compatibility matrix")
        if service and details.get("chat_app_scope_profile", {}).get("known_profile"):
            label = {
                31: "KakaoTalk service/profile detection",
                32: "WhatsApp service/profile detection",
                33: "Telegram service/profile detection",
                34: "Signal service/profile detection",
                35: "extended service/profile detection",
            }.get(number)
            if label:
                satisfied.append(label)
        if number == 31:
            if details.get("message_text_sha256") or table_summaries:
                satisfied.append("chat/message participant/media normalization")
            if details.get("kakaotalk_message_review_profile"):
                satisfied.append("KakaoTalk message review profile")
            if details.get("kakaotalk_database_review_profile"):
                satisfied.append("KakaoTalk database schema review profile")
            if details.get("validation_checks", {}).get("kakaotalk_attachment_metadata_present"):
                satisfied.append("KakaoTalk attachment metadata tracking")
            if details.get("validation_checks", {}).get("kakaotalk_read_or_deleted_state_tracked"):
                satisfied.append("KakaoTalk read/deleted state tracking")
            if details.get("kakaotalk_compatibility_assessment") or details.get("schema_version") or details.get("app_version"):
                satisfied.append("schema/app version and BigBang compatibility tracking")
            if details.get("kakaotalk_compatibility_assessment", {}).get("strategy_profile"):
                satisfied.append("KakaoTalk legacy/post-BigBang strategy profile")
            if isinstance(details.get("kakaotalk_parser_manifest"), Mapping):
                satisfied.append("KakaoTalk parser manifest")
                if details.get("kakaotalk_parser_manifest", {}).get("row_citation", {}).get("row_hash"):
                    satisfied.append("KakaoTalk source row citation")
                if details.get("kakaotalk_parser_manifest", {}).get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("KakaoTalk review viewer controls")
            if isinstance(kakaotalk_validation_plan, Mapping):
                satisfied.append("KakaoTalk report-grade validation plan")
                if int(kakaotalk_validation_plan.get("ready_slot_count") or 0) >= 6:
                    satisfied.append("KakaoTalk validation ready slots")
            if "kakaotalk-post-2025-08-bigbang" in issue_ids or details.get("commercial_grade_blockers"):
                satisfied.append("encrypted/deleted limitation warning")
            if source_hashes.get("sha256") and source_tool:
                satisfied.append("source hash and legal provenance")
        elif number == 32:
            if details.get("message_text_sha256") or table_summaries:
                satisfied.append("chat/contact/media normalization")
            if details.get("whatsapp_message_review_profile"):
                satisfied.append("WhatsApp message review profile")
            if details.get("whatsapp_database_review_profile"):
                satisfied.append("WhatsApp database schema review profile")
            if details.get("validation_checks", {}).get("whatsapp_jid_attribution_present"):
                satisfied.append("WhatsApp JID attribution tracking")
            if details.get("validation_checks", {}).get("whatsapp_media_metadata_present"):
                satisfied.append("WhatsApp media metadata tracking")
            if details.get("chat_app_strategy_profile"):
                satisfied.append("WhatsApp crypt/export strategy profile")
            if isinstance(details.get("whatsapp_parser_manifest"), Mapping):
                satisfied.append("WhatsApp parser manifest")
                if details.get("whatsapp_parser_manifest", {}).get("row_citation", {}).get("row_hash"):
                    satisfied.append("WhatsApp source row citation")
                if details.get("whatsapp_parser_manifest", {}).get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("WhatsApp review viewer controls")
            if isinstance(whatsapp_validation_plan, Mapping):
                satisfied.append("WhatsApp report-grade validation plan")
                if int(whatsapp_validation_plan.get("ready_slot_count") or 0) >= 6:
                    satisfied.append("WhatsApp validation ready slots")
            if details.get("commercial_grade_blockers") or not validation.get("decryption_attempted", True):
                satisfied.append("crypt backup authority workflow warning")
            if details.get("commercial_grade_blockers"):
                satisfied.append("deleted-row limitation warning")
            if source_hashes.get("sha256") and (details.get("app_version") is not None or details.get("chat_app_issue_matrix")):
                satisfied.append("source hash and app-version provenance")
        elif number == 33:
            if details.get("message_text_sha256") or table_summaries:
                satisfied.append("chat/user/media attribution")
            if details.get("telegram_message_review_profile"):
                satisfied.append("Telegram message review profile")
            if details.get("telegram_database_review_profile"):
                satisfied.append("Telegram database/cache schema review profile")
            if details.get("validation_checks", {}).get("telegram_account_or_dialog_attribution_present"):
                satisfied.append("Telegram account/dialog attribution tracking")
            if details.get("validation_checks", {}).get("telegram_media_cache_metadata_present"):
                satisfied.append("Telegram media/cache metadata tracking")
            if details.get("chat_app_strategy_profile"):
                satisfied.append("Telegram export/cache strategy profile")
            if isinstance(details.get("telegram_parser_manifest"), Mapping):
                satisfied.append("Telegram parser manifest")
                if details.get("telegram_parser_manifest", {}).get("row_citation", {}).get("row_hash"):
                    satisfied.append("Telegram source row citation")
                if details.get("telegram_parser_manifest", {}).get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("Telegram review viewer controls")
            if isinstance(telegram_validation_plan, Mapping):
                satisfied.append("Telegram report-grade validation plan")
                if int(telegram_validation_plan.get("ready_slot_count") or 0) >= 6:
                    satisfied.append("Telegram validation ready slots")
            if source_hashes.get("sha256") and (details.get("message_id") or details.get("database_name") or table_summaries):
                satisfied.append("account/cache provenance")
            if details.get("commercial_grade_blockers"):
                satisfied.append("encrypted local store warning")
                satisfied.append("deleted/cache recovery limitation")
        elif number == 34:
            if details.get("message_text_sha256") or table_summaries:
                satisfied.append("thread/recipient/message inventory")
            if details.get("signal_message_review_profile"):
                satisfied.append("Signal message review profile")
            if details.get("signal_database_review_profile"):
                satisfied.append("Signal database schema review profile")
            if details.get("validation_checks", {}).get("signal_thread_or_recipient_attribution_present"):
                satisfied.append("Signal thread/recipient attribution tracking")
            if details.get("validation_checks", {}).get("signal_attachment_metadata_present"):
                satisfied.append("Signal attachment metadata tracking")
            if details.get("chat_app_strategy_profile"):
                satisfied.append("Signal SQLCipher strategy profile")
            if isinstance(details.get("signal_parser_manifest"), Mapping):
                satisfied.append("Signal parser manifest")
                if details.get("signal_parser_manifest", {}).get("row_citation", {}).get("row_hash"):
                    satisfied.append("Signal source row citation")
                if details.get("signal_parser_manifest", {}).get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("Signal review viewer controls")
            if isinstance(signal_validation_plan, Mapping):
                satisfied.append("Signal report-grade validation plan")
                if int(signal_validation_plan.get("ready_slot_count") or 0) >= 6:
                    satisfied.append("Signal validation ready slots")
            if details.get("commercial_grade_blockers") or not validation.get("decryption_attempted", True):
                satisfied.append("SQLCipher/key authority gate")
            if details.get("commercial_grade_blockers"):
                satisfied.append("attachment/deleted limitation warning")
            if source_hashes.get("sha256") and source_tool:
                satisfied.append("secret-safe legal provenance")
        elif number == 35:
            if details.get("message_text_sha256") or table_summaries:
                satisfied.append("message/media/reaction normalization")
            if details.get("extended_messenger_message_review_profile"):
                satisfied.append("extended messenger message review profile")
            if details.get("extended_messenger_database_review_profile"):
                satisfied.append("extended messenger database schema review profile")
            if details.get("validation_checks", {}).get("extended_messenger_thread_or_channel_present"):
                satisfied.append("extended messenger thread/channel attribution tracking")
            if details.get("validation_checks", {}).get("extended_messenger_attachment_metadata_present"):
                satisfied.append("extended messenger attachment metadata tracking")
            if details.get("chat_app_strategy_profile"):
                satisfied.append("extended messenger schema/ephemeral strategy profile")
            if isinstance(details.get("extended_messenger_parser_manifest"), Mapping):
                satisfied.append("extended messenger parser manifest")
                if details.get("extended_messenger_parser_manifest", {}).get("row_citation", {}).get("row_hash"):
                    satisfied.append("extended messenger source row citation")
                if details.get("extended_messenger_parser_manifest", {}).get("large_data_controls", {}).get("viewer_default"):
                    satisfied.append("extended messenger review viewer controls")
            if isinstance(extended_messenger_validation_plan, Mapping):
                satisfied.append("extended messenger report-grade validation plan")
                if int(extended_messenger_validation_plan.get("ready_slot_count") or 0) >= 6:
                    satisfied.append("extended messenger validation ready slots")
            if details.get("schema_version") is not None or details.get("chat_app_issue_matrix"):
                satisfied.append("schema/app version registry")
            if details.get("commercial_grade_blockers"):
                satisfied.append("encrypted/ephemeral limitation warning")
            if source_hashes.get("sha256") and source_tool:
                satisfied.append("source hash and legal provenance")
        trusted_check = CHAT_APP_TRUSTED_DIFF_CHECKS.get(number)
        if trusted_check and trusted_diff.get("status") == "pass":
            satisfied.append(trusted_check[0])
        gates.append(build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs))
    return gates
