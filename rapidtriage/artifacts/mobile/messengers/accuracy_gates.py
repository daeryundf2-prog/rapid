"""Accuracy gates for messenger rows and database inventories."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ..constants import CHAT_APP_TRUSTED_DIFF_CHECKS
from ..helpers import chat_app_gap_ids, list_or_empty, mapping_or_empty, optional_text
from .service_profiles import messenger_manifest_refs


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
    evidence_refs.extend(messenger_manifest_refs(details))
    matrix_hash = optional_text(
        mapping_or_empty(details.get("messenger_schema_compatibility_matrix")).get("manifest_sha256")
    )
    if matrix_hash:
        evidence_refs.append(f"messenger_schema_compatibility_matrix_sha256:{matrix_hash}")
    trusted_diff = mapping_or_empty(details.get("chat_app_trusted_diff"))
    gates: list[dict[str, object]] = []
    for gap_id in gap_ids:
        number = int(gap_id.strip("#"))
        satisfied = _framework_checks(details)
        service_checks = _SERVICE_CHECKS.get(number)
        if service_checks:
            label, checks = service_checks
            if service and details.get("chat_app_scope_profile", {}).get("known_profile"):
                satisfied.append(f"{label} service/profile detection")
            satisfied.extend(checks(details, source_tool, source_hashes))
        trusted_check = CHAT_APP_TRUSTED_DIFF_CHECKS.get(number)
        if trusted_check and trusted_diff.get("status") == "pass":
            satisfied.append(trusted_check[0])
        gates.append(build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs))
    return gates


def _framework_checks(details: Mapping[str, object]) -> list[str]:
    satisfied: list[str] = []
    manifest = details.get("messenger_export_framework_manifest")
    if isinstance(manifest, Mapping):
        satisfied.append("messenger export framework manifest")
        if mapping_or_empty(manifest.get("row_citation")).get("row_hash"):
            satisfied.append("messenger source row citation")
        if manifest.get("table_citation_count"):
            satisfied.append("messenger table citation inventory")
    if mapping_or_empty(details.get("messenger_schema_compatibility_matrix")).get("matrix_rows"):
        satisfied.append("messenger schema compatibility matrix")
    return satisfied


def _review_checks(
    details: Mapping[str, object],
    prefix: str,
    label: str,
    *,
    content: str,
    database: str = "database",
    tracked: tuple[tuple[str, str], ...],
) -> list[str]:
    """Checks met by the row's content, its review profiles and the ``tracked`` validation checks."""
    satisfied: list[str] = []
    if details.get("message_text_sha256") or list_or_empty(details.get("table_summaries")):
        satisfied.append(content)
    if details.get(f"{prefix}_message_review_profile"):
        satisfied.append(f"{label} message review profile")
    if details.get(f"{prefix}_database_review_profile"):
        satisfied.append(f"{label} {database} schema review profile")
    for check_id, check in tracked:
        if details.get("validation_checks", {}).get(check_id):
            satisfied.append(check)
    return satisfied


def _manifest_checks(details: Mapping[str, object], prefix: str, label: str) -> list[str]:
    """Checks met by the service's parser manifest and report-grade validation plan."""
    satisfied: list[str] = []
    manifest = details.get(f"{prefix}_parser_manifest")
    if isinstance(manifest, Mapping):
        satisfied.append(f"{label} parser manifest")
        if manifest.get("row_citation", {}).get("row_hash"):
            satisfied.append(f"{label} source row citation")
        if manifest.get("large_data_controls", {}).get("viewer_default"):
            satisfied.append(f"{label} review viewer controls")
    plan = details.get(f"{prefix}_report_grade_validation_plan")
    if isinstance(plan, Mapping):
        satisfied.append(f"{label} report-grade validation plan")
        if int(plan.get("ready_slot_count") or 0) >= 6:
            satisfied.append(f"{label} validation ready slots")
    return satisfied


def _decryption_not_attempted(details: Mapping[str, object]) -> bool:
    return not mapping_or_empty(details.get("validation_checks")).get("decryption_attempted", True)


def _kakaotalk_checks(details: Mapping[str, object], source_tool: str, source_hashes: Mapping[str, str]) -> list[str]:
    satisfied = _review_checks(
        details,
        "kakaotalk",
        "KakaoTalk",
        content="chat/message participant/media normalization",
        tracked=(
            ("kakaotalk_attachment_metadata_present", "KakaoTalk attachment metadata tracking"),
            ("kakaotalk_read_or_deleted_state_tracked", "KakaoTalk read/deleted state tracking"),
        ),
    )
    if details.get("kakaotalk_compatibility_assessment") or details.get("schema_version") or details.get("app_version"):
        satisfied.append("schema/app version and BigBang compatibility tracking")
    if details.get("kakaotalk_compatibility_assessment", {}).get("strategy_profile"):
        satisfied.append("KakaoTalk legacy/post-BigBang strategy profile")
    satisfied.extend(_manifest_checks(details, "kakaotalk", "KakaoTalk"))
    issue_ids = {
        str(item.get("id"))
        for item in details.get("chat_app_issue_matrix", [])
        if isinstance(item, Mapping)
    }
    if "kakaotalk-post-2025-08-bigbang" in issue_ids or details.get("commercial_grade_blockers"):
        satisfied.append("encrypted/deleted limitation warning")
    if source_hashes.get("sha256") and source_tool:
        satisfied.append("source hash and legal provenance")
    return satisfied


def _whatsapp_checks(details: Mapping[str, object], source_tool: str, source_hashes: Mapping[str, str]) -> list[str]:
    satisfied = _review_checks(
        details,
        "whatsapp",
        "WhatsApp",
        content="chat/contact/media normalization",
        tracked=(
            ("whatsapp_jid_attribution_present", "WhatsApp JID attribution tracking"),
            ("whatsapp_media_metadata_present", "WhatsApp media metadata tracking"),
        ),
    )
    if details.get("chat_app_strategy_profile"):
        satisfied.append("WhatsApp crypt/export strategy profile")
    satisfied.extend(_manifest_checks(details, "whatsapp", "WhatsApp"))
    if details.get("commercial_grade_blockers") or _decryption_not_attempted(details):
        satisfied.append("crypt backup authority workflow warning")
    if details.get("commercial_grade_blockers"):
        satisfied.append("deleted-row limitation warning")
    if source_hashes.get("sha256") and (details.get("app_version") is not None or details.get("chat_app_issue_matrix")):
        satisfied.append("source hash and app-version provenance")
    return satisfied


def _telegram_checks(details: Mapping[str, object], source_tool: str, source_hashes: Mapping[str, str]) -> list[str]:
    satisfied = _review_checks(
        details,
        "telegram",
        "Telegram",
        content="chat/user/media attribution",
        database="database/cache",
        tracked=(
            ("telegram_account_or_dialog_attribution_present", "Telegram account/dialog attribution tracking"),
            ("telegram_media_cache_metadata_present", "Telegram media/cache metadata tracking"),
        ),
    )
    if details.get("chat_app_strategy_profile"):
        satisfied.append("Telegram export/cache strategy profile")
    satisfied.extend(_manifest_checks(details, "telegram", "Telegram"))
    if source_hashes.get("sha256") and (
        details.get("message_id") or details.get("database_name") or list_or_empty(details.get("table_summaries"))
    ):
        satisfied.append("account/cache provenance")
    if details.get("commercial_grade_blockers"):
        satisfied.append("encrypted local store warning")
        satisfied.append("deleted/cache recovery limitation")
    return satisfied


def _signal_checks(details: Mapping[str, object], source_tool: str, source_hashes: Mapping[str, str]) -> list[str]:
    satisfied = _review_checks(
        details,
        "signal",
        "Signal",
        content="thread/recipient/message inventory",
        tracked=(
            ("signal_thread_or_recipient_attribution_present", "Signal thread/recipient attribution tracking"),
            ("signal_attachment_metadata_present", "Signal attachment metadata tracking"),
        ),
    )
    if details.get("chat_app_strategy_profile"):
        satisfied.append("Signal SQLCipher strategy profile")
    satisfied.extend(_manifest_checks(details, "signal", "Signal"))
    if details.get("commercial_grade_blockers") or _decryption_not_attempted(details):
        satisfied.append("SQLCipher/key authority gate")
    if details.get("commercial_grade_blockers"):
        satisfied.append("attachment/deleted limitation warning")
    if source_hashes.get("sha256") and source_tool:
        satisfied.append("secret-safe legal provenance")
    return satisfied


def _extended_messenger_checks(
    details: Mapping[str, object], source_tool: str, source_hashes: Mapping[str, str]
) -> list[str]:
    satisfied = _review_checks(
        details,
        "extended_messenger",
        "extended messenger",
        content="message/media/reaction normalization",
        tracked=(
            ("extended_messenger_thread_or_channel_present", "extended messenger thread/channel attribution tracking"),
            ("extended_messenger_attachment_metadata_present", "extended messenger attachment metadata tracking"),
        ),
    )
    if details.get("chat_app_strategy_profile"):
        satisfied.append("extended messenger schema/ephemeral strategy profile")
    satisfied.extend(_manifest_checks(details, "extended_messenger", "extended messenger"))
    if details.get("schema_version") is not None or details.get("chat_app_issue_matrix"):
        satisfied.append("schema/app version registry")
    if details.get("commercial_grade_blockers"):
        satisfied.append("encrypted/ephemeral limitation warning")
    if source_hashes.get("sha256") and source_tool:
        satisfied.append("source hash and legal provenance")
    return satisfied


_SERVICE_CHECKS = {
    31: ("KakaoTalk", _kakaotalk_checks),
    32: ("WhatsApp", _whatsapp_checks),
    33: ("Telegram", _telegram_checks),
    34: ("Signal", _signal_checks),
    35: ("extended", _extended_messenger_checks),
}
