"""Per-service scope, strategy, capability and known-issue profiles."""

from __future__ import annotations

from collections.abc import Mapping

from ..constants import (
    CHAT_APP_GAP_IDS,
    CHAT_APP_NATIVE_CAPABILITIES,
    CHAT_APP_PROFILES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_ITEMS,
)
from ..detect import service_family
from ..helpers import (
    chat_app_blockers,
    chat_app_gap_ids,
    mapping_or_empty,
    optional_text,
)
from .kakaotalk import kakaotalk_compatibility_assessment

MESSENGER_KEY_PREFIXES = ("kakaotalk", "whatsapp", "telegram", "signal", "extended_messenger")


def messenger_manifest_refs(details: Mapping[str, object]) -> list[str]:
    """``<name>_sha256:<hash>`` references of the messenger manifests and plans attached to a row."""
    keys = [("messenger_manifest", "messenger_export_framework_manifest")]
    for prefix in MESSENGER_KEY_PREFIXES:
        for kind in ("parser_manifest", "report_grade_validation_plan"):
            keys.append((f"{prefix}_{kind}", f"{prefix}_{kind}"))
    refs = []
    for name, key in keys:
        digest = optional_text(mapping_or_empty(details.get(key)).get("manifest_sha256"))
        if digest:
            refs.append(f"{name}_sha256:{digest}")
    return refs


def chat_app_qc_prep_item_numbers(service: str) -> list[int]:
    item_number = QC_PREP_CHAT_APP_ITEMS.get(service)
    if item_number:
        return [item_number]
    return [41] if chat_app_gap_ids(service) == ["#35"] else []


def chat_app_qc_prep_contracts(service: str) -> list[dict[str, object]]:
    return [dict(QC_PREP_CHAT_APP_CONTRACTS[number]) for number in chat_app_qc_prep_item_numbers(service)]


def chat_app_native_capabilities(service: str) -> dict[str, object]:
    capabilities = dict(CHAT_APP_NATIVE_CAPABILITIES)
    capabilities["service"] = service or "unknown"
    capabilities["known_service_profile"] = service in CHAT_APP_GAP_IDS
    return capabilities


def chat_app_strategy_profile(service: str, *, artifact_type: str, details: Mapping[str, object]) -> dict[str, object]:
    profile = chat_app_profile(service)
    service_key = service_family(service)
    tracks = {
        "whatsapp": "whatsapp-export-msgstore-crypt-validation",
        "telegram": "telegram-export-cache-account-attribution",
        "signal": "signal-sqlcipher-authority-gated-inventory",
        "wechat": "extended-service-export-schema-validation",
        "line": "extended-service-export-schema-validation",
        "discord": "extended-service-export-schema-validation",
        "instagram": "extended-service-export-schema-validation",
        "facebook-messenger": "extended-service-export-schema-validation",
    }
    expected_pivots = {
        "whatsapp": ["msgstore.db", "wa.db", "Contact JID", "media path", "crypt backup key authority"],
        "telegram": ["tdata/export JSON", "account id", "dialog id", "cache/media path", "secret chat warning"],
        "signal": ["signal.db", "recipient/thread/message tables", "attachment pointers", "SQLCipher key authority"],
        "wechat": ["export chat rows", "media/reaction/read-state fields", "account attribution"],
        "line": ["export chat rows", "media/reaction/read-state fields", "account attribution"],
        "discord": ["package/export JSON", "channel/message/attachment ids", "edited/deleted visibility"],
        "instagram": ["package/export JSON", "thread/message/media ids", "ephemeral limitation"],
        "facebook-messenger": ["package/export JSON", "thread/message/media ids", "reaction/read-state fields"],
    }
    encrypted_services = {"Signal", "WhatsApp", "Telegram", "Session", "Wickr", "Threema", "Wire"}
    ephemeral_services = {"Signal", "Telegram", "WhatsApp", "Instagram", "Snapchat", "Session", "Wickr"}
    attachment_services = {
        "Signal",
        "Telegram",
        "WhatsApp",
        "Facebook Messenger",
        "Instagram",
        "Discord",
        "Slack",
        "Microsoft Teams",
    }
    blockers = [
        "known-answer-service-corpus-not-attached",
        "trusted-export-or-native-database-diff-required",
    ]
    if service in encrypted_services:
        blockers.append("encrypted-store-or-backup-key-authority-not-validated")
    if service in ephemeral_services:
        blockers.append("ephemeral-or-deleted-message-semantics-not-validated")
    if service in attachment_services:
        blockers.append("attachment-locality-and-hash-validation-required")
    return {
        "profile_version": "chat-app-strategy-v1",
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "selected_track": tracks.get(service_key, "generic-authorized-export-schema-validation"),
        "known_profile": profile is not None,
        "mapped_gap_ids": chat_app_gap_ids(service),
        "expected_source_pivots": expected_pivots.get(service_key, ["authorized export row", "source hash", "app version"]),
        "message_content_reportable": False,
        "protected_store_strategy": (
            "authority-gated-key-or-export-validation-required"
            if service in encrypted_services
            else "authorized-export-and-schema-validation-required"
        ),
        "attachment_validation_required": service in attachment_services,
        "ephemeral_or_deleted_semantics_required": service in ephemeral_services,
        "app_version_present": bool(optional_text(details.get("app_version"))),
        "schema_version_present": bool(optional_text(details.get("schema_version"))),
        "conversation_id_present": bool(optional_text(details.get("conversation_id"))),
        "message_id_present": bool(optional_text(details.get("message_id"))),
        "table_inventory_present": bool(details.get("table_summaries")),
        "blockers": blockers,
        "required_before_report": [
            "capture app/service version, account ownership, timezone, and acquisition/export logs",
            "validate schema and deleted/ephemeral behavior against a known-answer corpus",
            "attach a trusted export/native database diff for important message rows",
            "verify attachment bytes or explicitly report attachment metadata-only status",
        ],
    }


def chat_app_scope_profile(service: str) -> dict[str, object]:
    profile = chat_app_profile(service)
    return {
        "service": service or "unknown",
        "known_profile": profile is not None,
        "alias_count": len(profile.get("aliases", ())) if profile else 0,
        "message_table_candidates": list(profile.get("message_tables", ())) if profile else [],
        "support_tier": "explicit-profile" if profile else "generic-mobile-message",
        "collection_mode": "authorized-export-or-inventory",
        "reporting_boundary": "review-candidate-only",
    }


def chat_app_issue_matrix(service: str, *, artifact_type: str, app_version: str = "") -> list[dict[str, object]]:
    encrypted = service in {"Signal", "WhatsApp", "Telegram", "Session", "Wickr", "Threema", "Wire"}
    ephemeral = service in {"Signal", "Telegram", "WhatsApp", "Instagram", "Snapchat", "Session", "Wickr"}
    attachment_sync = service in {"Signal", "Telegram", "WhatsApp", "Facebook Messenger", "Instagram", "Discord", "Slack", "Microsoft Teams"}
    issues = [
        {
            "id": "service-profile-known",
            "label": "Service has an explicit RapidTriage profile",
            "passed": service in CHAT_APP_GAP_IDS,
            "severity": "high",
        },
        {
            "id": "encrypted-store-authority",
            "label": "Encrypted store/keychain/backup-key workflow is validated when required",
            "passed": False,
            "severity": "critical" if encrypted else "high",
        },
        {
            "id": "ephemeral-message-warning",
            "label": "Disappearing/secret-chat/deleted-message limitations are surfaced",
            "passed": True,
            "severity": "critical" if ephemeral else "medium",
        },
        {
            "id": "attachment-locality",
            "label": "Attachment/media presence is verified, not just link or thumbnail metadata",
            "passed": False,
            "severity": "high" if attachment_sync else "medium",
        },
        {
            "id": "schema-version-known-answer",
            "label": "App version and schema are validated against known-answer data",
            "passed": False,
            "severity": "critical",
        },
        {
            "id": "database-row-decode",
            "label": "Native database rows are decoded rather than inventoried only",
            "passed": False,
            "severity": "critical",
        },
    ]
    if service == "KakaoTalk":
        compatibility = kakaotalk_compatibility_assessment(app_version)
        issues.append(
            {
                "id": "kakaotalk-post-2025-08-bigbang",
                "label": "KakaoTalk post-2025-08-13 / 25.7.2 encryption and deletion-behavior changes are handled",
                "passed": False,
                "severity": "critical",
                "status": compatibility["status"],
                "legacy_method_applicable": compatibility["legacy_method_applicable"],
            }
        )
    return issues


def chat_app_profile(service: str) -> Mapping[str, object] | None:
    for profile in CHAT_APP_PROFILES:
        if str(profile["service"]).lower() == service.lower():
            return profile
    return None


def chat_app_report_grade_assessment(service: str) -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": chat_app_gap_ids(service),
        "service": service or "unknown",
        "blockers": chat_app_blockers(service),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Verify service/app version, database schema version, timezone semantics, and account ownership.",
            "Validate message, deletion, attachment, and sync-state behavior against service-specific known-answer data.",
        ],
    }
