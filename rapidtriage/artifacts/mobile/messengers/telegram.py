"""Telegram review profiles, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
    TELEGRAM_REPORT_GRADE_BLOCKERS,
    TELEGRAM_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import (
    classify_telegram_media,
    first_value,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
)


def telegram_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "Telegram":
        return {}
    account_id = optional_text(first_value(row, ("accountid", "userid", "user_id", "ownerid", "profileid")))
    dialog_id = optional_text(first_value(row, ("dialogid", "chatid", "conversationid", "peerid", "channelid", "threadid")))
    author = optional_text(first_value(row, ("author", "sender", "from", "username")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    edit_state = optional_text(first_value(row, ("edited", "editedat", "updated", "editdate")))
    secret_state = optional_text(first_value(row, ("secretchat", "issecret", "ttl", "selfdestruct", "ephemeral")))
    source_hint = optional_text(first_value(row, ("sourcefile", "database", "exportpath", "cachepath", "path")))
    return {
        "profile_version": "telegram-message-review-v1",
        "source_track": "telegram-export-cache-account-attribution",
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "account_or_dialog_attribution_present": bool(account_id or dialog_id or author),
        "account_id_present": bool(account_id),
        "dialog_id_present": bool(dialog_id),
        "author_present": bool(author),
        "media_cache_metadata_present": bool(media_reference or attachment_name),
        "media_class": classify_telegram_media(media_reference, attachment_name),
        "media_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "edited_state_present": bool(edit_state),
        "deleted_state_present": bool(deleted_state),
        "secret_or_ephemeral_hint_present": bool(secret_state),
        "source_hint_present": bool(source_hint),
        "local_store_decryption_status": "not-performed",
        "cache_recovery_status": "metadata-only-not-recovered",
        "secret_chat_reportability": "not-reportable-without-known-answer-validation",
        "review_display_mode": "chat-bubble-row-with-account-cache-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
        "required_before_report": [
            "diff this row against a trusted Telegram export/native parser output",
            "validate account, dialog, peer, edited, deleted, and secret-chat semantics with known-answer data",
            "verify cache/media bytes locally before treating media metadata as recovered media",
            "document whether the source is official export JSON, mobile app database, desktop tdata, or cache-only evidence",
        ],
    }


def telegram_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "Telegram":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate")
        or optional_text(summary.get("table")).lower() in {"messages", "message", "dialogs", "chats"}
    ]
    account_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(token in str(column).lower() for column in summary.get("columns", []) or [] for token in ("user", "peer", "account", "dialog"))
    ]
    media_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
        or optional_text(summary.get("table")).lower() in {"media", "media_v2", "files", "cache"}
    ]
    return {
        "telegram_database_review_profile": {
            "profile_version": "telegram-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "account_or_peer_table_candidates": [name for name in account_tables if name][:25],
            "media_cache_table_candidates": [name for name in media_tables if name][:25],
            "dialog_shape_present": any(name.lower() in {"dialogs", "chats"} for name in table_names),
            "media_cache_shape_present": bool(media_tables),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "local_store_decryption_status": "not-performed",
            "secret_chat_semantics_status": "not-validated",
            "cache_recovery_status": "metadata-only",
            "native_decode_status": "inventory-only",
            "required_before_report": [
                "identify official export, mobile DB, desktop tdata, or cache-only source before conclusions",
                "validate message/dialog/media schema version against known-answer Telegram fixtures",
                "diff table and row counts against a trusted Telegram parser/export",
                "validate secret-chat, edited/deleted, and cache/media locality semantics before report-grade claims",
            ],
        }
    }


def build_telegram_parser_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Telegram-specific review manifest for export, cache, and DB inventory."""
    message_profile = (
        details.get("telegram_message_review_profile")
        if isinstance(details.get("telegram_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("telegram_database_review_profile")
        if isinstance(details.get("telegram_database_review_profile"), Mapping)
        else {}
    )
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    row_payload = {
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": "Telegram",
        "timestamp": optional_text(details.get("timestamp")),
        "conversation_id": optional_text(details.get("conversation_id")),
        "conversation_title": optional_text(details.get("conversation_title")),
        "message_id": optional_text(details.get("message_id")),
        "message_text_sha256": optional_text(details.get("message_text_sha256")),
        "media_reference_sha256": optional_text(details.get("media_reference_sha256")),
        "schema_version": optional_text(details.get("schema_version")),
        "app_version": optional_text(details.get("app_version")),
        "database_name": optional_text(details.get("database_name")),
    }
    table_inventory = [
        {
            "table": optional_text(table.get("table")) if isinstance(table, Mapping) else "",
            "row_count": table.get("row_count") if isinstance(table, Mapping) else None,
            "message_table_candidate": bool(table.get("message_table_candidate")) if isinstance(table, Mapping) else False,
            "account_or_peer_column_candidates": [
                str(column)
                for column in (table.get("columns") or [])
                if isinstance(table, Mapping)
                and any(token in str(column).lower() for token in ("user", "peer", "account", "dialog"))
            ][:10],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
        }
        for table in table_summaries[:MAX_SQLITE_TABLES]
    ]
    manifest: dict[str, object] = {
        "manifest_version": "telegram-parser-manifest-v1",
        "item_number": 33,
        "batch_id": "commercial-uplift-031-035",
        "gap_id": "#33",
        "qc_prep_item_number": 39,
        "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[39],
        "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[39]),
        "artifact_type": artifact_type,
        "service": "Telegram",
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_hashes.get("sha256", ""),
        "source_record_id": source_record_id(details, source_index),
        "row_citation": {
            **row_payload,
            "row_hash": stable_mobile_sha256(row_payload),
            "source_viewer_locator": {
                "viewer": "telegram-message-row" if artifact_type == "mobile-message" else "telegram-database-cache-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": source_index,
                "source_record_id": source_record_id(details, source_index),
                "database_name": optional_text(details.get("database_name")),
            },
        },
        "parser_tracks": [
            {
                "track": "official-export-json-normalization",
                "status": "implemented" if artifact_type == "mobile-message" else "not-applicable",
                "reportable_as": "message-row-triage-pivot",
            },
            {
                "track": "cache-or-database-inventory",
                "status": "implemented" if artifact_type == "mobile-chat-database" else "not-applicable",
                "reportable_as": "schema-and-row-count-inventory",
            },
            {
                "track": "desktop-tdata-local-store-decode",
                "status": "encrypted-local-store-validation-required",
                "reportable_as": "not-local-store-complete",
            },
            {
                "track": "secret-chat-deleted-cache-recovery",
                "status": "known-answer-required",
                "reportable_as": "not-secret-chat-or-deleted-complete",
            },
        ],
        "message_review": {
            "present": bool(message_profile),
            "message_text_sha256_present": bool(message_profile.get("message_text_sha256_present")),
            "account_or_dialog_attribution_present": bool(message_profile.get("account_or_dialog_attribution_present")),
            "account_id_present": bool(message_profile.get("account_id_present")),
            "dialog_id_present": bool(message_profile.get("dialog_id_present")),
            "author_present": bool(message_profile.get("author_present")),
            "media_cache_metadata_present": bool(message_profile.get("media_cache_metadata_present")),
            "media_class": optional_text(message_profile.get("media_class")),
            "edited_state_present": bool(message_profile.get("edited_state_present")),
            "deleted_state_present": bool(message_profile.get("deleted_state_present")),
            "secret_or_ephemeral_hint_present": bool(message_profile.get("secret_or_ephemeral_hint_present")),
            "local_store_decryption_status": optional_text(message_profile.get("local_store_decryption_status")),
        },
        "database_review": {
            "present": bool(database_profile),
            "table_count": database_profile.get("table_count", len(table_inventory)) if isinstance(database_profile, Mapping) else len(table_inventory),
            "message_table_candidates": list(database_profile.get("message_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "account_or_peer_table_candidates": list(database_profile.get("account_or_peer_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "media_cache_table_candidates": list(database_profile.get("media_cache_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "dialog_shape_present": bool(database_profile.get("dialog_shape_present")) if isinstance(database_profile, Mapping) else False,
            "media_cache_shape_present": bool(database_profile.get("media_cache_shape_present")) if isinstance(database_profile, Mapping) else False,
            "native_decode_status": optional_text(database_profile.get("native_decode_status"))
            if isinstance(database_profile, Mapping)
            else "not-applicable",
            "table_inventory": table_inventory,
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "service_detected": bool(validation.get("service_detected", True)),
            "account_or_dialog_attribution_present": bool(
                message_profile.get("account_or_dialog_attribution_present")
                or database_profile.get("account_or_peer_table_candidates")
            ),
            "local_store_decryption_complete": False,
            "trusted_export_or_native_db_diff_attached": False,
            "secret_chat_deleted_known_answer_attached": False,
            "cache_media_bytes_verified": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "raw_text_hash_only_by_default": True,
            "metadata_collapsed_by_default": True,
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "table_inventory_count": len(table_inventory),
            "table_inventory_capped": len(table_summaries) >= MAX_SQLITE_TABLES,
            "viewer_default": "conversation-grouped-virtualized-chat-review",
        },
        "commercial_blockers": [
            "telegram-local-store-decryption-validation-required",
            "trusted-telegram-export-or-native-db-diff-required",
            "account-dialog-peer-attribution-known-answer-required",
            "secret-chat-edited-deleted-semantics-validation-required",
            "cache-media-locality-validation-required",
        ],
        "reporting_status": "telegram-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_telegram_report_grade_validation_plan(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    parser_manifest = (
        details.get("telegram_parser_manifest")
        if isinstance(details.get("telegram_parser_manifest"), Mapping)
        else {}
    )
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    message_profile = (
        details.get("telegram_message_review_profile")
        if isinstance(details.get("telegram_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("telegram_database_review_profile")
        if isinstance(details.get("telegram_database_review_profile"), Mapping)
        else {}
    )
    row_citation = (
        parser_manifest.get("row_citation")
        if isinstance(parser_manifest.get("row_citation"), Mapping)
        else {}
    )
    source_locator = (
        row_citation.get("source_viewer_locator")
        if isinstance(row_citation.get("source_viewer_locator"), Mapping)
        else {}
    )
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    source_sha256 = optional_text(source_hashes.get("sha256"))
    message_hash_present = bool(optional_text(details.get("message_text_sha256")))
    account_dialog_or_media_present = bool(
        message_profile.get("account_or_dialog_attribution_present")
        or message_profile.get("dialog_id_present")
        or message_profile.get("author_present")
        or message_profile.get("media_cache_metadata_present")
        or optional_text(details.get("conversation_id"))
        or optional_text(details.get("sender"))
        or optional_text(details.get("media_reference_sha256"))
    )
    database_inventory_present = bool(database_profile) or bool(table_summaries)
    parser_track_present = bool(parser_manifest.get("parser_tracks"))
    evidence_slots = [
        {
            "id": "source-export-cache-row-integrity",
            "label": "Source Telegram export/cache/database row has hashable provenance",
            "status": "complete" if source_sha256 else "missing-source-hash",
            "blocking": not bool(source_sha256),
            "evidence_refs": [
                f"source_tool:{source_tool}",
                f"source_format:{source_format}",
                f"source_index:{source_index}",
                f"source_sha256:{source_sha256}",
            ],
        },
        {
            "id": "service-profile-row-citation",
            "label": "Telegram service profile and source row citation are fixed",
            "status": "complete" if row_citation.get("row_hash") else "missing-row-citation",
            "blocking": not bool(row_citation.get("row_hash")),
            "evidence_refs": [
                f"telegram_parser_manifest:{parser_manifest.get('manifest_sha256', '')}",
                f"row_hash:{row_citation.get('row_hash', '')}",
            ],
        },
        {
            "id": "message-account-dialog-media-normalization",
            "label": "Message/account/dialog/media-cache pivots are normalized without local-store completeness claims",
            "status": "complete"
            if artifact_type == "mobile-message" and (message_hash_present or account_dialog_or_media_present)
            else "not-applicable",
            "blocking": artifact_type == "mobile-message" and not (message_hash_present or account_dialog_or_media_present),
            "evidence_refs": [
                f"artifact_type:{artifact_type}",
                f"message_text_sha256_present:{message_hash_present}",
                f"account_dialog_or_media_present:{account_dialog_or_media_present}",
            ],
        },
        {
            "id": "telegram-database-cache-inventory-boundary",
            "label": "Telegram DB/cache candidates are inventory-only until native decode evidence is attached",
            "status": "complete" if artifact_type == "mobile-chat-database" and database_inventory_present else "not-applicable",
            "blocking": False,
            "evidence_refs": [
                f"database_inventory_present:{database_inventory_present}",
                f"table_summary_count:{len(table_summaries)}",
            ],
        },
        {
            "id": "export-cache-strategy-classification",
            "label": "Export, cache/DB inventory, local-store, and secret/deleted validation tracks are recorded",
            "status": "complete" if parser_track_present else "missing-parser-track",
            "blocking": not parser_track_present,
            "evidence_refs": [
                f"parser_track_count:{len(parser_manifest.get('parser_tracks') or [])}",
                f"local_store_decryption_status:{message_profile.get('local_store_decryption_status') or database_profile.get('native_decode_status') or 'not-performed'}",
            ],
        },
        {
            "id": "hash-only-text-policy",
            "label": "Message text is represented with hash/citation controls before report selection",
            "status": "complete"
            if parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default")
            else "missing-hash-only-policy",
            "blocking": not bool(parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default")),
            "evidence_refs": [
                f"raw_text_hash_only_by_default:{parser_manifest.get('large_data_controls', {}).get('raw_text_hash_only_by_default', False)}",
                f"message_text_sha256_present:{message_hash_present}",
            ],
        },
        {
            "id": "source-viewer-locator",
            "label": "GUI/report can pivot back to the Telegram source row or cache inventory",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '') if isinstance(source_locator, Mapping) else ''}",
                f"messenger_manifest:{messenger_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-telegram-export-native-db-diff",
            "label": "RapidTriage Telegram rows are diffed against authorized export/native DB output",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 33"],
        },
        {
            "id": "local-store-decryption-authority-workflow",
            "label": "Telegram local tdata/cache DB decryption is authority-gated and audited",
            "status": "authority-workflow-required",
            "blocking": True,
            "evidence_refs": ["required:lawful local-store authority, no raw key exposure, controlled reveal audit"],
        },
        {
            "id": "export-schema-version-known-answer",
            "label": "Telegram desktop/mobile export schema versions are validated with known-answer data",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:Telegram export/cache schema-version matrix"],
        },
        {
            "id": "account-dialog-peer-attribution-known-answer",
            "label": "Account, dialog, peer, author, and participant attribution semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:account/dialog/peer attribution corpus"],
        },
        {
            "id": "secret-chat-edited-deleted-semantics",
            "label": "Secret chat, edited message, deleted message, and ephemeral semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:secret/edited/deleted known-answer corpus"],
        },
        {
            "id": "cache-media-locality-validation",
            "label": "Media/cache metadata is linked to recovered local bytes and hashes before media claims",
            "status": "external-media-validation-required",
            "blocking": True,
            "evidence_refs": ["required:Telegram cache/media byte and locality validation"],
        },
        {
            "id": "independent-telegram-review",
            "label": "Independent reviewer signs off on Telegram scope, local-store limits, schema version, and report wording",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent Telegram validation review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": TELEGRAM_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 33,
        "gap_id": "#33",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "Telegram authorized export/cache message, account, dialog, media, local-store, and deleted-state validation",
        "artifact_type": artifact_type,
        "service": "Telegram",
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_sha256,
        "source_record_id": source_record_id(details, source_index),
        "app_version": optional_text(details.get("app_version")),
        "schema_version": optional_text(details.get("schema_version")),
        "database_name": optional_text(details.get("database_name")),
        "validation_commands": [
            {
                "id": "source-telegram-export-cache-manifest",
                "purpose": "Freeze source export/cache/database hashes and acquisition metadata",
                "command": "rapidtriage manifest <telegram-export-or-cache-folder> --output <case>/telegram-source-manifest.json",
            },
            {
                "id": "telegram-export-import",
                "purpose": "Recreate RapidTriage Telegram normalized rows and cache/DB inventory",
                "command": "rapidtriage artifacts <mobile-export> --kind mobile-export --output <case>/telegram-mobile-export.json",
            },
            {
                "id": "trusted-telegram-diff",
                "purpose": "Compare Telegram message/cache rows with authorized export or validated native parser output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/telegram-mobile-export.json --reference-output telegram=<trusted-telegram-output.json> --backlog-item 33 --json",
            },
            {
                "id": "telegram-local-store-authority-review",
                "purpose": "Attach lawful local-store/key provenance and controlled-reveal audit evidence before local-store claims",
                "command": "rapidtriage forensic-validation-pack --case <case> --artifact telegram-local-store-authority --json",
            },
            {
                "id": "telegram-known-answer-run",
                "purpose": "Attach export schema, account/dialog, secret/deleted/edit, and cache-media known-answer evidence",
                "command": "rapidtriage commercial-readiness --validation-package <telegram-known-answer.json> --limit 33 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(TELEGRAM_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use Telegram rows as authorized export/cache triage until trusted diff, lawful local-store authority, schema/account corpus, secret/deleted/edit validation, media byte proof, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
