"""WhatsApp review profiles, parser manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
    WHATSAPP_REPORT_GRADE_BLOCKERS,
    WHATSAPP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import (
    classify_whatsapp_media,
    first_value,
    is_whatsapp_jid,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
    whatsapp_actor_shape,
)


def whatsapp_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "WhatsApp":
        return {}
    sender = optional_text(first_value(row, ("sender", "from", "author", "remotejid", "keyremotejid")))
    recipient = optional_text(first_value(row, ("recipient", "to", "jid", "contactjid")))
    quoted_id = optional_text(first_value(row, ("quotedmessageid", "quotedrowid", "replyto", "parentmessageid")))
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "status", "receipt", "ack")))
    crypt_source = optional_text(first_value(row, ("cryptversion", "backupcrypt", "backupfile", "sourcefile", "database")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    return {
        "profile_version": "whatsapp-message-review-v1",
        "source_track": "whatsapp-export-msgstore-crypt-validation",
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "jid_attribution_present": is_whatsapp_jid(sender) or is_whatsapp_jid(recipient),
        "sender_shape": whatsapp_actor_shape(sender),
        "recipient_shape": whatsapp_actor_shape(recipient),
        "media_metadata_present": bool(media_reference or attachment_name),
        "media_class": classify_whatsapp_media(media_reference, attachment_name),
        "media_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "quoted_message_present": bool(quoted_id),
        "read_state_present": bool(read_state),
        "deleted_state_present": bool(deleted_state),
        "crypt_source_present": bool(crypt_source),
        "crypt_key_authority_status": "not-attached",
        "msgstore_decode_status": "authorized-export-row-not-native-msgstore-decode",
        "deleted_row_recovery_status": "not-validated",
        "review_display_mode": "chat-bubble-row-with-media-and-crypt-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
        "required_before_report": [
            "diff this row against a trusted WhatsApp export or msgstore parser output",
            "validate JID, timestamp, ack/read, quoted-message, and deleted-state semantics against known-answer data",
            "attach lawful crypt backup key workflow before relying on encrypted msgstore contents",
            "verify media bytes/hash locally before treating media metadata as recovered media",
        ],
    }


def whatsapp_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "WhatsApp":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate") or optional_text(summary.get("table")).lower() in {"messages", "message"}
    ]
    jid_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any("jid" in str(column).lower() for column in summary.get("columns", []) or [])
        or optional_text(summary.get("table")).lower() in {"jid", "wa_contacts", "chat_list"}
    ]
    media_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
    ]
    return {
        "whatsapp_database_review_profile": {
            "profile_version": "whatsapp-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "jid_table_candidates": [name for name in jid_tables if name][:25],
            "media_table_candidates": [name for name in media_tables if name][:25],
            "msgstore_shape_present": any("message" in name.lower() for name in table_names),
            "wa_contacts_shape_present": any(name.lower() in {"wa_contacts", "jid", "chat_list"} for name in table_names),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "crypt_key_authority_status": "not-attached",
            "deleted_row_recovery_status": "not-validated",
            "native_decode_status": "inventory-only",
            "required_before_report": [
                "attach crypt backup key authority and extraction log if encrypted backups are decoded",
                "validate msgstore/wa.db schema version with known-answer WhatsApp fixtures",
                "diff table and row counts against ALEAPP/vendor/native WhatsApp parser output",
                "validate deleted-row and media locality semantics before report-grade claims",
            ],
        }
    }


def build_whatsapp_parser_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    """WhatsApp-specific review manifest for exports and msgstore inventory."""
    message_profile = (
        details.get("whatsapp_message_review_profile")
        if isinstance(details.get("whatsapp_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("whatsapp_database_review_profile")
        if isinstance(details.get("whatsapp_database_review_profile"), Mapping)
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
        "service": "WhatsApp",
        "timestamp": optional_text(details.get("timestamp")),
        "conversation_id": optional_text(details.get("conversation_id")),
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
            "jid_column_candidates": [
                str(column)
                for column in (table.get("columns") or [])
                if isinstance(table, Mapping) and "jid" in str(column).lower()
            ][:10],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
        }
        for table in table_summaries[:MAX_SQLITE_TABLES]
    ]
    manifest: dict[str, object] = {
        "manifest_version": "whatsapp-parser-manifest-v1",
        "item_number": 32,
        "batch_id": "commercial-uplift-031-035",
        "gap_id": "#32",
        "qc_prep_item_number": 38,
        "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[38],
        "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[38]),
        "artifact_type": artifact_type,
        "service": "WhatsApp",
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
                "viewer": "whatsapp-message-row" if artifact_type == "mobile-message" else "whatsapp-msgstore-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": source_index,
                "source_record_id": source_record_id(details, source_index),
                "database_name": optional_text(details.get("database_name")),
            },
        },
        "parser_tracks": [
            {
                "track": "authorized-export-row-normalization",
                "status": "implemented" if artifact_type == "mobile-message" else "not-applicable",
                "reportable_as": "message-row-triage-pivot",
            },
            {
                "track": "msgstore-wa-db-inventory",
                "status": "implemented" if artifact_type == "mobile-chat-database" else "not-applicable",
                "reportable_as": "schema-and-row-count-inventory",
            },
            {
                "track": "crypt-backup-key-workflow",
                "status": "authority-gated-validation-required",
                "reportable_as": "not-crypt-complete-without-key-evidence",
            },
            {
                "track": "deleted-row-and-media-locality-validation",
                "status": "known-answer-required",
                "reportable_as": "not-deleted-or-media-complete",
            },
        ],
        "message_review": {
            "present": bool(message_profile),
            "message_text_sha256_present": bool(message_profile.get("message_text_sha256_present")),
            "jid_attribution_present": bool(message_profile.get("jid_attribution_present")),
            "sender_shape": optional_text(message_profile.get("sender_shape")),
            "recipient_shape": optional_text(message_profile.get("recipient_shape")),
            "media_metadata_present": bool(message_profile.get("media_metadata_present")),
            "media_class": optional_text(message_profile.get("media_class")),
            "quoted_message_present": bool(message_profile.get("quoted_message_present")),
            "read_state_present": bool(message_profile.get("read_state_present")),
            "deleted_state_present": bool(message_profile.get("deleted_state_present")),
            "crypt_key_authority_status": optional_text(message_profile.get("crypt_key_authority_status")),
        },
        "database_review": {
            "present": bool(database_profile),
            "table_count": database_profile.get("table_count", len(table_inventory)) if isinstance(database_profile, Mapping) else len(table_inventory),
            "message_table_candidates": list(database_profile.get("message_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "jid_table_candidates": list(database_profile.get("jid_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "media_table_candidates": list(database_profile.get("media_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "msgstore_shape_present": bool(database_profile.get("msgstore_shape_present")) if isinstance(database_profile, Mapping) else False,
            "wa_contacts_shape_present": bool(database_profile.get("wa_contacts_shape_present")) if isinstance(database_profile, Mapping) else False,
            "native_decode_status": optional_text(database_profile.get("native_decode_status"))
            if isinstance(database_profile, Mapping)
            else "not-applicable",
            "table_inventory": table_inventory,
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "service_detected": bool(validation.get("service_detected", True)),
            "jid_attribution_present": bool(message_profile.get("jid_attribution_present") or database_profile.get("jid_table_candidates")),
            "crypt_key_authority_attached": False,
            "trusted_export_or_native_db_diff_attached": False,
            "deleted_row_known_answer_attached": False,
            "media_bytes_verified": False,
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
            "whatsapp-crypt-key-authority-workflow-required",
            "trusted-whatsapp-export-or-native-db-diff-required",
            "msgstore-wa-db-schema-version-known-answer-required",
            "deleted-row-and-media-locality-validation-required",
            "timezone-ack-read-state-semantics-validation-required",
        ],
        "reporting_status": "whatsapp-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_whatsapp_report_grade_validation_plan(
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
        details.get("whatsapp_parser_manifest")
        if isinstance(details.get("whatsapp_parser_manifest"), Mapping)
        else {}
    )
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    message_profile = (
        details.get("whatsapp_message_review_profile")
        if isinstance(details.get("whatsapp_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("whatsapp_database_review_profile")
        if isinstance(details.get("whatsapp_database_review_profile"), Mapping)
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
    jid_or_media_present = bool(
        message_profile.get("jid_attribution_present")
        or message_profile.get("media_metadata_present")
        or optional_text(details.get("sender"))
        or optional_text(details.get("recipient"))
        or optional_text(details.get("media_reference_sha256"))
    )
    database_inventory_present = bool(database_profile) or bool(table_summaries)
    parser_track_present = bool(parser_manifest.get("parser_tracks"))
    evidence_slots = [
        {
            "id": "source-export-row-integrity",
            "label": "Source export/msgstore row has hashable source provenance",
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
            "label": "WhatsApp service profile and source row citation are fixed",
            "status": "complete" if row_citation.get("row_hash") else "missing-row-citation",
            "blocking": not bool(row_citation.get("row_hash")),
            "evidence_refs": [
                f"whatsapp_parser_manifest:{parser_manifest.get('manifest_sha256', '')}",
                f"row_hash:{row_citation.get('row_hash', '')}",
            ],
        },
        {
            "id": "message-jid-media-normalization",
            "label": "Message/JID/media pivots are normalized without claiming crypt or deleted completeness",
            "status": "complete"
            if artifact_type == "mobile-message" and (message_hash_present or jid_or_media_present)
            else "not-applicable",
            "blocking": artifact_type == "mobile-message" and not (message_hash_present or jid_or_media_present),
            "evidence_refs": [
                f"artifact_type:{artifact_type}",
                f"message_text_sha256_present:{message_hash_present}",
                f"jid_or_media_present:{jid_or_media_present}",
            ],
        },
        {
            "id": "msgstore-database-inventory-boundary",
            "label": "msgstore/wa.db candidates are inventory-only until validated native decode evidence is attached",
            "status": "complete" if artifact_type == "mobile-chat-database" and database_inventory_present else "not-applicable",
            "blocking": False,
            "evidence_refs": [
                f"database_inventory_present:{database_inventory_present}",
                f"table_summary_count:{len(table_summaries)}",
            ],
        },
        {
            "id": "crypt-export-strategy-classification",
            "label": "Export, msgstore inventory, crypt-key, and deleted/media validation tracks are recorded",
            "status": "complete" if parser_track_present else "missing-parser-track",
            "blocking": not parser_track_present,
            "evidence_refs": [
                f"parser_track_count:{len(parser_manifest.get('parser_tracks') or [])}",
                f"crypt_key_authority_status:{message_profile.get('crypt_key_authority_status') or database_profile.get('crypt_key_authority_status') or 'not-attached'}",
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
            "label": "GUI/report can pivot back to the WhatsApp source row or msgstore inventory",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '') if isinstance(source_locator, Mapping) else ''}",
                f"messenger_manifest:{messenger_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-whatsapp-export-native-db-diff",
            "label": "RapidTriage WhatsApp rows are diffed against authorized export/msgstore output",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 32"],
        },
        {
            "id": "crypt-backup-key-authority-workflow",
            "label": "crypt* backup or SQLCipher key handling is authority-gated and audited",
            "status": "authority-workflow-required",
            "blocking": True,
            "evidence_refs": ["required:lawful key provenance, no raw key exposure, controlled reveal audit"],
        },
        {
            "id": "msgstore-wa-db-schema-version-known-answer",
            "label": "msgstore.db and wa.db schema versions are validated with known-answer data",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:WhatsApp schema/version matrix"],
        },
        {
            "id": "deleted-row-known-answer",
            "label": "Deleted row, quoted message, and recovery semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:deleted-row known-answer corpus"],
        },
        {
            "id": "contact-call-media-recovery-validation",
            "label": "Contacts, calls, media rows, and export/msgstore joins are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:contact/call/media known-answer corpus"],
        },
        {
            "id": "timezone-ack-read-state-semantics",
            "label": "Timestamp, timezone, ack, delivery, and read-state semantics are validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:timestamp/ack/read-state fixture matrix"],
        },
        {
            "id": "attachment-byte-media-validation",
            "label": "Media metadata is linked to recovered local bytes and hashes before media claims",
            "status": "external-media-validation-required",
            "blocking": True,
            "evidence_refs": ["required:attachment byte/hash validation"],
        },
        {
            "id": "independent-whatsapp-review",
            "label": "Independent reviewer signs off on WhatsApp scope, crypt limits, schema version, and report wording",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent WhatsApp validation review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": WHATSAPP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 32,
        "gap_id": "#32",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "WhatsApp authorized export/msgstore message, contact, call, media, crypt, and deleted-row validation",
        "artifact_type": artifact_type,
        "service": "WhatsApp",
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
                "id": "source-whatsapp-export-manifest",
                "purpose": "Freeze source export/msgstore hashes and acquisition metadata",
                "command": "rapidtriage manifest <whatsapp-export-or-db-folder> --output <case>/whatsapp-source-manifest.json",
            },
            {
                "id": "whatsapp-export-import",
                "purpose": "Recreate RapidTriage WhatsApp normalized rows and msgstore inventory",
                "command": "rapidtriage artifacts <mobile-export> --kind mobile-export --output <case>/whatsapp-mobile-export.json",
            },
            {
                "id": "trusted-whatsapp-diff",
                "purpose": "Compare WhatsApp message/DB rows with authorized export or validated native parser output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/whatsapp-mobile-export.json --reference-output whatsapp=<trusted-whatsapp-output.json> --backlog-item 32 --json",
            },
            {
                "id": "whatsapp-crypt-authority-review",
                "purpose": "Attach lawful key provenance and controlled-reveal audit evidence before crypt backup claims",
                "command": "rapidtriage forensic-validation-pack --case <case> --artifact whatsapp-crypt-authority --json",
            },
            {
                "id": "whatsapp-version-known-answer-run",
                "purpose": "Attach schema, deleted-row, ack/read, and media-byte known-answer evidence",
                "command": "rapidtriage commercial-readiness --validation-package <whatsapp-known-answer.json> --limit 32 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(WHATSAPP_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use WhatsApp rows as authorized export/msgstore triage until trusted diff, lawful crypt authority, schema corpus, deleted/read-state validation, media byte proof, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
