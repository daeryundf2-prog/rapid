"""Review profiles, parser manifest and validation plan for the other supported messengers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    EXTENDED_MESSENGER_REPORT_GRADE_BLOCKERS,
    EXTENDED_MESSENGER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    EXTENDED_MESSENGER_REVIEW_SERVICES,
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
)
from ..detect import service_family
from ..helpers import (
    classify_extended_messenger_attachment,
    extended_messenger_source_track,
    first_value,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
)
from .service_profiles import chat_app_profile


def extended_messenger_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service not in EXTENDED_MESSENGER_REVIEW_SERVICES:
        return {}
    thread_or_channel = optional_text(
        first_value(
            row,
            (
                "threadid",
                "thread_id",
                "conversationid",
                "chatid",
                "roomid",
                "channelid",
                "guildid",
                "groupid",
            ),
        )
    )
    account_or_actor = optional_text(
        first_value(row, ("accountid", "userid", "user_id", "sender", "from", "author", "username", "profileid"))
    )
    recipient_or_peer = optional_text(first_value(row, ("recipient", "to", "peerid", "memberid", "contactid", "target")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "seen", "seenat", "readat", "readtime")))
    edit_state = optional_text(first_value(row, ("edited", "editedat", "lastedited", "updated", "editdate")))
    ephemeral_state = optional_text(first_value(row, ("ephemeral", "vanish", "disappearing", "ttl", "expiresin", "story", "temporary")))
    export_hint = optional_text(first_value(row, ("sourcefile", "exportpath", "database", "path", "packagepath", "jsonfile")))
    return {
        "profile_version": "extended-messenger-message-review-v1",
        "service": service,
        "source_track": extended_messenger_source_track(service),
        "app_version": app_version or "unknown",
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "service_attribution_present": bool(service),
        "thread_or_channel_attribution_present": bool(thread_or_channel),
        "account_or_actor_attribution_present": bool(account_or_actor),
        "recipient_or_peer_attribution_present": bool(recipient_or_peer),
        "attachment_metadata_present": bool(media_reference or attachment_name),
        "attachment_class": classify_extended_messenger_attachment(media_reference, attachment_name),
        "attachment_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "read_state_present": bool(read_state),
        "edited_state_present": bool(edit_state),
        "deleted_state_present": bool(deleted_state),
        "ephemeral_or_vanish_hint_present": bool(ephemeral_state),
        "export_or_package_source_hint_present": bool(export_hint),
        "native_decode_status": "not-performed",
        "deleted_or_ephemeral_semantics_status": "not-validated",
        "review_display_mode": "chat-bubble-row-with-service-specific-metadata-collapsed",
        "validation_status": "triage-ready-known-answer-required",
        "required_before_report": [
            f"validate {service} export/native schema version against known-answer fixtures",
            f"diff important {service} rows against a trusted export or native database parser",
            "verify attachment bytes/hash locally before treating attachment metadata as recovered media",
            "document edited, deleted, read, and ephemeral-message limitations in the report wording",
        ],
    }


def extended_messenger_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service not in EXTENDED_MESSENGER_REVIEW_SERVICES:
        return {}
    profile = chat_app_profile(service) or {}
    message_table_names = {str(item).lower() for item in profile.get("message_tables", ())}
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate") or optional_text(summary.get("table")).lower() in message_table_names
    ]
    actor_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(
            token in str(column).lower()
            for column in summary.get("columns", []) or []
            for token in ("user", "member", "contact", "author", "sender", "recipient", "channel", "thread", "room")
        )
    ]
    attachment_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
        or optional_text(summary.get("table")).lower() in {"attachments", "attachment", "media", "files", "appmessage"}
    ]
    state_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(
            token in str(column).lower()
            for column in summary.get("columns", []) or []
            for token in ("deleted", "edit", "reaction", "read", "seen", "ttl", "expire", "vanish")
        )
    ]
    return {
        "extended_messenger_database_review_profile": {
            "profile_version": "extended-messenger-database-review-v1",
            "service": service,
            "source_track": extended_messenger_source_track(service),
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "actor_or_thread_table_candidates": [name for name in actor_tables if name][:25],
            "attachment_table_candidates": [name for name in attachment_tables if name][:25],
            "state_semantics_table_candidates": [name for name in state_tables if name][:25],
            "read_policy": "schema-row-counts-only-no-secret-values",
            "native_decode_status": "inventory-only",
            "deleted_or_ephemeral_semantics_status": "not-validated",
            "required_before_report": [
                f"identify {service} source type: official export, app database, cache, or vendor normalized export",
                f"validate {service} table semantics with versioned known-answer fixtures",
                "diff table and row counts against a trusted parser/export before report-grade claims",
                "verify attachment locality, edited/deleted/read-state semantics, and timezone handling",
            ],
        }
    }


def build_extended_messenger_parser_manifest(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    """Extended messenger review manifest for service-specific export/schema triage."""
    message_profile = (
        details.get("extended_messenger_message_review_profile")
        if isinstance(details.get("extended_messenger_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("extended_messenger_database_review_profile")
        if isinstance(details.get("extended_messenger_database_review_profile"), Mapping)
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
        "service": service,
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
            "actor_or_thread_column_candidates": [
                str(column)
                for column in (table.get("columns") or [])
                if isinstance(table, Mapping)
                and any(
                    token in str(column).lower()
                    for token in ("user", "member", "contact", "author", "sender", "recipient", "channel", "thread", "room")
                )
            ][:10],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
        }
        for table in table_summaries[:MAX_SQLITE_TABLES]
    ]
    manifest: dict[str, object] = {
        "manifest_version": "extended-messenger-parser-manifest-v1",
        "item_number": 35,
        "batch_id": "commercial-uplift-031-035",
        "gap_id": "#35",
        "qc_prep_item_number": 41,
        "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[41],
        "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[41]),
        "artifact_type": artifact_type,
        "service": service or "unknown",
        "service_family": service_family(service),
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
                "viewer": "extended-messenger-message-row"
                if artifact_type == "mobile-message"
                else "extended-messenger-database-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": source_index,
                "source_record_id": source_record_id(details, source_index),
                "service": service,
                "database_name": optional_text(details.get("database_name")),
            },
        },
        "parser_tracks": [
            {
                "track": extended_messenger_source_track(service),
                "status": "implemented" if artifact_type == "mobile-message" else "inventory-only",
                "reportable_as": "service-export-or-schema-inventory-triage-pivot",
            },
            {
                "track": "service-specific-native-store-decode",
                "status": "schema-and-authority-validation-required",
                "reportable_as": "not-native-store-complete",
            },
            {
                "track": "media-reaction-read-deleted-ephemeral-validation",
                "status": "known-answer-required",
                "reportable_as": "not-state-or-media-complete",
            },
        ],
        "message_review": {
            "present": bool(message_profile),
            "message_text_sha256_present": bool(message_profile.get("message_text_sha256_present")),
            "service_attribution_present": bool(message_profile.get("service_attribution_present", service)),
            "thread_or_channel_attribution_present": bool(message_profile.get("thread_or_channel_attribution_present")),
            "account_or_actor_attribution_present": bool(message_profile.get("account_or_actor_attribution_present")),
            "recipient_or_peer_attribution_present": bool(message_profile.get("recipient_or_peer_attribution_present")),
            "attachment_metadata_present": bool(message_profile.get("attachment_metadata_present")),
            "attachment_class": optional_text(message_profile.get("attachment_class")),
            "reaction_present": bool(message_profile.get("reaction_present")),
            "read_state_present": bool(message_profile.get("read_state_present")),
            "edited_state_present": bool(message_profile.get("edited_state_present")),
            "deleted_state_present": bool(message_profile.get("deleted_state_present")),
            "ephemeral_or_vanish_hint_present": bool(message_profile.get("ephemeral_or_vanish_hint_present")),
            "native_decode_status": optional_text(message_profile.get("native_decode_status")),
        },
        "database_review": {
            "present": bool(database_profile),
            "table_count": database_profile.get("table_count", len(table_inventory)) if isinstance(database_profile, Mapping) else len(table_inventory),
            "message_table_candidates": list(database_profile.get("message_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "actor_or_thread_table_candidates": list(database_profile.get("actor_or_thread_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "attachment_table_candidates": list(database_profile.get("attachment_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "state_semantics_table_candidates": list(database_profile.get("state_semantics_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "native_decode_status": optional_text(database_profile.get("native_decode_status"))
            if isinstance(database_profile, Mapping)
            else "not-applicable",
            "table_inventory": table_inventory,
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "service_detected": bool(validation.get("service_detected", True)),
            "schema_version_present": bool(details.get("schema_version")),
            "thread_or_channel_present": bool(message_profile.get("thread_or_channel_attribution_present")),
            "trusted_export_or_native_db_diff_attached": False,
            "media_bytes_verified": False,
            "deleted_or_ephemeral_known_answer_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "raw_text_hash_only_by_default": True,
            "metadata_collapsed_by_default": True,
            "max_sqlite_tables": MAX_SQLITE_TABLES,
            "table_inventory_count": len(table_inventory),
            "table_inventory_capped": len(table_summaries) >= MAX_SQLITE_TABLES,
            "viewer_default": "service-grouped-virtualized-chat-review",
        },
        "commercial_blockers": [
            "extended-messenger-service-schema-known-answer-required",
            "trusted-extended-messenger-export-or-native-db-diff-required",
            "media-locality-validation-required",
            "reaction-read-edited-deleted-state-validation-required",
            "ephemeral-or-encrypted-store-boundary-validation-required",
        ],
        "reporting_status": "extended-messenger-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_extended_messenger_report_grade_validation_plan(
    *,
    artifact_type: str,
    service: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    parser_manifest = (
        details.get("extended_messenger_parser_manifest")
        if isinstance(details.get("extended_messenger_parser_manifest"), Mapping)
        else {}
    )
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    message_profile = (
        details.get("extended_messenger_message_review_profile")
        if isinstance(details.get("extended_messenger_message_review_profile"), Mapping)
        else {}
    )
    database_profile = (
        details.get("extended_messenger_database_review_profile")
        if isinstance(details.get("extended_messenger_database_review_profile"), Mapping)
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
    media_or_reaction_present = bool(
        optional_text(details.get("media_reference_sha256"))
        or optional_text(details.get("reaction"))
        or message_profile.get("attachment_metadata_present")
        or message_profile.get("reaction_present")
    )
    service_pivot_present = bool(
        service
        or message_profile.get("service_attribution_present")
        or message_profile.get("thread_or_channel_attribution_present")
        or message_profile.get("account_or_actor_attribution_present")
    )
    database_inventory_present = bool(database_profile) or bool(table_summaries)
    parser_track_present = bool(parser_manifest.get("parser_tracks"))
    evidence_slots = [
        {
            "id": "source-export-native-row-integrity",
            "label": "Source extended messenger export/native inventory row has hashable provenance",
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
            "label": "Extended messenger service profile and source row citation are fixed",
            "status": "complete" if row_citation.get("row_hash") else "missing-row-citation",
            "blocking": not bool(row_citation.get("row_hash")),
            "evidence_refs": [
                f"extended_messenger_parser_manifest:{parser_manifest.get('manifest_sha256', '')}",
                f"row_hash:{row_citation.get('row_hash', '')}",
            ],
        },
        {
            "id": "message-media-reaction-normalization",
            "label": "Message, media, reaction, actor, and thread pivots are normalized for review",
            "status": "complete"
            if artifact_type == "mobile-message" and (message_hash_present or media_or_reaction_present or service_pivot_present)
            else "not-applicable",
            "blocking": artifact_type == "mobile-message"
            and not (message_hash_present or media_or_reaction_present or service_pivot_present),
            "evidence_refs": [
                f"artifact_type:{artifact_type}",
                f"message_text_sha256_present:{message_hash_present}",
                f"media_or_reaction_present:{media_or_reaction_present}",
                f"service_pivot_present:{service_pivot_present}",
            ],
        },
        {
            "id": "extended-database-schema-inventory-boundary",
            "label": "Native or app database candidates are schema/row-count inventory until service validation exists",
            "status": "complete" if artifact_type == "mobile-chat-database" and database_inventory_present else "not-applicable",
            "blocking": False,
            "evidence_refs": [
                f"database_inventory_present:{database_inventory_present}",
                f"table_summary_count:{len(table_summaries)}",
            ],
        },
        {
            "id": "service-source-track-classification",
            "label": "Service-specific source track, native decode boundary, and state-validation track are recorded",
            "status": "complete" if parser_track_present else "missing-parser-track",
            "blocking": not parser_track_present,
            "evidence_refs": [
                f"service:{service or 'unknown'}",
                f"parser_track_count:{len(parser_manifest.get('parser_tracks') or [])}",
                f"source_track:{extended_messenger_source_track(service)}",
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
            "label": "GUI/report can pivot back to the extended messenger source row or database inventory",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '') if isinstance(source_locator, Mapping) else ''}",
                f"messenger_manifest:{messenger_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-extended-messenger-export-native-db-diff",
            "label": "RapidTriage rows are diffed against service export or trusted native parser output",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 35"],
        },
        {
            "id": "service-schema-version-known-answer",
            "label": "Service, app version, export schema, and native DB schema semantics are known-answer validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:per-service schema-version fixtures for WeChat/LINE/Discord/Instagram/etc."],
        },
        {
            "id": "encrypted-ephemeral-store-authority-workflow",
            "label": "Encrypted or ephemeral stores are authority-gated and limitation-safe",
            "status": "authority-workflow-required",
            "blocking": True,
            "evidence_refs": ["required:lawful authority workflow for encrypted/native stores and ephemeral content"],
        },
        {
            "id": "media-locality-validation",
            "label": "Media metadata is linked to recovered local bytes and hashes before attachment claims",
            "status": "external-media-validation-required",
            "blocking": True,
            "evidence_refs": ["required:attachment byte, cache, CDN/export, and local path validation"],
        },
        {
            "id": "reaction-read-edit-delete-semantics",
            "label": "Reaction, read, edit, delete, vanish, and ephemeral semantics are validated per service",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:service-specific state semantics corpus"],
        },
        {
            "id": "service-coverage-matrix",
            "label": "Supported service coverage matrix records tested export/native variants and unsupported variants",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:WeChat/LINE/Discord/Instagram plus extended-service coverage matrix"],
        },
        {
            "id": "independent-extended-messenger-review",
            "label": "Independent reviewer signs off on service scope, schema versions, state semantics, media locality, and wording",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent extended messenger validation review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": EXTENDED_MESSENGER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 35,
        "gap_id": "#35",
        "batch_id": "commercial-uplift-031-035",
        "qc_prep_item_number": 41,
        "service": service or "unknown",
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "Extended messenger service export/native schema, state, media, and coverage validation",
        "validation_commands": [
            {
                "id": "source-extended-messenger-manifest",
                "purpose": "Hash source export/native DB inventory and preserve service/source locator",
                "command": "rapidtriage manifest <mobile-export> --json",
            },
            {
                "id": "extended-messenger-import",
                "purpose": "Recreate RapidTriage extended messenger normalized rows and database inventory",
                "command": "rapidtriage artifacts <mobile-export> --kind mobile-export --output <case>/extended-messenger-export.json",
            },
            {
                "id": "trusted-extended-messenger-diff",
                "purpose": "Compare service rows with trusted export/native parser output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/extended-messenger-export.json --reference-output <service>=<trusted-service-output.json> --backlog-item 35 --json",
            },
            {
                "id": "extended-messenger-authority-review",
                "purpose": "Attach lawful authority and controlled-reveal evidence before encrypted/native-store claims",
                "command": "rapidtriage forensic-validation-pack --case <case> --artifact extended-messenger-authority --json",
            },
            {
                "id": "extended-messenger-known-answer-run",
                "purpose": "Attach per-service schema, state, media, and coverage known-answer evidence",
                "command": "rapidtriage commercial-readiness --validation-package <extended-messenger-known-answer.json> --limit 35 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(EXTENDED_MESSENGER_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use extended messenger rows as service export/native-inventory triage until trusted diff, per-service schema corpus, encrypted/ephemeral authority workflow, media locality, state semantics, service coverage matrix, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
