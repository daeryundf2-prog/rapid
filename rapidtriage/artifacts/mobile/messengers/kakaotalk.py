"""KakaoTalk review profiles, parser manifest, validation plan and version compatibility."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..constants import (
    KAKAOTALK_BIGBANG_RELEASE_BUILD,
    KAKAOTALK_BIGBANG_RELEASE_DATE,
    KAKAOTALK_BIGBANG_VERSION,
    KAKAOTALK_REPORT_GRADE_BLOCKERS,
    KAKAOTALK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MAX_SQLITE_TABLES,
    QC_PREP_CHAT_APP_CONTRACTS,
    QC_PREP_CHAT_APP_GOALS,
)
from ..helpers import (
    classify_kakaotalk_export_attachment,
    first_value,
    optional_text,
    source_record_id,
    stable_mobile_sha256,
    version_at_least,
)


def kakaotalk_message_review_profile(
    *,
    service: str,
    row: Mapping[str, object],
    app_version: str,
    text: str,
    media_reference: str,
    reaction: str,
    deleted_state: str,
) -> dict[str, object]:
    if service != "KakaoTalk":
        return {}
    read_state = optional_text(first_value(row, ("readstate", "readstatus", "readat", "readtime", "unreadcount")))
    message_type = optional_text(first_value(row, ("messagetype", "type", "kind", "chatlogtype")))
    attachment_name = optional_text(first_value(row, ("attachment", "attachmentname", "filename", "mediafilename")))
    attachment_class = classify_kakaotalk_export_attachment(media_reference, attachment_name, message_type)
    compatibility = kakaotalk_compatibility_assessment(app_version)
    return {
        "profile_version": "kakaotalk-message-review-v1",
        "source_track": compatibility["strategy_profile"]["selected_track"],
        "app_version": app_version or "unknown",
        "bigbang_status": compatibility["status"],
        "message_text_present": bool(text),
        "message_text_sha256_present": bool(text),
        "attachment_metadata_present": bool(media_reference or attachment_name),
        "attachment_class": attachment_class,
        "attachment_local_bytes_verified": False,
        "reaction_present": bool(reaction),
        "read_state_present": bool(read_state),
        "deleted_state_present": bool(deleted_state),
        "message_type_present": bool(message_type),
        "review_display_mode": "chat-bubble-row-with-metadata-collapsed",
        "content_source_status": "authorized-export-row-not-native-decrypt",
        "native_database_decode_status": "not-performed-by-mobile-export-normalizer",
        "validation_status": "triage-ready-known-answer-required",
        "required_before_report": [
            "diff this row against the original KakaoTalk export or native database parser output",
            "verify KakaoTalk app version/build and BigBang compatibility against case acquisition notes",
            "verify attachment bytes/hash locally before treating media metadata as recovered media",
            "validate read/deleted/message-type semantics with versioned KakaoTalk known-answer data",
        ],
    }


def kakaotalk_database_review_payload(service: str, table_summaries: Sequence[Mapping[str, object]]) -> dict[str, object]:
    if service != "KakaoTalk":
        return {}
    table_names = [optional_text(summary.get("table")) for summary in table_summaries]
    message_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if summary.get("message_table_candidate")
    ]
    media_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("media_column_candidates", []) or [])
    ]
    participant_tables = [
        optional_text(summary.get("table"))
        for summary in table_summaries
        if any(column for column in summary.get("participant_column_candidates", []) or [])
    ]
    return {
        "kakaotalk_database_review_profile": {
            "profile_version": "kakaotalk-database-review-v1",
            "table_count": len(table_summaries),
            "message_table_candidates": [name for name in message_tables if name][:25],
            "media_table_candidates": [name for name in media_tables if name][:25],
            "participant_table_candidates": [name for name in participant_tables if name][:25],
            "chatlogs_table_present": any("chat" in name.lower() for name in table_names),
            "read_policy": "schema-row-counts-only-no-secret-values",
            "native_decode_status": "inventory-only",
            "required_before_report": [
                "attach decrypted/native KakaoTalk DB known-answer fixture before message claims",
                "validate post-BigBang appstate/key-store behavior when app version is 25.7.2 or newer",
                "diff table and row counts against a trusted KakaoTalk parser/export",
            ],
        }
    }


def build_kakaotalk_parser_manifest(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    source_path: Path,
    details: Mapping[str, object],
) -> dict[str, object]:
    """KakaoTalk-specific review manifest for export rows and DB inventories."""
    compatibility = (
        details.get("kakaotalk_compatibility_assessment")
        if isinstance(details.get("kakaotalk_compatibility_assessment"), Mapping)
        else kakaotalk_compatibility_assessment(optional_text(details.get("app_version")))
    )
    database_profile = (
        details.get("kakaotalk_database_review_profile")
        if isinstance(details.get("kakaotalk_database_review_profile"), Mapping)
        else {}
    )
    message_profile = (
        details.get("kakaotalk_message_review_profile")
        if isinstance(details.get("kakaotalk_message_review_profile"), Mapping)
        else {}
    )
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    row_payload = {
        "artifact_type": artifact_type,
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_sha256": source_hashes.get("sha256", ""),
        "service": "KakaoTalk",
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
    selected_track = optional_text(
        compatibility.get("strategy_profile", {}).get("selected_track")
        if isinstance(compatibility.get("strategy_profile"), Mapping)
        else ""
    )
    table_inventory = [
        {
            "table": optional_text(table.get("table")) if isinstance(table, Mapping) else "",
            "row_count": table.get("row_count") if isinstance(table, Mapping) else None,
            "message_table_candidate": bool(table.get("message_table_candidate")) if isinstance(table, Mapping) else False,
            "timestamp_column_candidates": list(table.get("timestamp_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
            "participant_column_candidates": list(table.get("participant_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
            "media_column_candidates": list(table.get("media_column_candidates") or [])[:10]
            if isinstance(table, Mapping)
            else [],
        }
        for table in table_summaries[:MAX_SQLITE_TABLES]
    ]
    parser_tracks = [
        {
            "track": "authorized-export-row-normalization",
            "status": "implemented" if artifact_type == "mobile-message" else "not-applicable",
            "reportable_as": "message-row-triage-pivot",
        },
        {
            "track": "sqlite-database-inventory",
            "status": "implemented" if artifact_type == "mobile-chat-database" else "not-applicable",
            "reportable_as": "schema-and-row-count-inventory",
        },
        {
            "track": "legacy-deviceinfo-userdir-edb-decrypt",
            "status": "separate-authority-gated-pc-workflow",
            "reportable_as": "validated-decrypt-only-after-known-answer-and-trusted-diff",
        },
        {
            "track": "post-bigbang-memory-key-store-correlation",
            "status": "validation-required",
            "reportable_as": "not-message-content-complete",
        },
    ]
    manifest: dict[str, object] = {
        "manifest_version": "kakaotalk-parser-manifest-v1",
        "item_number": 31,
        "batch_id": "commercial-uplift-031-035",
        "gap_id": "#31",
        "qc_prep_item_number": 37,
        "qc_prep_item_goal": QC_PREP_CHAT_APP_GOALS[37],
        "qc_prep_contract": dict(QC_PREP_CHAT_APP_CONTRACTS[37]),
        "artifact_type": artifact_type,
        "service": "KakaoTalk",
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
                "viewer": "kakaotalk-message-row" if artifact_type == "mobile-message" else "kakaotalk-database-inventory",
                "source_path": str(source_path.resolve()),
                "source_index": source_index,
                "source_record_id": source_record_id(details, source_index),
                "database_name": optional_text(details.get("database_name")),
            },
        },
        "compatibility": {
            "status": optional_text(compatibility.get("status")),
            "app_version": optional_text(compatibility.get("app_version")),
            "selected_track": selected_track,
            "legacy_method_applicable": compatibility.get("legacy_method_applicable"),
            "report_grade_ready": bool(compatibility.get("report_grade_ready")),
            "bigbang_minimum_version": optional_text(compatibility.get("bigbang_minimum_version")),
            "bigbang_release_date": optional_text(compatibility.get("bigbang_release_date")),
        },
        "parser_tracks": parser_tracks,
        "message_review": {
            "present": bool(message_profile),
            "message_text_sha256_present": bool(message_profile.get("message_text_sha256_present")),
            "attachment_metadata_present": bool(message_profile.get("attachment_metadata_present")),
            "attachment_class": optional_text(message_profile.get("attachment_class")),
            "read_state_present": bool(message_profile.get("read_state_present")),
            "deleted_state_present": bool(message_profile.get("deleted_state_present")),
            "message_type_present": bool(message_profile.get("message_type_present")),
            "content_source_status": optional_text(message_profile.get("content_source_status")),
        },
        "database_review": {
            "present": bool(database_profile),
            "table_count": database_profile.get("table_count", len(table_inventory)) if isinstance(database_profile, Mapping) else len(table_inventory),
            "message_table_candidates": list(database_profile.get("message_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "media_table_candidates": list(database_profile.get("media_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "participant_table_candidates": list(database_profile.get("participant_table_candidates") or [])[:25]
            if isinstance(database_profile, Mapping)
            else [],
            "table_inventory": table_inventory,
            "native_decode_status": optional_text(database_profile.get("native_decode_status"))
            if isinstance(database_profile, Mapping)
            else "not-applicable",
        },
        "validation": {
            "source_hash_present": bool(source_hashes.get("sha256")),
            "service_detected": bool(validation.get("service_detected", True)),
            "message_id_present": bool(details.get("message_id")),
            "conversation_id_present": bool(details.get("conversation_id")),
            "app_version_present": bool(details.get("app_version")),
            "schema_version_present": bool(details.get("schema_version")),
            "attachment_bytes_verified": False,
            "trusted_export_or_native_db_diff_attached": False,
            "known_answer_corpus_attached": False,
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
            "post-bigbang-kakaotalk-known-answer-corpus-required",
            "trusted-kakaotalk-export-or-native-db-diff-required",
            "schema-version-specific-parser-map-required",
            "attachment-bytes-and-deleted-record-validation-required",
            "encrypted-store-authority-workflow-required",
        ],
        "reporting_status": "kakaotalk-review-ready-not-commercial-grade",
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_kakaotalk_report_grade_validation_plan(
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
        details.get("kakaotalk_parser_manifest")
        if isinstance(details.get("kakaotalk_parser_manifest"), Mapping)
        else {}
    )
    messenger_manifest = (
        details.get("messenger_export_framework_manifest")
        if isinstance(details.get("messenger_export_framework_manifest"), Mapping)
        else {}
    )
    database_profile = (
        details.get("kakaotalk_database_review_profile")
        if isinstance(details.get("kakaotalk_database_review_profile"), Mapping)
        else {}
    )
    compatibility = (
        details.get("kakaotalk_compatibility_assessment")
        if isinstance(details.get("kakaotalk_compatibility_assessment"), Mapping)
        else kakaotalk_compatibility_assessment(optional_text(details.get("app_version")))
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
    issue_ids = {
        str(item.get("id"))
        for item in details.get("chat_app_issue_matrix", [])
        if isinstance(item, Mapping)
    }
    table_summaries = details.get("table_summaries") if isinstance(details.get("table_summaries"), list) else []
    source_sha256 = optional_text(source_hashes.get("sha256"))
    message_hash_present = bool(optional_text(details.get("message_text_sha256")))
    message_pivots_present = any(
        optional_text(details.get(key))
        for key in ("conversation_id", "conversation_title", "message_id", "sender", "recipient")
    )
    database_inventory_present = bool(database_profile) or bool(table_summaries)
    evidence_slots = [
        {
            "id": "source-export-row-integrity",
            "label": "Source export/native DB row has hashable source provenance",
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
            "label": "KakaoTalk service profile and source row citation are fixed",
            "status": "complete" if row_citation.get("row_hash") else "missing-row-citation",
            "blocking": not bool(row_citation.get("row_hash")),
            "evidence_refs": [
                f"kakaotalk_parser_manifest:{parser_manifest.get('manifest_sha256', '')}",
                f"row_hash:{row_citation.get('row_hash', '')}",
            ],
        },
        {
            "id": "message-pivot-normalization",
            "label": "Conversation/message/participant/media pivots are normalized without claiming native decrypt completeness",
            "status": "complete" if artifact_type == "mobile-message" and (message_hash_present or message_pivots_present) else "not-applicable",
            "blocking": artifact_type == "mobile-message" and not (message_hash_present or message_pivots_present),
            "evidence_refs": [
                f"artifact_type:{artifact_type}",
                f"message_text_sha256_present:{message_hash_present}",
                f"message_pivots_present:{message_pivots_present}",
            ],
        },
        {
            "id": "database-inventory-boundary",
            "label": "KakaoTalk DB candidates are inventory-only until validated native decode evidence is attached",
            "status": "complete" if artifact_type == "mobile-chat-database" and database_inventory_present else "not-applicable",
            "blocking": False,
            "evidence_refs": [
                f"database_inventory_present:{database_inventory_present}",
                f"table_summary_count:{len(table_summaries)}",
            ],
        },
        {
            "id": "bigbang-compatibility-classification",
            "label": "Legacy/post-BigBang compatibility and selected parser track are recorded",
            "status": "complete" if isinstance(compatibility.get("strategy_profile"), Mapping) else "missing-compatibility-profile",
            "blocking": not isinstance(compatibility.get("strategy_profile"), Mapping),
            "evidence_refs": [
                f"status:{compatibility.get('status', '')}",
                f"selected_track:{compatibility.get('strategy_profile', {}).get('selected_track', '') if isinstance(compatibility.get('strategy_profile'), Mapping) else ''}",
                f"post_bigbang_issue:{'kakaotalk-post-2025-08-bigbang' in issue_ids}",
            ],
        },
        {
            "id": "hash-only-text-policy",
            "label": "Message text is represented with hash/citation controls before report selection",
            "status": "complete" if parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default") else "missing-hash-only-policy",
            "blocking": not bool(parser_manifest.get("large_data_controls", {}).get("raw_text_hash_only_by_default")),
            "evidence_refs": [
                f"raw_text_hash_only_by_default:{parser_manifest.get('large_data_controls', {}).get('raw_text_hash_only_by_default', False)}",
                f"message_text_sha256_present:{message_hash_present}",
            ],
        },
        {
            "id": "source-viewer-locator",
            "label": "GUI/report can pivot back to the KakaoTalk source row or DB inventory",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '') if isinstance(source_locator, Mapping) else ''}",
                f"messenger_manifest:{messenger_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-kakaotalk-export-native-db-diff",
            "label": "RapidTriage KakaoTalk rows are diffed against an authorized export or validated native DB parser",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 31"],
        },
        {
            "id": "post-bigbang-known-answer-corpus",
            "label": "KakaoTalk 25.7.2 / 2025-08-13+ behavior is validated with known-answer data",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:post-BigBang KakaoTalk known-answer corpus"],
        },
        {
            "id": "schema-version-parser-map",
            "label": "Version-specific KakaoTalk export/native schema mapping is validated",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:KakaoTalk schema/version matrix"],
        },
        {
            "id": "encrypted-store-key-authority-boundary",
            "label": "Encrypted store or key material handling is authority-gated and never embedded as static secrets",
            "status": "authority-workflow-required",
            "blocking": True,
            "evidence_refs": ["required:case authority, key provenance, no hardcoded proprietary key"],
        },
        {
            "id": "deleted-read-state-known-answer",
            "label": "Deleted/read/message-type semantics are validated before report claims",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:deleted/read-state known-answer corpus"],
        },
        {
            "id": "attachment-byte-media-validation",
            "label": "Attachment metadata is linked to recovered local bytes and hashes before media claims",
            "status": "external-media-validation-required",
            "blocking": True,
            "evidence_refs": ["required:attachment byte/hash validation"],
        },
        {
            "id": "independent-kakaotalk-review",
            "label": "Independent reviewer signs off on KakaoTalk scope, version, decrypt limits, and report wording",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent KakaoTalk validation review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": KAKAOTALK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 31,
        "gap_id": "#31",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "KakaoTalk authorized export/native DB message, media, version, and decrypt-boundary validation",
        "artifact_type": artifact_type,
        "service": "KakaoTalk",
        "source_tool": source_tool,
        "source_format": source_format,
        "source_index": source_index,
        "source_path": str(source_path.resolve()),
        "source_sha256": source_sha256,
        "source_record_id": source_record_id(details, source_index),
        "app_version": optional_text(details.get("app_version")),
        "schema_version": optional_text(details.get("schema_version")),
        "compatibility_status": optional_text(compatibility.get("status")),
        "selected_track": optional_text(
            compatibility.get("strategy_profile", {}).get("selected_track")
            if isinstance(compatibility.get("strategy_profile"), Mapping)
            else ""
        ),
        "validation_commands": [
            {
                "id": "source-kakaotalk-export-manifest",
                "purpose": "Freeze source export/native DB hashes and acquisition metadata",
                "command": "rapidtriage manifest <kakaotalk-export-or-db-folder> --output <case>/kakaotalk-source-manifest.json",
            },
            {
                "id": "kakaotalk-export-import",
                "purpose": "Recreate RapidTriage KakaoTalk normalized rows and DB inventory",
                "command": "rapidtriage artifacts <mobile-export> --kind mobile-export --output <case>/kakaotalk-mobile-export.json",
            },
            {
                "id": "trusted-kakaotalk-diff",
                "purpose": "Compare KakaoTalk message/DB rows with an authorized export or validated native parser output",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/kakaotalk-mobile-export.json --reference-output kakaotalk=<trusted-kakaotalk-output.json> --backlog-item 31 --json",
            },
            {
                "id": "kakaotalk-version-known-answer-run",
                "purpose": "Attach version-specific legacy/post-BigBang schema and deleted/read-state known-answer evidence",
                "command": "rapidtriage commercial-readiness --validation-package <kakaotalk-known-answer.json> --limit 31 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(KAKAOTALK_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use KakaoTalk rows as authorized export/native inventory triage until trusted diff, version corpus, encrypted-store authority, deleted/read-state validation, media byte proof, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan


def kakaotalk_compatibility_payload(service: str, app_version: str) -> dict[str, object]:
    if service != "KakaoTalk":
        return {}
    return {"kakaotalk_compatibility_assessment": kakaotalk_compatibility_assessment(app_version)}


def kakaotalk_compatibility_assessment(app_version: str) -> dict[str, object]:
    status = "unknown-version-validation-required"
    if app_version and version_at_least(app_version, KAKAOTALK_BIGBANG_VERSION):
        status = "post-bigbang-legacy-method-not-applicable"
    elif app_version:
        status = "pre-bigbang-version-declared-still-validation-required"
    strategy_profile = {
        "profile_version": "kakaotalk-analysis-strategy-v1",
        "selected_track": (
            "post-bigbang-memory-key-store-and-export-validation"
            if status == "post-bigbang-legacy-method-not-applicable"
            else "legacy-deviceinfo-userdir-validation"
            if status == "pre-bigbang-version-declared-still-validation-required"
            else "version-first-triage"
        ),
        "legacy_edb_method_allowed_without_validation": False,
        "requires_app_version_capture": True,
        "requires_memory_or_key_store_correlation": status != "pre-bigbang-version-declared-still-validation-required",
        "requires_trusted_export_or_native_db_diff": True,
        "message_content_reportable": False,
    }
    return {
        "status": status,
        "app_version": app_version or "unknown",
        "strategy_profile": strategy_profile,
        "bigbang_release_date": KAKAOTALK_BIGBANG_RELEASE_DATE,
        "bigbang_minimum_version": KAKAOTALK_BIGBANG_VERSION,
        "bigbang_reference_build": KAKAOTALK_BIGBANG_RELEASE_BUILD,
        "legacy_method_applicable": False if status != "pre-bigbang-version-declared-still-validation-required" else "not-assumed",
        "report_grade_ready": False,
        "validation_required": True,
        "required_validation": [
            "Record KakaoTalk app version/build, OS version, acquisition type, and vendor parser version.",
            "Treat post-2025-08-13/25.7.2 KakaoTalk stores as incompatible with legacy decoding assumptions until independently validated.",
            "Use authorized export, original device acquisition metadata, and cross-tool/known-answer diff before reporting message content.",
        ],
        "blockers": [
            "KakaoTalk 25.7.2 release notes include enhanced encryption and deletion-behavior changes.",
            "RapidTriage does not decrypt KakaoTalk protected stores or recover post-patch deleted records.",
            "No post-BigBang KakaoTalk known-answer corpus is bundled.",
        ],
    }
