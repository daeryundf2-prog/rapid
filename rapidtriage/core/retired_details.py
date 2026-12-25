"""What earlier releases wrote about themselves into the ``details`` of a row, and those rows without it.

Rows of earlier results carry these blocks beside the evidence values: accuracy gates, report-grade assessments,
validation plans and matrices, manifests over the program's own fields. This release does not write them. A row is the
same row with and without them, so its artifact id, the comparison of two runs and the row links of a resumed import
leave them out (:func:`without_retired_details`, :func:`without_retired_indicator_values`).

A name counts only where the program itself writes it: directly under ``details``, and below the blocks of
``PROGRAM_BLOCKS``. An SQLite column, an EventData name or a JSON key of the evidence can have any name; ``data``,
``event_data``, ``raw``, ``decoded_values`` and every other member stay as recorded.
"""

from __future__ import annotations

from collections.abc import Mapping

RETIRED_BLOCKS = frozenset({
    "account_privilege_deep_parse_profile", "account_reportability_decision", "ai_service_export_parser_manifest",
    "ai_transcript_analyst_review_profile", "ai_transcript_candidate_manifest", "ai_transcript_schema_validation_manifest",
    "amcache_report_citation_manifest", "amcache_row_manifest", "amcache_schema_profile", "android_analyst_review_profile",
    "android_apk_deep_analysis_manifest", "android_apk_report_grade_validation_plan",
    "android_app_data_deep_parser_manifest", "android_app_data_report_grade_validation_plan",
    "android_native_capabilities", "android_parser_manifest", "android_report_grade_assessment",
    "android_validation_matrix", "bam_dam_decode_profile", "bam_dam_report_citation_manifest", "bam_dam_row_manifest",
    "browser_analyst_review_profile", "browser_history_download_citation_manifest", "browser_native_capabilities",
    "browser_report_grade_assessment", "browser_secret_authority_manifest", "browser_secret_authority_profile",
    "browser_secret_handling_assessment", "browser_secret_report_grade_validation_plan",
    "browser_storage_citation_manifest", "browser_storage_depth_manifest", "browser_timeline_depth_manifest",
    "browser_validation_matrix", "chat_app_commercial_uplift_evidence", "chat_app_forensic_review",
    "chat_app_native_capabilities", "chat_app_report_grade_assessment", "chat_app_scope_profile",
    "chat_app_strategy_profile", "cloud_analyst_review_profile", "cloud_issue_matrix", "cloud_native_capabilities",
    "cloud_provider_profile", "cloud_provider_strategy_profile", "cloud_report_grade_assessment",
    "cloud_validation_matrix", "commercial_uplift_evidence", "core_accuracy_gates", "email_analyst_review_profile",
    "email_format_profile", "email_issue_matrix", "email_mailbox_strategy_profile", "email_native_capabilities",
    "email_report_grade_assessment", "email_report_grade_validation_plan", "email_validation_matrix",
    "evtx_commercial_readiness_profile", "evtx_native_capabilities", "evtx_recovery_report_citation_manifest",
    "evtx_report_citation_manifest", "evtx_report_grade_assessment", "evtx_validation_matrix",
    "execution_analyst_review_profile", "execution_native_capabilities", "execution_report_grade_assessment",
    "execution_validation_matrix", "extended_messenger_parser_manifest", "extended_messenger_report_grade_validation_plan",
    "forensic_review", "gallery_review_mode", "google_takeout_report_grade_validation_plan",
    "icloud_export_report_grade_validation_plan", "image_gallery_manifest", "ios_backup_deep_parser_manifest",
    "ios_backup_parser_manifest", "ios_backup_report_grade_validation_plan", "ios_keychain_deep_inventory_manifest",
    "ios_keychain_report_grade_validation_plan", "jumplist_analyst_review_profile", "jumplist_destlist_depth_manifest",
    "korean_ocr_translation_report_grade_validation_plan", "lnk_analyst_review_profile", "lnk_metadata_depth_manifest",
    "lnk_target_context_citation_profile", "m365_export_report_grade_validation_plan", "media_native_capabilities",
    "media_report_grade_assessment", "media_trusted_diffs", "messenger_schema_compatibility_matrix",
    "mft_full_parser_profile", "mft_parser_depth_manifest", "mobile_actor_citation_manifest",
    "mobile_actor_report_grade_validation_plan", "mobile_actor_review_profile", "mobile_analyst_review_profile",
    "mobile_backup_schema_compatibility_matrix", "mobile_correlation_citation_manifest",
    "mobile_correlation_commercial_uplift_evidence", "mobile_correlation_report_grade_assessment",
    "mobile_native_capabilities", "mobile_report_grade_assessment", "mobile_schema_compatibility_matrix",
    "mobile_schema_compatibility_profile", "mobile_schema_report_grade_validation_plan", "mobile_schema_version_manifest",
    "mobile_timeline_report_grade_validation_plan", "mobile_validation_matrix", "mobile_vendor_export_validation_plan",
    "mobile_vendor_import_manifest", "mobile_vendor_schema_compatibility_matrix", "mobile_vendor_schema_mapper_manifest",
    "native_capabilities", "ntfs_analyst_review_profile", "ntfs_native_capabilities",
    "ntfs_native_depth_readiness_profile", "ntfs_report_citation_manifest", "ntfs_report_grade_assessment",
    "ntfs_validation_matrix", "ocr_queue_assessment", "os_account_native_capabilities",
    "os_account_report_grade_assessment", "os_account_validation_matrix", "prefetch_analyst_review_profile",
    "prefetch_execution_depth_manifest", "prefetch_native_capabilities", "prefetch_report_grade_assessment",
    "prefetch_validation_matrix", "recent_native_capabilities", "recent_report_grade_assessment",
    "recent_validation_matrix", "registry_analyst_review_profile", "registry_native_capabilities",
    "registry_native_depth_readiness_profile", "registry_recovery_reportability_decision",
    "registry_recovery_validation_profile", "registry_report_citation_manifest", "registry_report_grade_assessment",
    "registry_validation_matrix", "report_grade_assessment", "sam_security_context_manifest",
    "sam_security_system_deep_parser_profile", "sam_security_system_row_manifest",
    "sam_security_system_validation_profile", "search_index_native_capabilities", "search_index_report_grade_assessment",
    "search_index_validation_matrix", "secret_handling_commercial_uplift_evidence", "secret_handling_forensic_review",
    "shimcache_execution_caveat_profile", "shimcache_report_citation_manifest", "shimcache_row_manifest",
    "signal_parser_manifest", "signal_report_grade_validation_plan", "srum_ese_validation_profile",
    "srum_report_citation_manifest", "superfetch_native_capabilities", "system_analyst_review_profile",
    "system_deep_parser_manifest", "system_native_capabilities", "system_report_grade_assessment",
    "system_source_citation_profile", "system_validation_matrix", "telegram_parser_manifest",
    "telegram_report_grade_validation_plan", "usn_journal_replay_profile", "usn_timeline_depth_manifest",
    "webshell_report_citation_package", "whatsapp_parser_manifest", "whatsapp_report_grade_validation_plan",
    "windows_edb_report_citation_manifest", "windows_edb_trusted_diff_contract", "windows_search_analyst_review_profile",
    "windows_search_capabilities",
})
"""Blocks under ``details``; only a mapping, or a list of mappings, of such a name is one."""
STATEMENT_BLOCKS = frozenset({
    "browser_validation_checks", "destlist_validation_checks", "evtx_validation_checks", "prefetch_validation_checks",
    "record_projection", "secret_handling_validation_checks", "transcript_validation_checks", "validation_checks",
})
"""Statements about the row that rows keep; some of them say whether a retired block was written."""
RETIRED_VALUES = frozenset({
    "ai_service_export_parser_manifest_hash", "ai_transcript_candidate_manifest_hash",
    "ai_transcript_schema_validation_manifest_hash", "amcache_row_manifest_hash", "android_apk_deep_analysis_manifest_hash",
    "android_apk_report_grade_validation_plan_hash", "android_app_data_deep_parser_manifest_hash",
    "android_app_data_report_grade_validation_plan_hash", "android_parser_manifest_hash",
    "bam_dam_report_citation_manifest_hash", "bam_dam_row_manifest_hash", "browser_history_download_citation_manifest_hash",
    "browser_secret_authority_manifest_hash", "browser_secret_report_grade_validation_plan_hash",
    "browser_storage_citation_manifest_hash", "browser_storage_depth_manifest_hash", "browser_timeline_depth_manifest_hash",
    "chat_app_gap_ids", "commercial_gap_ids", "commercial_grade_blockers", "commercial_grade_ready",
    "commercial_readiness_blockers", "email_report_grade_validation_plan_hash",
    "evtx_recovery_report_citation_manifest_hash", "evtx_report_citation_manifest_hash", "evtx_report_grade_status",
    "evtx_validation_required", "extended_messenger_parser_manifest_hash",
    "extended_messenger_report_grade_validation_plan_hash", "google_takeout_report_grade_validation_plan_hash",
    "icloud_export_report_grade_validation_plan_hash", "image_gallery_manifest_hash",
    "ios_backup_deep_parser_manifest_hash", "ios_backup_parser_manifest_hash",
    "ios_backup_report_grade_validation_plan_hash", "ios_keychain_deep_inventory_manifest_hash",
    "ios_keychain_report_grade_validation_plan_hash", "jumplist_destlist_depth_manifest_hash",
    "korean_ocr_translation_report_grade_validation_plan_hash", "lnk_metadata_depth_manifest_hash",
    "lnk_target_context_citation_profile_hash", "m365_export_report_grade_validation_plan_hash",
    "messenger_schema_compatibility_matrix_hash", "mft_parser_depth_manifest_hash", "mobile_actor_citation_manifest_hash",
    "mobile_actor_report_grade_validation_plan_hash", "mobile_backup_schema_compatibility_matrix_hash",
    "mobile_correlation_citation_manifest_hash", "mobile_schema_compatibility_matrix_hash",
    "mobile_schema_report_grade_validation_plan_hash", "mobile_schema_version_manifest_hash",
    "mobile_timeline_report_grade_validation_plan_hash", "mobile_vendor_export_validation_plan_hash",
    "mobile_vendor_import_manifest_hash", "mobile_vendor_schema_compatibility_matrix_hash",
    "mobile_vendor_schema_mapper_manifest_hash", "native_report_grade_blockers", "native_report_grade_status_counts",
    "native_validation_required", "ntfs_report_citation_manifest_hash", "prefetch_execution_depth_manifest_hash",
    "registry_report_citation_manifest_hash", "report_grade_blockers", "report_grade_status_counts",
    "sam_security_context_manifest_hash", "sam_security_system_row_manifest_hash",
    "sam_security_system_validation_profile_hash", "shimcache_report_citation_manifest_hash", "shimcache_row_manifest_hash",
    "signal_parser_manifest_hash", "signal_report_grade_validation_plan_hash", "srum_report_citation_manifest_hash",
    "system_deep_parser_manifest_hash", "system_source_citation_profile_hash", "telegram_parser_manifest_hash",
    "telegram_report_grade_validation_plan_hash", "usn_timeline_depth_manifest_hash", "validation_required",
    "webshell_report_citation_package_hash", "whatsapp_parser_manifest_hash", "whatsapp_report_grade_validation_plan_hash",
    "windows_edb_report_citation_manifest_hash",
})
"""Grades and gap numbers under ``details``, and the hashes over the retired blocks."""
MANIFEST_HASHES = frozenset({
    "ai_transcript_parser_manifest_hash", "cloud_archive_manifest_hash", "cloud_export_import_manifest_hash",
    "email_expansion_citation_manifest_hash", "email_mailbox_parser_manifest_hash",
    "evtx_binxml_grammar_coverage_profile_hash", "google_takeout_parser_manifest_hash",
    "icloud_export_parser_manifest_hash", "kakaotalk_parser_manifest_hash", "kakaotalk_report_grade_validation_plan_hash",
    "m365_export_parser_manifest_hash", "messenger_export_framework_manifest_hash",
})
"""Hashes over blocks that rows keep; each block names its parser version or retired members, so its hash changes with them."""
MOVED_VALUES = frozenset({
    "app_database_candidate_count", "app_database_candidates", "app_domain_count", "archive_entries_truncated",
    "archive_entry_total", "artifact_type_counts", "conversation_limit_reached",
    "available_keys_truncated", "binary_offset_references", "cluster_window_bytes", "container_candidate_limit",
    "container_candidates_truncated", "database_table_count", "email_candidates_found", "execution_caveat",
    "legal_limitations", "line_references", "lnk_field_offsets", "nearby_offsets", "nearby_string_count",
    "string_scan_incomplete_entries", "string_scan_incomplete_entry_count",
    "string_candidates_found", "string_scan_limit_bytes", "subject_candidates_found", "tables_truncated",
})
"""Values that stood inside a retired block and stand under ``details`` now: where the source file holds the row's values,
what an execution row does not show, and which part of the source a limit left out."""
TABLE_LISTS = frozenset({"sqlite_schema_inventory", "table_summaries"})
"""Lists of the tables of an SQLite file, or a block with such a list as ``tables``; an entry may state ``COLUMN_CUTS``."""
COLUMN_CUTS = frozenset({"columns_truncated", "table_column_count"})
"""What an entry of such a list says when it names only the first columns of its table."""
PROGRAM_BLOCKS = frozenset({
    "account_security_context", "ads_review_profile", "amcache_evidence", "amcache_hive_evidence",
    "amcache_row_cluster_evidence", "amcache_schema_version_profile", "android_app_data_profile", "apk_signing_inventory",
    "archive_inventory_profile", "archive_review_profile", "attribute_list_resolution", "bam_dam_evidence",
    "browser_storage_inventory", "cloud_archive_manifest", "cloud_export_import_manifest",
    "cloud_provider_strategy_profile", "cloud_sync_row_review_profile", "collaboration_message_review_profile",
    "conversation_candidates", "cursor_window_profile", "desktop_ai_conversation_review_profile", "destinations",
    "destlist_entry_candidates", "destlist_unlinked_entry_candidates", "edb_analysis_method", "edb_inventory",
    "email_attachment_locator", "email_attachment_locator_profile", "email_expansion_citation_manifest",
    "email_mailbox_parser_manifest", "eventlog_record_locator_profile", "evtx_binxml_grammar_coverage_profile",
    "evtx_message_rendering_profile", "evtx_native_parse_profile", "evtx_record_provenance",
    "evtx_recovery_validation_profile", "execution_correlation_profile", "exif_gps_profile", "exif_map_review_profile",
    "extended_messenger_database_review_profile", "extended_messenger_message_review_profile", "gallery_review_mode",
    "gmailThreadProfile", "gmail_thread_profile", "google_takeout_parser_manifest", "google_takeout_review_profile",
    "groups", "health_review_profile", "icloud_export_parser_manifest", "icloud_export_review_profile",
    "iis_site_correlation", "index_read", "ios_backup_file_profile", "ios_keychain_scope_profile", "jumplist_evidence",
    "kakaotalk_compatibility_assessment", "kakaotalk_message_review_profile", "kakaotalk_parser_manifest",
    "kakaotalk_report_grade_validation_plan", "key_recovery_candidates", "korean_ocr_translation_workflow",
    "local_llm_review_profile", "m365_export_parser_manifest", "m365_export_review_profile",
    "m365_file_permission_review_profile", "m365_file_state_review_profile", "map_review_profile",
    "mapi_container_review_profile", "media_authenticity_profile", "messenger_export_framework_manifest",
    "mft_attribute_list_profile", "mft_bounded_parent_path", "mft_data_run_summary", "mft_path_reconstruction_profile",
    "mobile_timeline_correlation_profile", "native_header", "native_walk", "ntfs_record_locator_profile", "ocr_plan",
    "ocr_queue_assessment", "prefetch_section_bounds_profile", "record_header_samples", "record_samples", "recovery",
    "registry_recovery_evidence", "registry_recovery_identity_profile", "registry_transaction_log_evidence",
    "registry_transaction_replay_profile", "registry_user_activity_profile", "scan_metadata", "screen_time_review_profile",
    "shimcache_evidence", "shimcache_layout_profile", "signal_database_review_profile", "signal_message_review_profile",
    "source_viewer_locator", "srum_database_evidence", "srum_pivot_evidence", "srum_row_evidence", "srum_usage_evidence",
    "steganography_suspicion_profile", "sticky_note_review_profile", "storage_inventory",
    "teams_attachment_review_profile", "teams_message_review_profile", "teams_reaction_review_profile",
    "telegram_database_review_profile", "telegram_message_review_profile", "timestamp_stomping_analysis",
    "translation_plan", "usn_bounded_mft_path", "usn_cursor_pagination_profile", "usn_replay_inventory_profile",
    "usn_replay_transition_profile", "value_recovery_candidates", "web_recovery_profile", "webcache_decode",
    "webshell_log_correlation", "webshell_semantic_profile", "webshell_timeline_correlation",
    "whatsapp_database_review_profile", "whatsapp_message_review_profile",
})
"""Blocks (or lists of blocks) of the program's own layout that hold evidence values and, beside them, ``RETIRED_MEMBERS``."""
EVIDENCE_HOLDERS = frozenset({"attachments", "raw"})
"""Members with the keys of the evidence; only a program block right below one of them is looked into."""
HOLDER_HASHES = frozenset({"locator_sha256"})
"""Hashes over such a program block that stand beside it: a mail attachment repeats the hash of its locator."""
VALUE_NAME_MAPS = frozenset({"secret_value_metadata"})
"""Mappings from a registry value name of the evidence to a program block."""
RETIRED_MEMBERS = frozenset({
    "account_metadata_report_grade", "analyst_caveat", "analyst_note", "analyst_warning", "analyst_wording",
    "attachment_locator_profile", "batch_id", "blocker", "blockers", "citation_hash", "citation_manifest", "columns_truncated",
    "commercial_batch_id", "commercial_blocker", "commercial_blockers", "commercial_claim_allowed",
    "commercial_diff_required_fields", "commercial_gap_id", "commercial_gap_ids", "commercial_grade",
    "commercial_grade_blockers", "commercial_grade_ready", "commercial_position", "commercial_validation_required",
    "cursor_window_hash", "destlist_entry_citation_hash", "destlist_report_grade", "deterministic_resume_contract",
    "execution_artifact_validation_profile", "format_family", "gap_id", "import_manifest_ref", "item_number",
    "known_answer_corpus_requirement", "large_data_controls", "locator_sha256", "mailbox_review", "manifest_sha256",
    "message_review", "native_binary_layout_decode_available", "normalized_activity_schema", "normalized_row_contract",
    "parser_tracks", "parser_version", "product_review", "profile_hash", "profile_sha256", "provider_review",
    "provider_strategy", "qc_prep_contract", "qc_prep_contracts", "qc_prep_item", "qc_prep_item_goal",
    "qc_prep_item_number", "qc_prep_item_numbers", "readiness_item_number", "ready_for_court_report",
    "remaining_before_internal_replay", "replay_required_for_report_grade", "replay_validation_profile_hash",
    "report_blockers", "report_citation_manifest_hash", "report_citation_requirements", "report_grade",
    "report_grade_ready", "report_grade_status", "reportability_decision", "reportability_note",
    "reportable_without_secondary_validation", "reporting_status", "required_before_report", "required_independent_checks",
    "review_workflow", "row_citation_hash", "schema_decode_available", "section_profile_hash",
    "source_context_profile_hash", "support_tier", "table_column_count", "target_artifacts", "trusted_diff_required",
    "trusted_diff_required_fields", "usn_state_replay_validation_profile", "validation", "validation_checks",
    "validation_matrix_ids", "validation_required", "validation_status", "why_new", "window_hash", "workload_review",
})
"""Grades, work-item numbers, parser versions and hashes over program blocks, at any depth of ``PROGRAM_BLOCKS``."""
RETIRED_INDICATOR_VALUES = frozenset({
    "commercial_gap_ids", "indicator_row_hash", "ioc_scanner_row_hash", "ioc_ti_indicator_manifest", "ioc_ti_indicator_manifest_hash",
    "ready_for_court_report",
})
"""Members of a row of ``rapidtriage-indicators.json``, which has no ``details``."""
RETIRED_ENRICHMENT_VALUES = frozenset({"commercial_gap_ids", "feed_row_hash"})
"""Members of ``ti_enrichment`` in such a row."""

_VALUES = RETIRED_VALUES | MANIFEST_HASHES | MOVED_VALUES | {"parser_version"}
_BLOCKS = RETIRED_BLOCKS | STATEMENT_BLOCKS
_TOUCHED = _VALUES | _BLOCKS | PROGRAM_BLOCKS | EVIDENCE_HOLDERS | VALUE_NAME_MAPS | TABLE_LISTS
# WHY: a native EVTX row holds its EventData names directly under ``details`` as well as in these members.
_EVENT_PAYLOADS = ("data", "event_data")


def is_block(value: object) -> bool:
    """Whether ``value`` has the form of a program block: a mapping, or a list of mappings."""
    return isinstance(value, Mapping) or (isinstance(value, (list, tuple)) and all(isinstance(item, Mapping) for item in value))


def without_retired_details(details: Mapping[str, object]) -> Mapping[str, object]:
    """``details`` without what only the program says about the row; the same object when it has none."""
    if _TOUCHED.isdisjoint(details):
        return details
    kept: dict[str, object] = {}
    for name, value in details.items():
        if name in _BLOCKS and is_block(value):
            continue
        # WHY: provenance: raw_preview of a row with ``raw`` is the JSON text of ``raw``, cut after 2000 characters.
        if name == "raw_preview" and isinstance(details.get("raw"), Mapping):
            continue
        if name in _VALUES and not isinstance(value, Mapping) and not _is_event_value(details, name, value):
            continue
        if name in PROGRAM_BLOCKS:
            value = _without_members(value)
        elif name in EVIDENCE_HOLDERS:
            value = _without_members_of_blocks(value)
        elif name in TABLE_LISTS:
            value = _without_column_cuts(value)
        elif name in VALUE_NAME_MAPS and isinstance(value, Mapping):
            value = {value_name: _without_members(item) for value_name, item in value.items()}
        kept[name] = value
    return kept


def without_retired_indicator_values(row: Mapping[str, object]) -> Mapping[str, object]:
    """A row of the indicator output (no ``details``) without what only the program says about it."""
    if RETIRED_INDICATOR_VALUES.isdisjoint(row) and "ti_enrichment" not in row:
        return row
    kept = {name: value for name, value in row.items() if name not in RETIRED_INDICATOR_VALUES}
    enrichment = kept.get("ti_enrichment")
    if isinstance(enrichment, Mapping):
        kept["ti_enrichment"] = {name: value for name, value in enrichment.items() if name not in RETIRED_ENRICHMENT_VALUES}
    return kept


def _is_event_value(details: Mapping[str, object], name: str, value: object) -> bool:
    payloads = (details.get(key) for key in _EVENT_PAYLOADS)
    return any(isinstance(payload, Mapping) and name in payload and payload[name] == value for payload in payloads)


def _without_members(value: object) -> object:
    if isinstance(value, Mapping):
        return {name: _without_members(item) for name, item in value.items() if name not in RETIRED_MEMBERS}
    if isinstance(value, (list, tuple)):
        return [_without_members(item) for item in value]
    return value


def _without_column_cuts(value: object) -> object:
    if isinstance(value, Mapping):
        return {**value, "tables": _without_column_cuts(value["tables"])} if "tables" in value else value
    if isinstance(value, (list, tuple)):
        return [
            {name: item for name, item in table.items() if name not in COLUMN_CUTS} if isinstance(table, Mapping) else table
            for table in value
        ]
    return value


def _without_members_of_blocks(value: object) -> object:
    if isinstance(value, Mapping):
        return {
            name: _without_members(item) if name in PROGRAM_BLOCKS else item
            for name, item in value.items()
            if name not in HOLDER_HASHES
        }
    if isinstance(value, (list, tuple)):
        return [_without_members_of_blocks(item) for item in value]
    return value
