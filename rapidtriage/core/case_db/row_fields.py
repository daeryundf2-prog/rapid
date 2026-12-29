"""Which fields of an artifact row the program writes about the row, and which name the evidence record it was read from.

``row_links`` compares two readings of one record. Every field counts as recorded evidence unless its exact name stands
here, so an unknown field can only keep a mark back, never move it. A name that one collector fills from the evidence
(``status``, ``profile``, ``sequence``, ``mru_position``) does not belong in the first three lists.
"""

from __future__ import annotations

DERIVED_VALUES = frozenset({
    "actor_citation_manifest_hash", "actor_citation_manifest_sha256", "ai_service_export_parser_manifest_hash",
    "ai_transcript_candidate_manifest_hash", "ai_transcript_schema_validation_manifest_hash", "amcache_row_manifest_hash",
    "android_apk_deep_analysis_manifest_hash", "android_apk_report_grade_validation_plan_hash",
    "android_app_data_deep_parser_manifest_hash", "android_app_data_report_grade_validation_plan_hash",
    "android_parser_manifest_hash", "attribute_list_resolution_profile_hash", "authority_manifest_sha256",
    "bam_dam_report_citation_manifest_hash", "bam_dam_row_manifest_hash", "browser_history_download_citation_manifest_hash",
    "browser_secret_authority_manifest_hash", "browser_secret_report_grade_validation_plan_hash",
    "browser_storage_citation_manifest_hash", "browser_storage_depth_manifest_hash", "browser_timeline_depth_manifest_hash",
    "cache_order", "candidate_manifest_hash", "citation_hash", "citation_manifest_hash", "citation_manifest_sha256",
    "citation_refs", "cloud_archive_manifest_hash", "cloud_export_import_manifest_hash", "cloud_export_import_manifest_sha256",
    "commercial_blockers", "commercial_claim_allowed", "commercial_gap_ids", "commercial_grade_blockers",
    "commercial_grade_ready", "commercial_parser_validated", "context_manifest_hash", "coverage_status",
    "deep_parser_manifest_sha256", "destlist_entry_citation_hash", "email_attachment_locator_profile_hash",
    "email_expansion_citation_manifest_hash", "email_mailbox_parser_manifest_hash", "email_report_grade_validation_plan_hash",
    "evidence_manifest_hash", "expected_source_pivots", "evtx_binxml_grammar_coverage_profile_hash", "evtx_recovery_report_citation_manifest_hash",
    "evtx_report_citation_manifest_hash", "export_review_profile_hash", "export_review_profile_sha256",
    "google_takeout_parser_manifest_hash", "google_takeout_parser_manifest_sha256", "google_takeout_report_grade_validation_plan_hash",
    "google_takeout_report_grade_validation_plan_sha256", "icloud_export_report_grade_validation_plan_hash",
    "icloud_export_report_grade_validation_plan_sha256", "icloud_export_parser_manifest_hash", "icloud_export_parser_manifest_sha256", "image_gallery_manifest_hash",
    "image_gallery_row_hash", "image_row_hash", "indx_parser_version", "ios_backup_deep_parser_manifest_hash", "ios_backup_parser_manifest_hash",
    "ios_backup_report_grade_validation_plan_hash", "ios_keychain_deep_inventory_manifest_hash",
    "ios_keychain_report_grade_validation_plan_hash", "jumplist_destlist_depth_manifest_hash",
    "korean_ocr_translation_report_grade_validation_plan_hash", "lnk_metadata_depth_manifest_hash",
    "lnk_target_context_citation_profile_hash", "locator_sha256", "m365_export_parser_manifest_hash", "m365_export_parser_manifest_sha256",
    "m365_export_report_grade_validation_plan_hash", "m365_export_report_grade_validation_plan_sha256",
    "mailbox_parser_manifest_sha256", "manifest_hash", "manifest_hashes", "manifest_sha256", "mapper_manifest_sha256", "messenger_export_framework_manifest_hash",
    "mft_parser_depth_manifest_hash", "mobile_schema_compatibility_matrix_hash",
    "mobile_vendor_schema_compatibility_matrix_hash", "mobile_actor_citation_manifest_hash", "mobile_actor_report_grade_validation_plan_hash",
    "mobile_correlation_citation_manifest_hash", "mobile_schema_report_grade_validation_plan_hash",
    "mobile_schema_version_manifest_hash", "mobile_timeline_report_grade_validation_plan_hash",
    "mobile_vendor_export_validation_plan_hash", "mobile_vendor_import_manifest_hash",
    "mobile_vendor_schema_mapper_manifest_hash", "native_depth_profile_hash", "next_record_cursor", "normalized_key_count",
    "ntfs_report_citation_manifest_hash", "parse_status", "parser_confidence", "parser_manifest_sha256", "parser_version",
    "prefetch_execution_depth_manifest_hash", "profile_hash", "profile_sha256", "profile_version",
    "registry_report_citation_manifest_hash", "replay_validation_profile_hash", "report_citation_manifest_hash",
    "report_grade_ready", "report_grade_status", "report_guidance", "reporting_guidance", "review_manifest_hash", "risk_flags",
    "row_citation_hash", "row_citation_manifest_hash", "row_hash_manifest_sha256", "row_manifest_hash",
    "sam_security_context_manifest_hash", "sam_security_system_row_manifest_hash",
    "sam_security_system_validation_profile_hash", "schema_compatibility_profile_sha256", "schema_validation_manifest_hash",
    "schema_version_manifest_hash", "schema_version_manifest_sha256", "section_bounds_profile_hash", "section_profile_hash",
    "security_context_manifest_hash", "shimcache_report_citation_manifest_hash", "shimcache_row_manifest_hash",
    "source_citation_profile_hash", "source_context_profile_hash", "source_index", "source_refs", "source_scope_blockers",
    "srum_report_citation_manifest_hash", "storage_citation_manifest_hash", "system_deep_parser_manifest_hash",
    "system_source_citation_profile_hash", "target_context_citation_profile_hash", "thread_profile_hash",
    "timeline_profile_sha256", "transaction_replay_validation_hash", "triage_recommendation",
    "usn_timeline_depth_manifest_hash", "validation_guidance", "validation_plan_sha256", "validation_status",
    "vendor_schema_mapper_manifest_hash", "webshell_report_citation_package_hash", "windows_edb_report_citation_manifest_hash",
})
"""Versions, counters, judgements and advice of the program, and hashes over its own manifests, profiles and plans."""
DERIVED_BLOCKS = frozenset({
    "actor_citation_manifest", "actor_validation_plan", "ai_service_export_parser_manifest", "ai_transcript_candidate_manifest",
    "ai_transcript_schema_validation_manifest",
    "amcache_report_citation_manifest", "amcache_row_manifest", "android_apk_deep_analysis_manifest",
    "android_apk_report_grade_validation_plan", "android_app_data_deep_parser_manifest",
    "android_app_data_report_grade_validation_plan", "android_report_grade_assessment", "android_validation_matrix",
    "authority_manifest", "bam_dam_report_citation_manifest", "bam_dam_row_manifest", "blocked_native_decode_gates",
    "browser_history_download_citation_manifest", "browser_report_grade_assessment", "browser_secret_authority_manifest",
    "browser_secret_report_grade_validation_plan", "browser_storage_citation_manifest", "browser_storage_depth_manifest",
    "browser_timeline_depth_manifest", "browser_validation_matrix", "candidate_manifest", "chat_app_commercial_uplift_evidence",
    "chat_app_issue_matrix", "chat_app_report_grade_assessment", "citation_manifest", "cloud_issue_matrix",
    "cloud_report_grade_assessment", "cloud_validation_matrix", "commercial_blocker_analysis", "commercial_uplift_evidence",
    "core_accuracy_gates", "deep_inventory_manifest", "deep_parser_manifest", "email_expansion_citation_manifest",
    "email_issue_matrix", "email_mailbox_parser_manifest", "email_report_grade_assessment",
    "email_report_grade_validation_plan", "email_validation_matrix", "evtx_recovery_report_citation_manifest",
    "evtx_report_citation_manifest", "evtx_report_grade_assessment", "evtx_validation_matrix",
    "execution_report_grade_assessment", "execution_validation_matrix", "file_times", "functional_priority_profile",
    "functional_priority_profiles", "google_takeout_report_grade_validation_plan",
    "icloud_export_report_grade_validation_plan", "image_gallery_manifest", "ios_backup_deep_parser_manifest",
    "ios_backup_report_grade_validation_plan", "ios_keychain_deep_inventory_manifest",
    "ios_keychain_report_grade_validation_plan", "issue_matrix", "jumplist_destlist_depth_manifest",
    "korean_ocr_translation_report_grade_validation_plan", "lnk_metadata_depth_manifest", "lnk_target_context_citation_profile",
    "m365_export_report_grade_validation_plan", "mapper_manifest", "media_report_grade_assessment", "mft_parser_depth_manifest", "mobile_actor_citation_manifest",
    "mobile_actor_report_grade_validation_plan", "mobile_correlation_citation_manifest",
    "mobile_correlation_commercial_uplift_evidence", "mobile_correlation_report_grade_assessment",
    "mobile_report_grade_assessment", "mobile_schema_compatibility_matrix", "mobile_schema_report_grade_validation_plan", "mobile_schema_version_manifest",
    "mobile_timeline_report_grade_validation_plan", "mobile_validation_matrix", "mobile_vendor_export_validation_plan",
    "mobile_vendor_schema_compatibility_matrix", "mobile_vendor_schema_mapper_manifest", "ntfs_report_citation_manifest", "ntfs_report_grade_assessment",
    "ntfs_validation_matrix", "os_account_report_grade_assessment", "os_account_validation_matrix", "parser_manifest",
    "prefetch_decode_coverage", "prefetch_execution_depth_manifest", "prefetch_report_grade_assessment",
    "prefetch_section_bounds_profile", "prefetch_validation_matrix", "recent_report_grade_assessment",
    "recent_validation_matrix", "recovery_reportability_decision", "registry_recovery_reportability_decision",
    "registry_report_citation_manifest", "registry_report_grade_assessment", "registry_validation_matrix",
    "replay_validation_profile", "report_grade_assessment", "reportability", "reportability_decision",
    "sam_security_context_manifest", "sam_security_system_row_manifest", "schema_validation_plan", "schema_version_manifest",
    "search_index_report_grade_assessment", "search_index_validation_matrix", "secret_handling_commercial_uplift_evidence",
    "section_bounds_profile", "shimcache_report_citation_manifest", "shimcache_row_manifest", "signature_scan_summary",
    "source_citation_profile", "sqlite_snapshot_provenance", "srum_report_citation_manifest", "storage_citation_manifest", "system_deep_parser_manifest",
    "system_report_grade_assessment", "system_source_citation_profile", "system_validation_matrix",
    "target_context_citation_profile", "timeline_validation_plan", "triage_text_limits", "usn_state_replay_validation_profile",
    "usn_timeline_depth_manifest", "validation_matrix", "validation_plan",
    "webshell_report_citation_package", "windows_edb_report_citation_manifest",
})
"""Statements of the program about a row or the copy it read; only a mapping, or a list of mappings, of such a name is one."""
FILE_ROW_TYPES = frozenset({
    "eventlog-file", "eventlog-summary", "icon-cache-file", "jumplist-automatic", "jumplist-custom", "kakaotalk-macos-summary", "prefetch-file", "recent-shortcut",
    "registry-hive", "registry-summary", "shell-shortcut", "shellbag-hive-summary",
    "thumbnail-cache-file", "web-server-log",
})
"""Artifact types with one row for the whole evidence file or folder of their ``path``."""
DERIVED_LABELS = frozenset({
    "activity_label", "category_label", "client_label", "direction_label", "layout_label", "mismatch_class_label",
    "mru_kind_label", "name_type_label", "operation_label", "reader_label", "record_type_label", "service_type_label",
    "share_kind_label", "source_kind_label", "start_label", "status_label", "store_kind_label",
})
"""Display text of the value that stands beside it under the same name without ``_label``."""
RECORD_NAMES = frozenset({
    "attachment_name", "command", "command_line", "contact_name", "conversation_title", "cookie_file_name", "cookie_name",
    "decoded_name", "destlist_path", "device_instance_id", "display_name", "dll_name", "entry_name", "executable_path",
    "file_name", "file_path", "full_path", "group_name", "host_relative_path", "icon_url", "image_path", "item_name",
    "item_path", "item_url", "link_target", "lnk_name", "local_base_path", "mount_name", "name", "normalized_path",
    "original_path", "page_url", "primary_path", "program_key", "program_name", "raw_value_name", "recovered_path",
    "referenced_path", "relative_path", "relative_repository_path", "serial_number", "service_name", "share_path", "shell_path",
    "sid", "ssid", "storage_key", "stream_name", "subject", "target", "target_path", "task_name", "task_uri", "title", "uri",
    "url", "usb_instance_id", "value_name",
})
"""The name of the record itself; the key, store or file that holds many records is not one."""
RECORD_NUMBERS = frozenset({
    "candidate_cell_offset", "cell_offset", "destlist_entry_number", "destlist_entry_offset", "entry_id", "entry_offset",
    "evtx_record_offset", "index_item_id", "item_id", "message_id", "node_id", "record_cursor", "record_id", "record_number",
    "record_offset", "recycle_id", "report_id", "rowid", "source_row_id", "source_rowid", "usn", "value_cell_offset",
})
"""The number or place the evidence file gives the record; row numbers the program counts are not here."""
