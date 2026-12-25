"""Which fields of an artifact row the program writes about the row, and which name the evidence record it was read from.

``row_links`` compares two readings of one record. Every field counts as recorded evidence unless its exact name stands
here, so an unknown field can only keep a mark back, never move it. A name that one collector fills from the evidence
(``status``, ``profile``, ``sequence``, ``mru_position``) does not belong in the first three lists.
"""

from __future__ import annotations

from ..retired_details import (
    MANIFEST_HASHES,
    RETIRED_BLOCKS,
    RETIRED_VALUES,
    STATEMENT_BLOCKS,
)

DERIVED_VALUES = RETIRED_VALUES | MANIFEST_HASHES | frozenset({
    "actor_citation_manifest_hash", "actor_citation_manifest_sha256", "attribute_list_resolution_profile_hash",
    "authority_manifest_sha256", "cache_order", "candidate_manifest_hash", "citation_hash", "citation_manifest_hash",
    "citation_manifest_sha256", "citation_refs", "cloud_export_import_manifest_sha256", "commercial_blockers",
    "commercial_claim_allowed", "commercial_parser_validated", "context_manifest_hash", "coverage_status",
    "deep_parser_manifest_sha256", "destlist_entry_citation_hash", "email_attachment_locator_profile_hash",
    "evidence_manifest_hash", "export_review_profile_hash", "export_review_profile_sha256",
    "google_takeout_parser_manifest_sha256", "icloud_export_parser_manifest_sha256", "image_gallery_row_hash",
    "image_row_hash", "locator_sha256", "m365_export_parser_manifest_sha256", "mailbox_parser_manifest_sha256",
    "manifest_hash", "mapper_manifest_sha256", "native_depth_profile_hash", "next_record_cursor", "parse_status",
    "parser_confidence", "parser_manifest_sha256", "parser_version", "profile_hash", "profile_sha256", "profile_version",
    "replay_validation_profile_hash", "report_citation_manifest_hash", "report_grade_ready", "report_grade_status",
    "report_guidance", "reporting_guidance", "review_manifest_hash", "risk_flags", "row_citation_hash",
    "row_citation_manifest_hash", "row_hash_manifest_sha256", "row_manifest_hash", "schema_compatibility_profile_sha256",
    "schema_validation_manifest_hash", "schema_version_manifest_hash", "schema_version_manifest_sha256",
    "section_bounds_profile_hash", "section_profile_hash", "security_context_manifest_hash", "source_citation_profile_hash",
    "source_context_profile_hash", "source_index", "source_refs", "storage_citation_manifest_hash",
    "target_context_citation_profile_hash", "thread_profile_hash", "timeline_profile_sha256",
    "transaction_replay_validation_hash", "triage_recommendation", "validation_guidance", "validation_plan_sha256",
    "validation_status", "vendor_schema_mapper_manifest_hash",
})
"""Versions, counters, judgements and advice of the program, and hashes over its own manifests, profiles and plans."""
DERIVED_BLOCKS = RETIRED_BLOCKS | STATEMENT_BLOCKS | frozenset({
    "actor_citation_manifest", "actor_validation_plan", "authority_manifest", "blocked_native_decode_gates",
    "candidate_manifest", "chat_app_issue_matrix", "citation_manifest", "commercial_blocker_analysis",
    "deep_inventory_manifest", "deep_parser_manifest", "email_expansion_citation_manifest", "email_mailbox_parser_manifest",
    "functional_priority_profile", "functional_priority_profiles", "issue_matrix", "mapper_manifest", "parser_manifest",
    "prefetch_decode_coverage", "prefetch_section_bounds_profile", "recovery_reportability_decision",
    "replay_validation_profile", "reportability", "reportability_decision", "schema_validation_plan",
    "schema_version_manifest", "section_bounds_profile", "signature_scan_summary", "source_citation_profile",
    "storage_citation_manifest", "target_context_citation_profile", "timeline_validation_plan", "triage_text_limits",
    "usn_state_replay_validation_profile", "validation_matrix", "validation_plan",
})
"""Statements of the program about a row; only a mapping, or a list of mappings, of such a name is one."""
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
