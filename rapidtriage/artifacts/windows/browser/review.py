"""Checks of what the summary row of one browser profile holds."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .timeline import browser_timeline_integrity_profile


def browser_validation_checks(
    *,
    history_rows: Sequence[Mapping[str, object]],
    download_rows: Sequence[Mapping[str, object]],
    storage_inventory: Sequence[Mapping[str, object]],
    conversation_rows: Sequence[Mapping[str, object]],
    unified_timeline: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    timeline_integrity = browser_timeline_integrity_profile(unified_timeline or [])
    return {
        "history_rows_present": bool(history_rows),
        "download_rows_present": bool(download_rows),
        "typed_url_metadata_present": any("typed_count" in row for row in history_rows),
        "visit_transition_metadata_present": any("transition" in row for row in history_rows),
        "storage_inventory_present": bool(storage_inventory),
        "sensitive_storage_inventory_present": any(row.get("sensitive") for row in storage_inventory),
        "ai_conversation_candidates_present": bool(conversation_rows),
        "unified_timeline_present": bool(unified_timeline),
        "timeline_has_visit_rows": any(row.get("timeline_type") == "visit" for row in (unified_timeline or [])),
        "timeline_has_download_rows": any(row.get("timeline_type") == "download" for row in (unified_timeline or [])),
        "timeline_source_indices_present": all("source_index" in row for row in (unified_timeline or [])),
        "timeline_sorted_descending": timeline_integrity["sorted_descending"],
        "timeline_integrity_profile_present": bool(unified_timeline),
        "storage_review_profile_present": bool(storage_inventory),
        "full_cache_entry_decode": False,
        "cookie_values_decrypted": False,
        "extension_schema_validated": False,
        "sync_state_validated": False,
    }
