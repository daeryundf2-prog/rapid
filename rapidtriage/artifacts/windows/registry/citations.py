"""Source-viewer locators of registry rows."""

from __future__ import annotations

from collections.abc import Mapping

from .transaction_logs import registry_transaction_replay_profile


def registry_record_source_viewer_locator(
    *,
    source_path: str,
    source_hashes: Mapping[str, str],
    hive_name: str,
    hive_hint: str,
    key_path: str,
    value_name: str = "",
    cell_offset: object = 0,
    cell_relative_offset: object = 0,
    hbin_offset: object = 0,
    allocation_status: object = "",
    transaction_log_evidence: Mapping[str, object] | None = None,
    deleted_or_recovered: bool = False,
) -> dict[str, object]:
    transaction_profile = registry_transaction_replay_profile(transaction_log_evidence or {})
    cell_offset_int = int(cell_offset or 0)
    validation_warnings = [
        "validate registry locator with RECmd/Registry Explorer diff before report use",
        "LOG1/LOG2 transaction replay status must be reviewed before final interpretation",
    ]
    if deleted_or_recovered or str(allocation_status) == "free-or-deleted-candidate":
        validation_warnings.append("deleted/free cell candidates require allocator and known-answer validation")
    return {
        "profile_version": "registry-record-source-viewer-locator-v1",
        "viewer": "registry-record",
        "source_path": source_path,
        "source_sha256": str(source_hashes.get("sha256") or ""),
        "hive_name": hive_name,
        "hive_hint": hive_hint,
        "key_path": key_path,
        "value_name": value_name,
        "cell_offset": cell_offset_int,
        "cell_offset_hex": f"0x{cell_offset_int:x}" if cell_offset_int else "",
        "cell_relative_offset": int(cell_relative_offset or 0),
        "hbin_offset": int(hbin_offset or 0),
        "allocation_status": str(allocation_status or ""),
        "deleted_or_recovered_candidate": deleted_or_recovered or str(allocation_status) == "free-or-deleted-candidate",
        "source_hash_available": bool(source_hashes.get("sha256")),
        "transaction_replay_status": transaction_profile.get("transaction_log_status", "not-present"),
        "transaction_replay_applied": bool(transaction_profile.get("transaction_log_replay_applied")),
        "validation_warning": " | ".join(validation_warnings),
    }
