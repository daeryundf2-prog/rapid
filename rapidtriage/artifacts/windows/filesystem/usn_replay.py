"""Replay previews of USN renames, deletes and path state inside the bounded scan."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .mft_paths import mft_bounded_path_cache_profile
from .usn_paths import (
    usn_bounded_mft_path_correlation,
    usn_parent_name_path_candidate,
    usn_record_number_from_record,
)
from .usn_records import usn_scan_cursor_window_profile
from .values import count_values


def usn_replay_transition_profile(
    record: Mapping[str, object],
    bounded_mft_path: Mapping[str, object] | None = None,
) -> dict[str, object]:
    reason_flags = set(str(item) for item in record.get("reason_flags") or [])
    bounded_path = bounded_mft_path if isinstance(bounded_mft_path, Mapping) else {}
    transition = "metadata-change"
    if "RENAME_OLD_NAME" in reason_flags:
        transition = "rename-old-name"
    elif "RENAME_NEW_NAME" in reason_flags:
        transition = "rename-new-name"
    elif "FILE_DELETE" in reason_flags:
        transition = "delete"
    elif "FILE_CREATE" in reason_flags:
        transition = "create"
    return {
        "profile_version": "usn-replay-transition-v1",
        "transition_class": transition,
        "replay_order_key": {
            "usn": record.get("usn", 0),
            "timestamp": str(record.get("timestamp") or ""),
            "record_cursor": record.get("record_cursor", record.get("record_offset", 0)),
        },
        "file_reference_number_decoded": dict(record.get("file_reference_number_decoded") or {}),
        "parent_file_reference_number_decoded": dict(record.get("parent_file_reference_number_decoded") or {}),
        "file_name": str(record.get("file_name") or ""),
        "bounded_mft_path": dict(bounded_path),
        "path_candidate": str(bounded_path.get("path_candidate") or ""),
        "path_cache_effect": (
            "remove-current-name-after-delete"
            if transition == "delete"
            else "pending-rename-pair-required"
            if transition.startswith("rename-")
            else "add-or-update-current-name"
            if transition == "create"
            else "no-path-cache-mutation-by-itself"
        ),
        "requires_previous_state": transition in {"delete", "rename-old-name", "rename-new-name"},
        "full_journal_context_required": True,
        "commercial_grade_ready": False,
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-rename-pair-validation-required",
        ],
    }


def usn_replay_inventory_profile(
    records: Sequence[Mapping[str, object]],
    scan_metadata: Mapping[str, object],
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    path_cache = mft_path_cache or {}
    transition_counts = count_values(
        usn_replay_transition_profile(record)["transition_class"] for record in records
    )
    rename_old = sum(1 for record in records if "RENAME_OLD_NAME" in set(record.get("reason_flags") or []))
    rename_new = sum(1 for record in records if "RENAME_NEW_NAME" in set(record.get("reason_flags") or []))
    bounded_replay_preview = usn_bounded_mft_replay_preview(records, path_cache)
    rename_pair_preview = usn_rename_pair_preview(records, path_cache)
    delete_lifecycle_preview = usn_delete_lifecycle_preview(records, path_cache)
    state_replay_preview = usn_bounded_state_replay_preview(records, path_cache)
    path_cache_profile = mft_bounded_path_cache_profile(path_cache)
    path_reliability_profile = usn_path_reliability_profile(
        records=records,
        bounded_replay_preview=bounded_replay_preview,
        path_cache_profile=path_cache_profile,
    )
    state_validation_profile = usn_state_replay_validation_profile(
        state_replay_preview=state_replay_preview,
        trusted_diff=trusted_diff,
        path_reliability_profile=path_reliability_profile,
    )
    timeline_review_candidates = usn_timeline_review_candidates(
        rename_pair_preview=rename_pair_preview,
        delete_lifecycle_preview=delete_lifecycle_preview,
    )
    cursor_window_profile = usn_scan_cursor_window_profile(scan_metadata)
    return {
        "profile_version": "usn-replay-inventory-v1",
        "native_record_count": len(records),
        "transition_counts": transition_counts,
        "rename_old_count": rename_old,
        "rename_new_count": rename_new,
        "rename_pair_balance": "balanced-in-scan" if rename_old == rename_new else "requires-full-journal-context",
        "delete_count": sum(1 for record in records if "FILE_DELETE" in set(record.get("reason_flags") or [])),
        "create_count": sum(1 for record in records if "FILE_CREATE" in set(record.get("reason_flags") or [])),
        "cursor_window": {
            "first_record_offset": scan_metadata.get("first_record_offset"),
            "last_record_offset": scan_metadata.get("last_record_offset"),
            "next_cursor_offset": scan_metadata.get("next_cursor_offset"),
            "resume_start_offset": scan_metadata.get("resume_start_offset"),
            "cursor_window_hash": cursor_window_profile["window_hash"],
            "next_cursor_available": bool(scan_metadata.get("next_cursor_available")),
            "record_limit_reached": bool(scan_metadata.get("record_limit_reached")),
            "partial_record_at_scan_end": bool(scan_metadata.get("partial_record_at_scan_end")),
        },
        "cursor_window_profile": cursor_window_profile,
        "bounded_mft_replay_preview": bounded_replay_preview,
        "mft_bounded_path_cache_profile": path_cache_profile,
        "usn_path_reliability_profile": path_reliability_profile,
        "usn_state_replay_validation_profile": state_validation_profile,
        "rename_pair_preview": rename_pair_preview,
        "delete_lifecycle_preview": delete_lifecycle_preview,
        "bounded_state_replay_preview": state_replay_preview,
        "timeline_review_candidates": timeline_review_candidates,
        "timeline_review_candidate_count": len(timeline_review_candidates),
        "full_frn_path_cache_replay_done": False,
        "commercial_grade_ready": False,
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-large-journal-pagination-proof-required",
        ],
    }


def usn_bounded_state_replay_preview(
    records: Sequence[Mapping[str, object]],
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    state: dict[int, str] = {
        int(record_number): str(entry.get("path") or "")
        for record_number, entry in (mft_path_cache or {}).items()
        if isinstance(record_number, int) and isinstance(entry, Mapping) and entry.get("path")
    }
    pending_renames: dict[int, dict[str, object]] = {}
    transitions: list[dict[str, object]] = []
    sorted_records = sorted(records, key=usn_replay_sort_key)

    for record in sorted_records:
        frn = usn_record_number_from_record(record, "file_reference_number_decoded", "file_reference_number")
        if frn is None:
            continue
        flags = set(str(item) for item in record.get("reason_flags") or [])
        parent_name_path = usn_parent_name_path_candidate(record, mft_path_cache or {})
        event_path = str(parent_name_path.get("path_candidate") or state.get(frn) or "")
        base = {
            "file_reference_number": frn,
            "file_name": str(record.get("file_name") or ""),
            "timestamp": str(record.get("timestamp") or ""),
            "usn": record.get("usn", ""),
            "record_cursor": record.get("record_cursor", record.get("record_offset", "")),
            "reason_flags": list(record.get("reason_flags") or []),
            "reportability": "bounded-usn-state-replay-transition",
            "validation_required": True,
            "blockers": [
                "usn-full-frn-path-cache-required",
                "usn-complete-journal-ordering-required",
                "usn-trusted-state-replay-diff-required",
            ],
        }
        if "FILE_CREATE" in flags:
            previous_path = state.get(frn, "")
            if event_path:
                state[frn] = event_path
            transitions.append(
                {
                    **base,
                    "transition": "create",
                    "previous_path": previous_path,
                    "new_path": event_path,
                    "path_candidate": event_path,
                    "timeline_type": "usn-state-create",
                    "event_label": "USN state create",
                    "state_effect": "set-current-path",
                    "confidence": "high" if event_path else "medium",
                }
            )
        if "RENAME_OLD_NAME" in flags:
            previous_path = event_path or state.get(frn, "")
            pending_renames[frn] = {**base, "old_path": previous_path}
            transitions.append(
                {
                    **base,
                    "transition": "rename-old-name",
                    "previous_path": previous_path,
                    "new_path": "",
                    "path_candidate": previous_path,
                    "timeline_type": "usn-state-rename-old-name",
                    "event_label": "USN state rename old name",
                    "state_effect": "pending-rename-old-name",
                    "confidence": "high" if previous_path else "medium",
                }
            )
        if "RENAME_NEW_NAME" in flags:
            pending = pending_renames.pop(frn, {})
            previous_path = str(pending.get("old_path") or state.get(frn) or "")
            new_path = event_path
            if new_path:
                state[frn] = new_path
            transitions.append(
                {
                    **base,
                    "transition": "rename-new-name",
                    "previous_path": previous_path,
                    "new_path": new_path,
                    "path_candidate": new_path,
                    "timeline_type": "usn-state-rename-new-name",
                    "event_label": "USN state rename new name",
                    "state_effect": "update-current-path",
                    "paired_old_record_cursor": pending.get("record_cursor", ""),
                    "confidence": "high" if previous_path and new_path else "medium",
                }
            )
        if "FILE_DELETE" in flags:
            previous_path = state.get(frn) or event_path
            state.pop(frn, None)
            transitions.append(
                {
                    **base,
                    "transition": "delete",
                    "previous_path": previous_path,
                    "new_path": "",
                    "path_candidate": previous_path,
                    "timeline_type": "usn-state-delete",
                    "event_label": "USN state delete",
                    "state_effect": "remove-current-path",
                    "confidence": "high" if previous_path else "medium",
                }
            )

    return {
        "profile_version": "usn-bounded-state-replay-preview-v1",
        "input_record_count": len(records),
        "sorted_record_count": len(sorted_records),
        "initial_path_state_count": len(mft_path_cache or {}),
        "final_path_state_count": len(state),
        "transition_count": len(transitions),
        "transition_counts": count_values(str(item.get("transition") or "") for item in transitions),
        "pending_rename_count": len(pending_renames),
        "transitions": transitions[:50],
        "sample_limit": 50,
        "complete_journal_replay": False,
        "commercial_grade_ready": False,
        "reportability": "bounded-usn-state-replay-preview",
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-large-journal-pagination-proof-required",
            "usn-trusted-state-replay-diff-required",
        ],
    }


def usn_replay_sort_key(record: Mapping[str, object]) -> tuple[int, int, str]:
    try:
        usn = int(record.get("usn") or 0)
    except (TypeError, ValueError):
        usn = 0
    try:
        cursor = int(record.get("record_cursor", record.get("record_offset", 0)) or 0)
    except (TypeError, ValueError):
        cursor = 0
    return (usn, cursor, str(record.get("file_name") or ""))


def usn_timeline_review_candidates(
    *,
    rename_pair_preview: Mapping[str, object],
    delete_lifecycle_preview: Mapping[str, object],
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for index, pair in enumerate(rename_pair_preview.get("pairs") or []):
        if not isinstance(pair, Mapping):
            continue
        if pair.get("old_timestamp"):
            candidates.append(
                usn_timeline_candidate(
                    event_type="usn-rename-old-name",
                    timestamp=str(pair.get("old_timestamp") or ""),
                    label=f"USN rename old name: {pair.get('old_name') or ''}",
                    source=pair,
                    source_index=index,
                    cursor_key="old_record_cursor",
                    path_key="old_path_candidate",
                    name_key="old_name",
                )
            )
        if pair.get("new_timestamp"):
            candidates.append(
                usn_timeline_candidate(
                    event_type="usn-rename-new-name",
                    timestamp=str(pair.get("new_timestamp") or ""),
                    label=f"USN rename new name: {pair.get('new_name') or ''}",
                    source=pair,
                    source_index=index,
                    cursor_key="new_record_cursor",
                    path_key="new_path_candidate",
                    name_key="new_name",
                )
            )
    for index, item in enumerate(delete_lifecycle_preview.get("candidates") or []):
        if not isinstance(item, Mapping):
            continue
        if item.get("create_timestamp"):
            candidates.append(
                usn_timeline_candidate(
                    event_type="usn-file-create",
                    timestamp=str(item.get("create_timestamp") or ""),
                    label=f"USN file create: {item.get('file_name') or ''}",
                    source=item,
                    source_index=index,
                    cursor_key="create_record_cursor",
                    path_key="create_path_candidate",
                    name_key="file_name",
                )
            )
        if item.get("delete_timestamp"):
            candidates.append(
                usn_timeline_candidate(
                    event_type="usn-file-delete",
                    timestamp=str(item.get("delete_timestamp") or ""),
                    label=f"USN file delete: {item.get('file_name') or ''}",
                    source=item,
                    source_index=index,
                    cursor_key="delete_record_cursor",
                    path_key="delete_path_candidate",
                    name_key="file_name",
                )
            )
    return candidates[:50]


def usn_timeline_candidate(
    *,
    event_type: str,
    timestamp: str,
    label: str,
    source: Mapping[str, object],
    source_index: int,
    cursor_key: str,
    path_key: str,
    name_key: str,
) -> dict[str, object]:
    return {
        "timestamp": timestamp,
        "timeline_type": event_type,
        "event_label": label.strip(),
        "file_name": str(source.get(name_key) or ""),
        "path_candidate": str(source.get(path_key) or ""),
        "record_cursor": source.get(cursor_key, ""),
        "file_reference_number": source.get("file_reference_number", ""),
        "confidence": str(source.get("confidence") or ""),
        "source_index": source_index,
        "reportability": "bounded-usn-timeline-review-candidate",
        "validation_required": True,
        "blockers": [
            "usn-complete-journal-ordering-required",
            "usn-trusted-timeline-diff-required",
        ],
    }


def usn_delete_lifecycle_preview(
    records: Sequence[Mapping[str, object]],
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    create_records: list[Mapping[str, object]] = []
    delete_records: list[Mapping[str, object]] = []
    for record in records:
        flags = set(str(item) for item in record.get("reason_flags") or [])
        if "FILE_CREATE" in flags:
            create_records.append(record)
        if "FILE_DELETE" in flags:
            delete_records.append(record)

    create_by_frn: dict[int, list[Mapping[str, object]]] = {}
    for record in create_records:
        frn = usn_record_number_from_record(record, "file_reference_number_decoded", "file_reference_number")
        if frn is None:
            continue
        create_by_frn.setdefault(frn, []).append(record)

    candidates: list[dict[str, object]] = []
    unmatched_delete_count = 0
    for delete_record in delete_records:
        frn = usn_record_number_from_record(delete_record, "file_reference_number_decoded", "file_reference_number")
        delete_usn = int(delete_record.get("usn") or 0)
        matching_create: Mapping[str, object] | None = None
        if frn is not None:
            for create_record in reversed(create_by_frn.get(frn, [])):
                create_usn = int(create_record.get("usn") or 0)
                if not delete_usn or not create_usn or create_usn <= delete_usn:
                    matching_create = create_record
                    break
        if matching_create is None:
            unmatched_delete_count += 1
        delete_correlation = usn_bounded_mft_path_correlation(delete_record, mft_path_cache or {})
        create_correlation = usn_bounded_mft_path_correlation(matching_create, mft_path_cache or {}) if matching_create else {}
        file_name = str(delete_record.get("file_name") or (matching_create.get("file_name") if matching_create else "") or "")
        candidates.append(
            {
                "lifecycle_status": "create-delete-paired-within-bounded-window" if matching_create else "delete-without-prior-create-in-window",
                "confidence": "high" if matching_create and frn is not None else "medium" if frn is not None else "low",
                "file_reference_number": frn if frn is not None else "",
                "file_name": file_name,
                "create_usn": matching_create.get("usn", "") if matching_create else "",
                "delete_usn": delete_record.get("usn", ""),
                "create_record_cursor": matching_create.get("record_cursor", matching_create.get("record_offset", "")) if matching_create else "",
                "delete_record_cursor": delete_record.get("record_cursor", delete_record.get("record_offset", "")),
                "create_timestamp": str(matching_create.get("timestamp") or "") if matching_create else "",
                "delete_timestamp": str(delete_record.get("timestamp") or ""),
                "create_path_candidate": str(create_correlation.get("path_candidate") or ""),
                "delete_path_candidate": str(delete_correlation.get("path_candidate") or ""),
                "delete_reason_flags": list(delete_record.get("reason_flags") or []),
                "reportability": "bounded-delete-lifecycle-candidate",
            }
        )

    return {
        "profile_version": "usn-delete-lifecycle-preview-v1",
        "create_count": len(create_records),
        "delete_count": len(delete_records),
        "candidate_lifecycle_count": len(candidates),
        "paired_create_delete_count": sum(1 for item in candidates if item["lifecycle_status"] == "create-delete-paired-within-bounded-window"),
        "delete_without_prior_create_count": unmatched_delete_count,
        "candidates": candidates[:25],
        "sample_limit": 25,
        "complete_journal_replay": False,
        "commercial_grade_ready": False,
        "blockers": [
            "usn-complete-journal-ordering-required",
            "usn-delete-state-machine-validation-required",
            "usn-trusted-delete-diff-required",
        ],
    }


def usn_rename_pair_preview(
    records: Sequence[Mapping[str, object]],
    mft_path_cache: Mapping[int, Mapping[str, object]] | None = None,
) -> dict[str, object]:
    old_records: list[Mapping[str, object]] = []
    new_records: list[Mapping[str, object]] = []
    for record in records:
        flags = set(str(item) for item in record.get("reason_flags") or [])
        if "RENAME_OLD_NAME" in flags:
            old_records.append(record)
        if "RENAME_NEW_NAME" in flags:
            new_records.append(record)

    pairs: list[dict[str, object]] = []
    unmatched_old: list[Mapping[str, object]] = []
    used_new_indexes: set[int] = set()
    for old_record in old_records:
        old_frn = usn_record_number_from_record(old_record, "file_reference_number_decoded", "file_reference_number")
        old_parent = usn_record_number_from_record(old_record, "parent_file_reference_number_decoded", "parent_file_reference_number")
        old_usn = int(old_record.get("usn") or 0)
        best_index = -1
        best_new: Mapping[str, object] | None = None
        for index, new_record in enumerate(new_records):
            if index in used_new_indexes:
                continue
            new_frn = usn_record_number_from_record(new_record, "file_reference_number_decoded", "file_reference_number")
            if old_frn is not None and new_frn is not None and old_frn != new_frn:
                continue
            new_usn = int(new_record.get("usn") or 0)
            if old_usn and new_usn and new_usn < old_usn:
                continue
            best_index = index
            best_new = new_record
            break
        if best_new is None:
            unmatched_old.append(old_record)
            continue
        used_new_indexes.add(best_index)
        new_parent = usn_record_number_from_record(best_new, "parent_file_reference_number_decoded", "parent_file_reference_number")
        old_correlation = usn_bounded_mft_path_correlation(old_record, mft_path_cache or {})
        new_correlation = usn_bounded_mft_path_correlation(best_new, mft_path_cache or {})
        old_name_path = usn_parent_name_path_candidate(old_record, mft_path_cache or {})
        new_name_path = usn_parent_name_path_candidate(best_new, mft_path_cache or {})
        old_name = str(old_record.get("file_name") or "")
        new_name = str(best_new.get("file_name") or "")
        same_parent = old_parent not in (None, "") and new_parent not in (None, "") and old_parent == new_parent
        confidence = "high" if same_parent and old_frn is not None else "medium" if old_frn is not None else "low"
        pairs.append(
            {
                "pair_status": "candidate-paired-within-bounded-window",
                "confidence": confidence,
                "file_reference_number": old_frn if old_frn is not None else "",
                "old_parent_file_reference_number": old_parent if old_parent is not None else "",
                "new_parent_file_reference_number": new_parent if new_parent is not None else "",
                "same_parent_reference": same_parent,
                "old_name": old_name,
                "new_name": new_name,
                "old_path_candidate": str(old_name_path.get("path_candidate") or old_correlation.get("path_candidate") or ""),
                "new_path_candidate": str(new_name_path.get("path_candidate") or new_correlation.get("path_candidate") or ""),
                "old_path_candidate_source": str(old_name_path.get("status") or old_correlation.get("status") or ""),
                "new_path_candidate_source": str(new_name_path.get("status") or new_correlation.get("status") or ""),
                "old_frn_path_correlation": dict(old_correlation),
                "new_frn_path_correlation": dict(new_correlation),
                "old_usn": old_record.get("usn", ""),
                "new_usn": best_new.get("usn", ""),
                "old_record_cursor": old_record.get("record_cursor", old_record.get("record_offset", "")),
                "new_record_cursor": best_new.get("record_cursor", best_new.get("record_offset", "")),
                "old_timestamp": str(old_record.get("timestamp") or ""),
                "new_timestamp": str(best_new.get("timestamp") or ""),
                "reportability": "bounded-rename-pair-candidate",
            }
        )

    unmatched_new = [
        record for index, record in enumerate(new_records) if index not in used_new_indexes
    ]
    return {
        "profile_version": "usn-rename-pair-preview-v1",
        "rename_old_count": len(old_records),
        "rename_new_count": len(new_records),
        "candidate_pair_count": len(pairs),
        "unmatched_old_count": len(unmatched_old),
        "unmatched_new_count": len(unmatched_new),
        "pair_balance": "balanced-in-bounded-window" if len(unmatched_old) == 0 and len(unmatched_new) == 0 else "requires-full-journal-context",
        "pairs": pairs[:25],
        "sample_limit": 25,
        "complete_journal_replay": False,
        "commercial_grade_ready": False,
        "blockers": [
            "usn-complete-journal-ordering-required",
            "usn-rename-state-machine-validation-required",
            "usn-trusted-rename-diff-required",
        ],
    }


def usn_bounded_mft_replay_preview(
    records: Sequence[Mapping[str, object]],
    mft_path_cache: Mapping[int, Mapping[str, object]],
) -> dict[str, object]:
    correlations = [usn_bounded_mft_path_correlation(record, mft_path_cache) for record in records]
    matched = [item for item in correlations if item.get("path_candidate")]
    samples: list[dict[str, object]] = []
    for record, correlation in zip(records, correlations):
        if not correlation.get("path_candidate"):
            continue
        transition = usn_replay_transition_profile(record, correlation)
        samples.append(
            {
                "usn": record.get("usn", ""),
                "record_cursor": record.get("record_cursor", record.get("record_offset", "")),
                "timestamp": str(record.get("timestamp") or ""),
                "transition_class": transition["transition_class"],
                "reason_flags": list(record.get("reason_flags") or []),
                "file_reference_number": correlation.get("file_reference_number", ""),
                "parent_file_reference_number": correlation.get("parent_file_reference_number", ""),
                "file_name": str(record.get("file_name") or ""),
                "path_candidate": str(correlation.get("path_candidate") or ""),
                "path_source": str(correlation.get("path_source") or ""),
                "correlation_status": str(correlation.get("status") or ""),
            }
        )
    return {
        "profile_version": "usn-bounded-mft-replay-preview-v1",
        "cache_entry_count": len(mft_path_cache),
        "record_count": len(records),
        "correlated_record_count": len(matched),
        "uncorrelated_record_count": max(0, len(records) - len(matched)),
        "file_reference_cache_hit_count": sum(1 for item in correlations if item.get("file_reference_cache_hit")),
        "parent_reference_cache_hit_count": sum(1 for item in correlations if item.get("parent_reference_cache_hit")),
        "correlation_status_counts": count_values(str(item.get("status") or "") for item in correlations),
        "correlated_transition_counts": count_values(str(item.get("transition_class") or "") for item in samples),
        "path_samples": samples[:25],
        "sample_limit": 25,
        "complete_journal_replay": False,
        "reportability": "bounded-mft-cache-usn-review-preview",
        "commercial_grade_ready": False,
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-rename-delete-state-machine-validation-required",
            "usn-large-journal-pagination-proof-required",
        ],
    }


def usn_path_reliability_profile(
    *,
    records: Sequence[Mapping[str, object]],
    bounded_replay_preview: Mapping[str, object],
    path_cache_profile: Mapping[str, object],
) -> dict[str, object]:
    record_count = len(records)
    correlated_count = int(bounded_replay_preview.get("correlated_record_count") or 0)
    cache_entry_count = int(path_cache_profile.get("cache_entry_count") or 0)
    cache_complete_ratio = float(path_cache_profile.get("complete_path_ratio") or 0)
    warning_count = int(path_cache_profile.get("warning_count") or 0)
    correlation_ratio = round(correlated_count / record_count, 6) if record_count else 0
    if not record_count:
        reliability = "no-usn-records"
    elif correlation_ratio >= 0.8 and cache_complete_ratio >= 0.8 and warning_count == 0:
        reliability = "high-bounded-review-confidence"
    elif correlation_ratio >= 0.5 and cache_complete_ratio >= 0.5:
        reliability = "medium-bounded-review-confidence"
    elif correlated_count > 0:
        reliability = "low-bounded-review-confidence"
    else:
        reliability = "no-path-correlation"
    return {
        "profile_version": "usn-path-reliability-profile-v1",
        "record_count": record_count,
        "correlated_record_count": correlated_count,
        "correlation_ratio": correlation_ratio,
        "mft_cache_entry_count": cache_entry_count,
        "mft_cache_complete_path_ratio": cache_complete_ratio,
        "mft_cache_warning_count": warning_count,
        "reliability": reliability,
        "review_priority": (
            "review-correlated-paths-first"
            if reliability in {"high-bounded-review-confidence", "medium-bounded-review-confidence"}
            else "treat-paths-as-low-confidence-pivots"
            if correlated_count > 0
            else "review-usn-records-without-path-assumption"
        ),
        "safe_report_wording": (
            "Bounded MFT cache supplied strong review pivots for most scanned USN records; validate with full-volume FRN cache and trusted parser diff before report-grade use."
            if reliability == "high-bounded-review-confidence"
            else "Bounded MFT cache supplied partial review pivots; do not report paths as complete without full-volume FRN cache validation."
            if correlated_count > 0
            else "No reliable bounded MFT path correlation was available for this USN scan window."
        ),
        "commercial_grade_ready": False,
        "reportability": "bounded-usn-path-reliability-assessment",
        "blockers": [
            "usn-full-frn-path-cache-required",
            "mft-trusted-path-diff-required",
            "usn-trusted-state-replay-diff-required",
        ],
    }


def usn_state_replay_validation_profile(
    *,
    state_replay_preview: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
    state_replay_diff: Mapping[str, object] | None = None,
    path_reliability_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    replay_diff = state_replay_diff if isinstance(state_replay_diff, Mapping) else {}
    reliability = path_reliability_profile if isinstance(path_reliability_profile, Mapping) else {}
    transition_count = int(state_replay_preview.get("transition_count") or 0)
    record_level_passed = diff.get("status") == "pass"
    has_transitions = transition_count > 0
    reliability_label = str(reliability.get("reliability") or "")
    replay_validated = replay_diff.get("status") == "pass"
    blockers = []
    if not record_level_passed:
        blockers.append("usn-trusted-timeline-diff-required")
    if has_transitions and not replay_validated:
        blockers.append("usn-trusted-state-replay-diff-required")
    elif not has_transitions:
        blockers.append("usn-state-replay-transition-corpus-required")
    if reliability_label in {"low-bounded-review-confidence", "no-path-correlation", ""}:
        blockers.append("usn-path-reliability-validation-required")
    return {
        "profile_version": "usn-state-replay-validation-profile-v1",
        "record_level_trusted_diff_passed": record_level_passed,
        "state_replay_diff_passed": replay_validated,
        "trusted_tool": str(diff.get("trusted_tool") or ""),
        "trusted_tool_recognized": bool(diff.get("trusted_tool_recognized")),
        "trusted_diff_status": str(diff.get("status") or "not-attached"),
        "trusted_diff_matched_count": int(diff.get("matched_count") or 0),
        "state_replay_diff_status": str(replay_diff.get("status") or "not-attached"),
        "state_replay_diff_matched_count": int(replay_diff.get("matched_count") or 0),
        "state_replay_trusted_tool": str(replay_diff.get("trusted_tool") or ""),
        "transition_count": transition_count,
        "path_reliability": reliability_label,
        "validation_status": (
            "record-and-state-replay-diffs-passed"
            if record_level_passed and replay_validated
            else
            "record-level-diff-passed-state-replay-validation-required"
            if record_level_passed and has_transitions
            else "trusted-diff-and-state-replay-validation-required"
        ),
        "commercial_grade_ready": record_level_passed and replay_validated and reliability_label not in {"low-bounded-review-confidence", "no-path-correlation", ""},
        "reportability": "usn-state-replay-validation-gate",
        "blockers": blockers,
        "safe_report_wording": (
            "USN record-level and state replay diffs passed against trusted validation rows; still preserve source hashes and full-corpus scope limits in reports."
            if record_level_passed and replay_validated
            else
            "USN records matched a trusted parser export, but the derived state replay remains a bounded review aid until a state-machine replay diff is attached."
            if record_level_passed
            else "USN state replay has not been validated against a trusted parser export or state-machine replay corpus."
        ),
    }
