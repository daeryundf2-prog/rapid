"""Match USN file references with paths from the bounded $MFT cache."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import mapping_field
from .mft_paths import same_mft_generation
from .values import mapping_items


def usn_record_number_from_record(record: Mapping[str, object], decoded_key: str, raw_key: str) -> int | None:
    decoded = mapping_field(record, decoded_key)
    value = decoded.get("record_number")
    if value not in (None, ""):
        return int(value)
    raw_value = record.get(raw_key)
    if raw_value in (None, ""):
        return None
    raw_int = int(raw_value)
    return raw_int & 0x0000FFFFFFFFFFFF if raw_int < 1 << 64 else None


def usn_sequence_number_from_record(record: Mapping[str, object], decoded_key: str, raw_key: str) -> int | None:
    decoded = mapping_field(record, decoded_key)
    value = decoded.get("sequence_number")
    if value not in (None, ""):
        return int(value)
    raw_value = record.get(raw_key)
    if raw_value in (None, "") or int(raw_value) >= 1 << 64:
        return None
    return (int(raw_value) >> 48) & 0xFFFF


def mft_cache_entry_sequence(entry: Mapping[str, object]) -> int | None:
    chain = mapping_items(entry, "chain")
    value = chain[0].get("sequence_number") if chain else None
    return int(value) if isinstance(value, int) or str(value).isdigit() else None


def _parent_problem(parent: Mapping[str, object] | None) -> str:
    if not parent:
        return ""
    chain = mapping_items(parent, "chain")
    if chain and chain[0].get("directory") is False:
        return "parent-not-a-directory"
    return str(parent["status"]) if parent.get("status") in ("partial-cycle-detected", "partial-parent-not-a-directory") else ""


def _sequence_mismatch(expected: int | None, actual: int | None, entry: Mapping[str, object] | None) -> bool:
    chain = mapping_items(entry, "chain") if isinstance(entry, Mapping) else []
    in_use = chain[0].get("in_use") if chain else None
    return expected is not None and actual is not None and not same_mft_generation(expected, actual, in_use)


def _current_mft_state_matches(
    current: Mapping[str, object] | None, file_name: str, parent_frn: int | None
) -> tuple[bool | None, bool | None]:
    """Whether the MFT's current name and parent equal the record's; ``None`` when either side is unknown."""
    # The cached path is the MFT's *current* name and parent. A USN record
    # written before a rename (or naming another hard link) carries its own
    # name and parent at that moment; the current path then describes a
    # later state and stays only in ``current_mft_path``.
    chain = mapping_items(current, "chain") if isinstance(current, Mapping) else []
    current_head = chain[0] if chain else {}
    current_name = str(current_head.get("name") or "")
    current_parent_value = current_head.get("parent_record_number")
    current_parent = (
        int(current_parent_value)
        if isinstance(current_parent_value, int) or str(current_parent_value).isdigit()
        else None
    )
    return (
        None if not file_name or not current_name else file_name == current_name,
        None if parent_frn is None or current_parent is None else parent_frn == current_parent,
    )


def usn_bounded_mft_path_correlation(
    record: Mapping[str, object],
    mft_path_cache: Mapping[int, Mapping[str, object]],
) -> dict[str, object]:
    frn = usn_record_number_from_record(record, "file_reference_number_decoded", "file_reference_number")
    parent_frn = usn_record_number_from_record(record, "parent_file_reference_number_decoded", "parent_file_reference_number")
    frn_sequence = usn_sequence_number_from_record(record, "file_reference_number_decoded", "file_reference_number")
    parent_sequence = usn_sequence_number_from_record(
        record, "parent_file_reference_number_decoded", "parent_file_reference_number"
    )
    file_name = str(record.get("file_name") or "")
    current = mft_path_cache.get(frn) if frn is not None else None
    parent = mft_path_cache.get(parent_frn) if parent_frn is not None else None
    # A file reference names a slot *and* a generation (sequence number). A
    # cached MFT entry at the same slot but another generation is a different
    # file (the slot was reused), so its path must not be attributed to this
    # USN record.
    current_sequence = mft_cache_entry_sequence(current) if isinstance(current, Mapping) else None
    parent_cache_sequence = mft_cache_entry_sequence(parent) if isinstance(parent, Mapping) else None
    file_sequence_mismatch = _sequence_mismatch(frn_sequence, current_sequence, current)
    parent_sequence_mismatch = _sequence_mismatch(parent_sequence, parent_cache_sequence, parent)
    unresolved_reasons: list[str] = []
    if file_sequence_mismatch:
        unresolved_reasons.append(
            f"file-reference-sequence-mismatch:usn={frn_sequence},mft={current_sequence}"
        )
    if parent_sequence_mismatch:
        unresolved_reasons.append(
            f"parent-reference-sequence-mismatch:usn={parent_sequence},mft={parent_cache_sequence}"
        )
    current_name_match, current_parent_match = _current_mft_state_matches(current, file_name, parent_frn)
    current_is_record_state = current_name_match is not False and current_parent_match is not False
    path_candidate = ""
    source = "none"
    used: Mapping[str, object] | None = None
    status = "no-mft-path-cache-attached" if not mft_path_cache else "no-matching-frn-in-bounded-mft-cache"
    # A historical path through the parent is only valid when the parent slot
    # still holds the same generation; otherwise the current path is a later
    # directory's path and is kept only as ``current_mft_path`` observation.
    # WHY: Record format: a file that took the record of a deleted folder has another sequence number, which is the mismatch.
    if not parent_sequence_mismatch and (problem := _parent_problem(parent)):
        unresolved_reasons.append(problem)
        status = f"unresolved-{problem}"
    elif (
        isinstance(current, Mapping)
        and current.get("path")
        and current_is_record_state
        and not file_sequence_mismatch
        and not parent_sequence_mismatch
    ):
        path_candidate = str(current.get("path") or "")
        source = "file-reference-cache"
        used = current
        status = "matched-file-reference-cache"
    elif isinstance(parent, Mapping) and parent.get("path") and file_name and not parent_sequence_mismatch:
        path_candidate = f"{str(parent['path']).rstrip(chr(92))}\\{file_name}"
        source = "parent-reference-cache-plus-usn-name"
        used = parent
        status = "combined-parent-cache-and-usn-name"
    elif isinstance(parent, Mapping) and parent.get("path") and not parent_sequence_mismatch:
        path_candidate = str(parent.get("path") or "")
        source = "parent-reference-cache-only"
        status = "partial-parent-cache-only"
    elif parent_sequence_mismatch and not file_sequence_mismatch:
        status = "unresolved-mft-parent-sequence-mismatch"
    elif unresolved_reasons:
        status = "unresolved-mft-sequence-mismatch"
    elif isinstance(current, Mapping) and current.get("path") and not current_is_record_state:
        status = "unresolved-mft-name-or-parent-changed"
    file_reference_link = {
        "usn_sequence_number": frn_sequence if frn_sequence is not None else "",
        "mft_sequence_number": current_sequence if current_sequence is not None else "",
        "parent_usn_sequence_number": parent_sequence if parent_sequence is not None else "",
        "parent_mft_sequence_number": parent_cache_sequence if parent_cache_sequence is not None else "",
        "file_sequence_match": (
            None if frn_sequence is None or current_sequence is None else not file_sequence_mismatch
        ),
        "parent_sequence_match": (
            None if parent_sequence is None or parent_cache_sequence is None else not parent_sequence_mismatch
        ),
        "unresolved_reasons": unresolved_reasons,
        "current_mft_name_match": current_name_match,
        "current_mft_parent_match": current_parent_match,
    }
    return {
        "profile_version": "usn-bounded-mft-path-correlation-v1",
        "status": status,
        "file_reference_number": frn if frn is not None else "",
        "parent_file_reference_number": parent_frn if parent_frn is not None else "",
        "file_name": file_name,
        "path_candidate": path_candidate,
        "path_source": source,
        "file_reference_cache_hit": isinstance(current, Mapping),
        "parent_reference_cache_hit": isinstance(parent, Mapping),
        "cache_entry_count": len(mft_path_cache),
        "file_reference_link": file_reference_link,
        "complete_within_bounded_mft_cache": used is not None and used.get("complete_within_bounded_scan") is True,
        "current_mft_path": dict(current or {}),
        "parent_mft_path": dict(parent or {}),
        "commercial_grade_ready": False,
        "reportability": "bounded-mft-cache-usn-path-candidate",
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-trusted-timeline-diff-required",
        ],
    }


def usn_parent_name_path_candidate(
    record: Mapping[str, object],
    mft_path_cache: Mapping[int, Mapping[str, object]],
) -> dict[str, object]:
    parent_frn = usn_record_number_from_record(record, "parent_file_reference_number_decoded", "parent_file_reference_number")
    parent = mft_path_cache.get(parent_frn) if parent_frn is not None else None
    file_name = str(record.get("file_name") or "")
    parent_sequence = usn_sequence_number_from_record(
        record, "parent_file_reference_number_decoded", "parent_file_reference_number"
    )
    parent_cache_sequence = mft_cache_entry_sequence(parent) if isinstance(parent, Mapping) else None
    parent_sequence_mismatch = _sequence_mismatch(parent_sequence, parent_cache_sequence, parent)
    parent_path = (
        str(parent.get("path") or "") if isinstance(parent, Mapping) and not parent_sequence_mismatch else ""
    )
    path_candidate = ""
    status = (
        "unresolved-parent-sequence-mismatch" if parent_sequence_mismatch else "no-parent-frn-path-cache-match"
    )
    if not parent_sequence_mismatch and (problem := _parent_problem(parent)):
        status = f"unresolved-{problem}"
    elif parent_path and file_name:
        path_candidate = f"{parent_path.rstrip(chr(92))}\\{file_name}"
        status = "parent-cache-plus-usn-name"
    elif parent_path:
        path_candidate = parent_path
        status = "parent-cache-only"
    return {
        "profile_version": "usn-parent-name-path-candidate-v1",
        "status": status,
        "parent_file_reference_number": parent_frn if parent_frn is not None else "",
        "file_name": file_name,
        "path_candidate": path_candidate,
        "parent_mft_path": dict(parent or {}),
        "cache_entry_count": len(mft_path_cache),
        "commercial_grade_ready": False,
        "reportability": "bounded-parent-cache-usn-name-path-candidate",
        "blockers": [
            "usn-full-frn-path-cache-required",
            "usn-complete-journal-ordering-required",
            "usn-trusted-timeline-diff-required",
        ],
    }
