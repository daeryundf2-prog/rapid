"""Jump List DestList stream decoding."""

from __future__ import annotations

import re
import struct
import uuid
from collections.abc import Mapping, Sequence
from ipaddress import ip_address
from pathlib import PureWindowsPath

from ....core.filetime import filetime_to_iso_7
from ..._shared import filetime_to_iso, stable_json_sha256
from .constants import (
    DESTLIST_HEADER_SIZE,
    MAX_DESTLIST_CANDIDATE_TIMES,
    MAX_DESTLIST_ENTRIES,
    MAX_DESTLIST_NUMERIC_CANDIDATES,
)
from .values import (
    decode_destlist_hostname,
    decode_text,
    format_guid_le,
    plausible_filetime_to_iso,
    read_u16,
    read_u32,
    read_u64,
    sha256_bytes,
    uuid_v1_mac,
    uuid_v1_node,
    uuid_v1_time,
)

DESTLIST_ENTRY_LAYOUTS: tuple[tuple[str, int], ...] = (
    ("win7-win8-fixed114", 114),
    ("win10-plus-fixed130", 130),
)


DESTLIST_V1_FIXED_SIZE = 0x72
DESTLIST_V3_FIXED_SIZE = 0x82
DESTLIST_V3_TRAILER_SIZE = 4
DESTLIST_MAX_PATH_CHARS = 32768


def parse_destlist_entries_strict(
    data: bytes,
    version: int,
    source: Mapping[str, object],
    lnk_stream_names: set[str],
) -> list[dict[str, object]] | None:
    """Decode every DestList entry with the version's documented layout.

    v1 (Windows 7/8): fixed 0x72 bytes, path length u16 at 0x70.
    v2+ (Windows 10/11): fixed 0x82 bytes (access count u32 at 0x74), path
    length u16 at 0x80, UTF-16 path, u32 property store size, property store.
    Entries before one that does not follow the layout are kept (the declared
    count then discloses the rest). Returns ``None`` when not even the first
    entry follows it, so callers can fall back to the legacy candidate scan
    (and say so).
    """
    if version == 1:
        fixed_size, trailer, layout_name = DESTLIST_V1_FIXED_SIZE, 0, "win7-win8-fixed114"
    elif version >= 2:
        fixed_size, trailer, layout_name = DESTLIST_V3_FIXED_SIZE, DESTLIST_V3_TRAILER_SIZE, "win10-plus-fixed130"
    else:
        return None
    entries: list[dict[str, object]] = []
    offset = DESTLIST_HEADER_SIZE
    while offset + fixed_size <= len(data):
        path_chars = read_u16(data, offset + fixed_size - 2)
        path_end = offset + fixed_size + path_chars * 2
        property_store_size = read_u32(data, path_end) if trailer else 0
        entry_end = path_end + trailer + property_store_size
        if path_chars > DESTLIST_MAX_PATH_CHARS or entry_end > len(data):
            return entries or None
        raw_path = data[offset + fixed_size : path_end]
        path = raw_path.decode("utf-16le", errors="replace")
        if "\x00" in path:
            return entries or None
        entry_number = read_u32(data, offset + 0x58)
        stream_name = f"{entry_number:x}"
        hostname, hostname_encoding = decode_destlist_hostname(data[offset + 0x48 : offset + 0x58])
        raw_file_droid = data[offset + 0x18 : offset + 0x28]
        file_droid_node, file_droid_node_kind = uuid_v1_node(raw_file_droid)
        last_modified_filetime = read_u64(data, offset + 0x64)
        last_modified_at = filetime_to_iso(last_modified_filetime)
        pin_status = struct.unpack_from("<i", data, offset + 0x6C)[0]
        entry_bytes = data[offset:entry_end]
        linked = stream_name in lnk_stream_names
        entry: dict[str, object] = {
            **source,
            "index": len(entries),
            "entry_offset": offset,
            "entry_size_candidate": entry_end - offset,
            "layout_candidate": layout_name,
            "layout_status": f"decoded-destlist-v{version}",
            "fixed_header_size_candidate": fixed_size,
            "destlist_version": version,
            "checksum_hex": f"{read_u64(data, offset):016x}",
            "volume_droid": format_guid_le(data[offset + 0x08 : offset + 0x18]),
            "file_droid": format_guid_le(raw_file_droid),
            "birth_volume_droid": format_guid_le(data[offset + 0x28 : offset + 0x38]),
            "birth_file_droid": format_guid_le(data[offset + 0x38 : offset + 0x48]),
            "file_droid_mac_address": uuid_v1_mac(raw_file_droid),
            "file_droid_node": file_droid_node,
            "file_droid_node_kind": file_droid_node_kind,
            "file_droid_timestamp": uuid_v1_time(raw_file_droid),
            "hostname": hostname,
            "hostname_encoding": hostname_encoding,
            "hostname_raw_hex": data[offset + 0x48 : offset + 0x58].split(b"\x00", 1)[0].hex(),
            "entry_number": entry_number,
            "lnk_stream_name": stream_name,
            "lnk_stream_present": linked,
            "last_modified_at": last_modified_at,
            "last_modified_filetime": last_modified_filetime,
            "last_modified_at_100ns": filetime_to_iso_7(last_modified_filetime) or "",
            "pin_status": pin_status,
            "pinned": pin_status != -1,
            "path": path,
            "path_char_count": path_chars,
            # Legacy candidate keys kept for consumers of the v1 schema.
            "path_candidate": path,
            "path_char_count_candidate": path_chars,
            "entry_id_candidate": entry_number,
            "entry_id_candidate_offset": 0x58,
            "pin_status_candidate": pin_status,
            "pin_status_candidate_offset": 0x6C,
            "hostname_candidates": [{"offset": 0x48, "hostname_candidate": hostname}] if hostname else [],
            "filetime_candidates": (
                [{"offset": 0x64, "timestamp_candidate": last_modified_at}]
                if last_modified_filetime
                else []
            ),
            "matched_lnk_stream_candidates": (
                [{"field_offset": 0x58, "field_value": entry_number, "stream_name_candidate": stream_name}] if linked else []
            ),
            "validation_status": "candidate-linked-lnk-stream" if linked else "candidate-unlinked",
            "parser_confidence": 0.9 if linked else 0.8,
            "entry_sha256": sha256_bytes(entry_bytes),
        }
        if version >= 2:
            entry["access_count"] = read_u32(data, offset + 0x74)
            entry["unknown_u32_0x70"] = read_u32(data, offset + 0x70)
            entry["trailer_hex"] = data[path_end : path_end + trailer].hex()
            entry["property_store_size"] = property_store_size
        else:
            entry["access_count_float_v1"] = round(struct.unpack_from("<f", data, offset + 0x60)[0], 3)
        entries.append(entry)
        offset = entry_end
    return entries


def parse_destlist_metadata(ole_streams: Sequence[dict[str, object]]) -> dict[str, object]:
    destlist_streams = [
        stream
        for stream in ole_streams
        if str(stream.get("name") or "").lower() == "destlist" or str(stream.get("path") or "").lower().endswith("/destlist")
    ]
    if not destlist_streams:
        return {
            "destlist_parse_status": "not-present" if ole_streams else "not-ole",
            "destlist_stream_count": 0,
            "destlist_streams": [],
            "destlist_header_candidates": [],
            "destlist_entry_candidate_count": 0,
            "destlist_entry_candidates": [],
            "destlist_validation_checks": {"has_destlist_stream": False, "report_grade": False},
        }

    lnk_stream_names = {
        str(stream.get("name") or "").casefold()
        for stream in ole_streams
        if str(stream.get("name") or "").lower() != "destlist"
    }
    stream_summaries: list[dict[str, object]] = []
    header_candidates: list[dict[str, object]] = []
    entry_candidates: list[dict[str, object]] = []
    declared_counts: list[int] = []
    layout_statuses: list[str] = []
    parse_status = "unsupported-or-empty"
    for stream in destlist_streams:
        stream_data = stream.get("data")
        if not isinstance(stream_data, bytes):
            continue
        source = destlist_stream_summary(stream, stream_data)
        stream_summaries.append(source)
        if len(stream_data) < DESTLIST_HEADER_SIZE:
            continue
        header = parse_destlist_header_candidate(stream_data, source)
        header_candidates.append(header)
        declared_count = int(header.get("declared_entry_count_candidate") or 0)
        if declared_count:
            declared_counts.append(declared_count)
        strict_entries = parse_destlist_entries_strict(
            stream_data, int(header.get("version_candidate") or 0), source, lnk_stream_names
        )
        if strict_entries is not None:
            entries = strict_entries
            layout_statuses.append(f"decoded-destlist-v{int(header.get('version_candidate') or 0)}")
        else:
            entries = parse_destlist_entry_candidates(stream_data, source, lnk_stream_names, declared_count)
            layout_statuses.append("legacy-heuristic-candidates")
        entry_candidates.extend(entries)
        if entries or header:
            parse_status = "parsed-candidate"

    validation_checks = destlist_validation_checks(
        bool(destlist_streams),
        declared_counts,
        len(entry_candidates),
        entry_candidates,
    )
    unlinked_entry_candidates = [
        candidate
        for candidate in entry_candidates
        if not candidate.get("matched_lnk_stream_candidates")
    ]
    # Declared vs parsed: a DestList read only in part (stream beyond the
    # parse cap or a short chain) or with fewer entries than its header
    # declares is reported as partial, never as a complete entry list.
    declared_total = sum(declared_counts)
    unparsed_entry_count = max(declared_total - len(entry_candidates), 0)
    unparsed_stream_bytes = sum(
        max(int(summary["source_stream_size"]) - int(summary["source_stream_parsed_bytes"]), 0)
        for summary in stream_summaries
    )
    if unparsed_entry_count or unparsed_stream_bytes:
        entry_coverage = "partial"
    elif declared_total:
        entry_coverage = "complete"
    else:
        entry_coverage = "declared-count-unknown"
    return {
        "destlist_declared_entry_count": declared_total,
        "destlist_parsed_entry_count": len(entry_candidates),
        "destlist_unparsed_entry_count": unparsed_entry_count,
        "destlist_unparsed_stream_bytes": unparsed_stream_bytes,
        "destlist_entry_coverage": entry_coverage,
        "destlist_parse_status": parse_status,
        "destlist_stream_count": len(destlist_streams),
        "destlist_streams": stream_summaries,
        "destlist_header_candidates": header_candidates,
        "destlist_declared_entry_count_candidates": declared_counts,
        "destlist_layout_status": layout_statuses[0] if len(set(layout_statuses)) == 1 else ",".join(layout_statuses),
        "destlist_entry_candidate_count": len(entry_candidates),
        # Inline lists are capped (disclosed below); every entry is also
        # emitted as its own ``jumplist-entry`` row by the provider.
        "destlist_entry_candidates": entry_candidates[:MAX_DESTLIST_ENTRIES],
        "destlist_entry_candidates_truncated": len(entry_candidates) > MAX_DESTLIST_ENTRIES,
        "destlist_entries_all": entry_candidates,
        "destlist_unlinked_entry_candidate_count": len(unlinked_entry_candidates),
        "destlist_unlinked_entry_candidates": unlinked_entry_candidates[:MAX_DESTLIST_ENTRIES],
        "destlist_unlinked_entry_candidates_truncated": len(unlinked_entry_candidates) > MAX_DESTLIST_ENTRIES,
        "destlist_deleted_or_unlinked_entry_review_status": (
            "candidate-review-only-not-recovered"
            if unlinked_entry_candidates
            else "none-detected"
        ),
        "destlist_validation_checks": validation_checks,
    }


def destlist_stream_summary(stream: dict[str, object], stream_data: bytes) -> dict[str, object]:
    return {
        "source_stream_name": str(stream.get("name") or ""),
        "source_stream_path": str(stream.get("path") or ""),
        "source_stream_index": int(stream.get("index") or 0),
        "source_stream_size": int(stream.get("size") or len(stream_data)),
        "source_stream_start_sector": int(stream.get("start_sector") or 0),
        "source_stream_sha256": str(stream.get("sha256") or ""),
        "source_stream_sha256_scope": str(stream.get("sha256_scope") or ""),
        "source_stream_hashed_bytes": int(stream.get("hashed_bytes") or 0),
        "source_stream_parsed_bytes": len(stream_data),
    }


def parse_destlist_header_candidate(data: bytes, source: dict[str, object]) -> dict[str, object]:
    return {
        **source,
        "header_size_candidate": DESTLIST_HEADER_SIZE,
        "version_candidate": read_u32(data, 0),
        "declared_entry_count_candidate": read_u32(data, 4),
        "pinned_entry_count_candidate": struct.unpack_from("<i", data, 8)[0] if len(data) >= 12 else 0,
        "last_entry_number": read_u32(data, 16),
        "last_revision_number": read_u32(data, 24),
        "unknown_header_u32_0c": read_u32(data, 12),
        "last_entry_id_candidate": read_u64(data, 16),
        "raw_header_sha256": sha256_bytes(data[:DESTLIST_HEADER_SIZE]),
    }


def parse_destlist_entry_candidates(
    data: bytes,
    source: dict[str, object],
    lnk_stream_names: set[str],
    declared_count: int,
) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    offset = DESTLIST_HEADER_SIZE
    limit = min(declared_count or MAX_DESTLIST_ENTRIES, MAX_DESTLIST_ENTRIES)
    while len(candidates) < limit and offset < len(data):
        candidate = best_destlist_entry_candidate(data, offset, len(candidates), source, lnk_stream_names)
        if not candidate:
            break
        candidates.append(candidate)
        next_offset = int(candidate["entry_offset"]) + int(candidate["entry_size_candidate"])
        if next_offset <= offset:
            break
        offset = next_offset
    return candidates


def destlist_layout_candidates(data: bytes, offset: int, lnk_stream_names: set[str]) -> list[dict[str, object]]:
    """Every known fixed-size entry layout that fits the bytes at ``offset``, scored."""
    layout_candidates: list[dict[str, object]] = []
    for layout_name, fixed_size in DESTLIST_ENTRY_LAYOUTS:
        if offset + fixed_size > len(data):
            continue
        path_char_count = read_u16(data, offset + fixed_size - 2)
        if path_char_count > 1024:
            continue
        end = offset + fixed_size + path_char_count * 2
        if end > len(data):
            continue
        path = decode_text(data[offset + fixed_size : end], "utf-16le")
        score = 0
        if path_char_count == 0 or path:
            score += 2
        if "\\" in path or "/" in path:
            score += 2
        matched_streams_for_layout = matched_lnk_stream_candidates(data[offset : offset + fixed_size], lnk_stream_names)
        if matched_streams_for_layout:
            score += 2
        layout_candidates.append(
            {
                "layout_candidate": layout_name,
                "fixed_header_size_candidate": fixed_size,
                "path_char_count_candidate": path_char_count,
                "path_candidate": path,
                "entry_size_candidate": end - offset,
                "layout_score": score,
                "matched_lnk_stream_candidate_count": len(matched_streams_for_layout),
            }
        )
    return layout_candidates


def best_destlist_entry_candidate(
    data: bytes,
    offset: int,
    index: int,
    source: dict[str, object],
    lnk_stream_names: set[str],
) -> dict[str, object] | None:
    layout_candidates = destlist_layout_candidates(data, offset, lnk_stream_names)
    if not layout_candidates:
        return None
    selected_layout = sorted(
        layout_candidates,
        key=lambda item: (
            int(item["layout_score"]),
            int(item["fixed_header_size_candidate"]),
        ),
        reverse=True,
    )[0]
    layout_name = str(selected_layout["layout_candidate"])
    fixed_size = int(selected_layout["fixed_header_size_candidate"])
    path_candidate_value = str(selected_layout["path_candidate"])
    entry_size = int(selected_layout["entry_size_candidate"])
    prefix = data[offset : offset + fixed_size]
    matched_streams = matched_lnk_stream_candidates(prefix, lnk_stream_names)
    filetime_candidates = destlist_filetime_candidates(prefix)
    entry_id_candidate = read_u32(prefix, 0x58)
    pin_status_candidate = struct.unpack_from("<i", prefix, 0x6C)[0]
    validation_status = "candidate-linked-lnk-stream" if matched_streams else "candidate-unlinked"
    citation = {
        **source,
        "entry_index": index,
        "entry_offset": offset,
        "entry_size": entry_size,
        "layout_candidate": layout_name,
        "path_candidate": path_candidate_value,
        "matched_lnk_stream_candidates": matched_streams,
        "entry_prefix_sha256": sha256_bytes(prefix),
        "entry_sha256": sha256_bytes(data[offset : offset + entry_size]),
    }
    return {
        **source,
        "index": index,
        "entry_offset": offset,
        "entry_size_candidate": entry_size,
        "layout_candidate": layout_name,
        "fixed_header_size_candidate": fixed_size,
        "layout_selection_profile": {
            "profile_version": "destlist-layout-selection-v1",
            "selected_layout": layout_name,
            "selected_layout_score": int(selected_layout["layout_score"]),
            "layout_candidates": layout_candidates,
            "selection_basis": [
                "UTF-16 path length field fits selected fixed header size",
                "path contains separator when present",
                "numeric field matches embedded LNK stream name when present",
            ],
            "os_version_semantics_validated": False,
        },
        "path_candidate": path_candidate_value,
        "path_char_count_candidate": int(selected_layout["path_char_count_candidate"]),
        "entry_id_candidate": entry_id_candidate,
        "entry_id_candidate_offset": 0x58,
        "pin_status_candidate": pin_status_candidate,
        "pin_status_candidate_offset": 0x6C,
        "destlist_entry_semantics_warning": (
            "entry_id/pin_status candidates read from documented DestList fixed-header offsets; "
            "OS-version layout confirmation and JLECmd trusted diff still required before report use"
        ),
        "droid_guid_candidates": destlist_guid_candidates(prefix),
        "hostname_candidates": destlist_hostname_candidates(prefix),
        "filetime_candidates": filetime_candidates,
        "numeric_field_candidates": destlist_numeric_candidates(prefix, lnk_stream_names),
        "matched_lnk_stream_candidates": matched_streams,
        "validation_status": validation_status,
        "parser_confidence": destlist_entry_confidence(path_candidate_value, matched_streams, filetime_candidates),
        "entry_prefix_sha256": citation["entry_prefix_sha256"],
        "entry_sha256": citation["entry_sha256"],
        "destlist_entry_citation": {
            **citation,
            "citation_hash": stable_json_sha256(citation),
            "reportability": "candidate-destlist-entry-citation",
            "commercial_blockers": [
                "destlist-os-version-specific-field-validation-required",
                "jumplist-destlist-trusted-diff-required",
            ],
        },
    }


def destlist_guid_candidates(prefix: bytes) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for offset in (0, 16, 32, 48):
        raw = prefix[offset : offset + 16]
        if len(raw) != 16 or raw == b"\x00" * 16:
            continue
        candidates.append({"offset": offset, "guid_candidate": str(uuid.UUID(bytes_le=raw))})
    return candidates


def destlist_hostname_candidates(prefix: bytes) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for offset in (64, 72, 80):
        raw = prefix[offset : offset + 16]
        text = decode_text(raw, "utf-16le")
        if 2 <= len(text) <= 15 and re.fullmatch(r"[A-Za-z0-9_.-]+", text):
            candidates.append({"offset": offset, "hostname_candidate": text})
    return candidates


def destlist_filetime_candidates(prefix: bytes) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for offset in range(0, max(0, len(prefix) - 7), 4):
        value = read_u64(prefix, offset)
        timestamp = plausible_filetime_to_iso(value)
        if timestamp:
            candidates.append({"offset": offset, "timestamp_candidate": timestamp})
        if len(candidates) >= MAX_DESTLIST_CANDIDATE_TIMES:
            break
    return candidates


def destlist_numeric_candidates(prefix: bytes, lnk_stream_names: set[str]) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for offset in range(0, len(prefix) - 3, 4):
        value = read_u32(prefix, offset)
        if value == 0 or value > 10_000_000:
            continue
        item: dict[str, object] = {"offset": offset, "u32_candidate": value}
        if f"{value:x}" in lnk_stream_names:
            item["matches_lnk_stream_name"] = f"{value:x}"
        candidates.append(item)
        if len(candidates) >= MAX_DESTLIST_NUMERIC_CANDIDATES:
            break
    return candidates


def matched_lnk_stream_candidates(prefix: bytes, lnk_stream_names: set[str]) -> list[dict[str, object]]:
    matches: list[dict[str, object]] = []
    for offset in range(0, len(prefix) - 3, 4):
        value = read_u32(prefix, offset)
        stream_name = f"{value:x}"
        if stream_name in lnk_stream_names:
            matches.append({"field_offset": offset, "field_value": value, "stream_name_candidate": stream_name})
    return matches


def destlist_entry_confidence(
    path: str,
    matched_streams: Sequence[dict[str, object]],
    filetime_candidates: Sequence[dict[str, object]],
) -> float:
    confidence = 0.42
    if path:
        confidence += 0.08
    if matched_streams:
        confidence += 0.16
    if filetime_candidates:
        confidence += 0.08
    return min(confidence, 0.74)


def destlist_validation_checks(
    has_destlist_stream: bool,
    declared_counts: Sequence[int],
    entry_candidate_count: int,
    entry_candidates: Sequence[dict[str, object]],
) -> dict[str, object]:
    linked_count = sum(1 for entry in entry_candidates if entry.get("matched_lnk_stream_candidates"))
    declared_total = max(declared_counts) if declared_counts else 0
    return {
        "has_destlist_stream": has_destlist_stream,
        "declared_entry_count_max": declared_total,
        "entry_candidate_count": entry_candidate_count,
        "declared_count_matches_candidates": bool(declared_total and declared_total == entry_candidate_count),
        "linked_lnk_stream_candidate_count": linked_count,
        "unlinked_destlist_entry_candidate_count": max(entry_candidate_count - linked_count, 0),
        "deleted_or_unlinked_entry_review_available": entry_candidate_count > linked_count,
        "all_candidates_link_to_lnk_stream": bool(entry_candidate_count and linked_count == entry_candidate_count),
        "account_metadata_report_grade": False,
        "deleted_entry_recovery_available": False,
        "report_grade": False,
    }


def unique_stream_starts(destinations: Sequence[Mapping[str, object]]) -> dict[str, int]:
    """Index only the first LNK at offset zero of an unambiguous compound stream."""
    starts: dict[str, int] = {}
    for index, destination in enumerate(destinations):
        name = str(destination.get("stream_name") or "").casefold()
        if name and destination.get("lnk_offset") == 0:
            starts[name] = index if name not in starts else -1
    return {name: index for name, index in starts.items() if index >= 0}


def _comparison_path(path: str) -> PureWindowsPath:
    # Compare extended drive and UNC spellings without rewriting either source.
    if path.startswith("\\\\?\\"):
        if path[4:8].lower() == "unc\\":
            path = "\\\\" + path[8:]
        elif path[5:7] == ":\\":
            path = path[4:]
    return PureWindowsPath(path)


def _same_component(left: str, right: str) -> bool:
    if left == right:
        return True
    for short, long in ((left, right), (right, left)):
        match = re.fullmatch(r"([^ .~]{1,6})~[1-9][0-9]*(\.[^ .]{1,3})?", short)
        if match and len(short.split(".")[0]) <= 8 and "~" not in long:
            stem, dot, extension = long.rpartition(".")
            if not dot:
                stem, extension = long, ""
            suffix = "." + extension[:3] if extension else ""
            return stem.replace(" ", "").replace(".", "").startswith(match[1]) and suffix == (match[2] or "")
    return False


def _ip_host(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _possible_alias(left: PureWindowsPath, right: PureWindowsPath) -> bool:
    """Compare only the two spellings found under one DestList number, without resolving any host."""
    a, b = left.drive.lower(), right.drive.lower()
    parts, other = left.parts[1:], right.parts[1:]
    if a != b:
        if not a.startswith("\\\\"):
            a, b, parts, other = b, a, other, parts
        if not a.startswith("\\\\"):
            return False
        host, _, share = a[2:].partition("\\")
        if not share or host in {"?", "."}:
            return False
        if b.startswith("\\\\"):
            server, _, folder = b[2:].partition("\\")
            if share != folder or server in {"?", "."} or _ip_host(host) == _ip_host(server):
                return False
        elif len(other) == len(parts) + 1:
            # The local path may include the shared folder itself.
            parts = (share, *parts)
    return len(parts) == len(other) and all(_same_component(x.lower(), y.lower()) for x, y in zip(parts, other))


def destlist_path_conflict(entry: Mapping[str, object], destination: Mapping[str, object]) -> bool:
    recorded = str(entry.get("path") or entry.get("path_candidate") or "")
    target = str(destination.get("target_path") or "")
    if not recorded or not target or recorded == target:
        return False
    left, right = _comparison_path(recorded), _comparison_path(target)
    if not left.is_absolute():
        return False
    if right.is_absolute():
        if left == right:
            return False
        number = entry.get("entry_number")
        same_entry = isinstance(number, int) and f"{number:x}" == str(destination.get("stream_name") or "").lower()
        return not (same_entry and _possible_alias(left, right))
    # A relative target has no known base, but a different leaf still contradicts the recorded file.
    return bool(left.name and right.name and right.name != ".." and left.name.lower() != right.name.lower())


def enrich_destinations_with_destlist_candidates(
    destinations: list[dict[str, object]],
    destlist_candidates: object,
) -> None:
    if not isinstance(destlist_candidates, list):
        return
    by_stream: dict[str, list[dict[str, object]]] = {}
    for candidate in destlist_candidates:
        if not isinstance(candidate, dict):
            continue
        # WHY: Multiple offsets of a legacy candidate can refer to the same stream. Keep each offset in the citation.
        names = {
            str(match["stream_name_candidate"]).casefold()
            for match in candidate.get("matched_lnk_stream_candidates", [])
            if isinstance(match, dict) and match.get("stream_name_candidate")
        }
        for name in names:
            by_stream.setdefault(name, []).append(candidate)
    for name, index in unique_stream_starts(destinations).items():
        matches = by_stream.get(name, [])
        if len(matches) != 1:
            continue
        match = matches[0]
        if destlist_path_conflict(match, destinations[index]):
            destinations[index]["destlist_path_conflict"] = True
            continue
        destinations[index].update(
            {
                "destlist_entry_index_candidate": match.get("index"),
                "destlist_entry_offset_candidate": match.get("entry_offset"),
                "destlist_path_candidate": match.get("path_candidate", ""),
                "destlist_hostname_candidates": match.get("hostname_candidates", []),
                "destlist_filetime_candidates": match.get("filetime_candidates", []),
                "destlist_validation_status": match.get("validation_status", ""),
                "destlist_layout_candidate": match.get("layout_candidate", ""),
                "destlist_entry_citation": match.get("destlist_entry_citation", {}),
            }
        )
