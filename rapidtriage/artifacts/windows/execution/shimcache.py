"""ShimCache (AppCompatCache) decoding and records from SYSTEM hives."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..common import build_forensic_review
from ..registry import read_u16, read_u32, read_u64
from ..registry.values import filetime_to_iso_ticks
from .constants import (
    EXECUTION_NATIVE_CAPABILITIES,
    MAX_NATIVE_SHIMCACHE_SCAN_BYTES,
    PARSER_VERSION,
    PROVIDER_NAME,
    SHIMCACHE_ENTRY_META_LEN,
    SHIMCACHE_MAX_ENTRIES,
    SHIMCACHE_WIN8_STATS_SIZE,
    SHIMCACHE_WIN10_STATS_SIZE,
    STRING_CANDIDATE_LIMIT,
    SYSTEM_HIVE_NAME,
)
from .hives import collect_hive_records, decode_native_hive, native_control_sets
from .review import (
    execution_analyst_review_profile,
    execution_commercial_uplift_evidence,
    execution_core_accuracy_gates,
)
from .shimcache_evidence import (
    collect_shimcache_candidate_clusters,
    shimcache_entry_evidence,
    shimcache_execution_caveat_profile,
    shimcache_layout_profile,
    shimcache_report_citation_manifest,
    shimcache_row_cluster_evidence,
    shimcache_row_manifest,
)
from .string_scan import (
    cluster_texts,
    iter_registry_like_string_occurrences,
    string_candidate_fields,
)
from .validation import (
    execution_correlation_targets,
    execution_path_risk_flags,
    execution_report_grade_assessment,
    execution_risk_flags,
    execution_validation_matrix,
)


def collect_native_shimcache_system_hives(root: Path) -> Iterable[ArtifactRecord]:
    return collect_hive_records(root, SYSTEM_HIVE_NAME, build_native_shimcache_records)


def build_native_shimcache_records(path: Path, *, hive: object = None) -> Iterable[ArtifactRecord]:
    try:
        stat_result = path.stat()
        with path.open("rb") as handle:
            blob = handle.read(min(stat_result.st_size, MAX_NATIVE_SHIMCACHE_SCAN_BYTES))
    except OSError:
        return

    source_hashes = file_hashes(path)
    schema_rows, schema_decode_profile = decode_shimcache_schema(path if hive is None else hive)
    # String pivots are a fallback only: skipped when the structural decode produced rows.
    occurrences = [] if schema_rows else list(iter_registry_like_string_occurrences(blob))
    clusters = collect_shimcache_candidate_clusters(occurrences)
    for index, schema_row in enumerate(schema_rows):
        record = build_shimcache_schema_entry_record(path, source_hashes, schema_row, index)
        if not index:
            record.details["schema_decode_profile"] = schema_decode_profile
        yield record
    for index, cluster in enumerate(clusters[:STRING_CANDIDATE_LIMIT]):
        yield build_shimcache_string_candidate_record(
            path,
            source_hashes,
            cluster,
            index,
            candidate_total=len(clusters),
            schema_decode_profile=schema_decode_profile,
        )


def build_shimcache_string_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    cluster: Mapping[str, object],
    index: int,
    *,
    candidate_total: int,
    schema_decode_profile: Mapping[str, object],
) -> ArtifactRecord:
    """A program path found only as a string of a SYSTEM hive without decodable AppCompatCache rows."""
    source_path = str(path.resolve())
    source_format = "system-hive-native-shimcache-scan"
    source_key = ""
    executable_path = str(cluster.get("executable_path") or "")
    source_offset = int(cluster.get("source_offset") or 0)
    # WHY: evidence attribution: strings of a whole-hive scan have no cache position and no time of their own.
    cache_order = None
    timestamp = ""
    timestamp_source = "not_available_native_string_pivot"
    metadata_candidates = cluster_texts(cluster, "nearby_metadata_candidates")
    risk_flags = execution_risk_flags("shimcache-entry", executable_path, {})
    validation_checks = {
        "has_executable_path": bool(executable_path),
        "has_native_binary_path_candidates": True,
        "has_source_offsets": True,
        "has_cache_order": False,
        "has_timestamp_candidate": False,
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": False,
        "correlation_targets": execution_correlation_targets("shimcache-entry"),
        "has_source_offset": cluster.get("source_offset") is not None,
        "has_nearby_metadata_candidates": bool(metadata_candidates),
    }
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#8"],
        extra_blockers=["native-appcompatcache-layout-decoding-required", "os-build-layout-validation-required"],
    )
    row_cluster_evidence = shimcache_row_cluster_evidence(cluster)
    layout_profile = shimcache_layout_profile(
        source_format=source_format,
        source_key=source_key,
        executable_path=executable_path,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        source_offset=source_offset,
        cache_order=cache_order,
        nearby_metadata_candidates=metadata_candidates,
        decoded_values={},
    )
    manifest = shimcache_row_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        source_format=source_format,
        source_key=source_key,
        source_index=index,
        executable_path=executable_path,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        source_offset=source_offset,
        cache_order=cache_order,
        row_cluster_evidence=row_cluster_evidence,
        layout_profile=layout_profile,
        report_grade=report_grade,
    )
    core_accuracy_gates = execution_core_accuracy_gates(
        "shimcache-entry",
        {
            "source_path": source_path,
            "source_hashes": source_hashes,
            "source_index": index,
            "source_format": source_format,
            "executable_path": executable_path,
            "timestamp": timestamp,
            "source_offset": source_offset,
            "cache_order": cache_order,
            "shimcache_row_manifest_hash": manifest["manifest_sha256"],
            "validation_checks": validation_checks,
        },
    )
    citation_manifest = shimcache_report_citation_manifest(
        source_path=source_path,
        source_hashes=source_hashes,
        source_format=source_format,
        source_key=source_key,
        source_index=index,
        executable_path=executable_path,
        timestamp=timestamp,
        timestamp_source=timestamp_source,
        source_offset=source_offset,
        cache_order=cache_order,
        row_cluster_evidence=row_cluster_evidence,
        report_grade=report_grade,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="shimcache-string-candidate",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-shimcache-native-system-hive-scan",
            **string_candidate_fields(candidate_total),
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-system-hive-string-pivot",
            "reportability": "review",
            "source_path": source_path,
            "source_format": source_format,
            "source_hashes": source_hashes,
            "source_index": index,
            "source_offset": source_offset,
            "source_encoding": cluster.get("source_encoding", ""),
            "executable_path": executable_path,
            "nearby_timestamp_candidates": cluster_texts(cluster, "timestamp_candidates"),
            "nearby_metadata_candidates": metadata_candidates,
            "shimcache_evidence": shimcache_entry_evidence(
                key=source_key,
                executable_path=executable_path,
                timestamp=timestamp,
                timestamp_source=timestamp_source,
                decoded_values={},
                source_format=source_format,
                source_offset=source_offset,
                cache_order=cache_order,
                nearby_metadata_candidates=metadata_candidates,
            ),
            "shimcache_layout_profile": layout_profile,
            "shimcache_row_manifest": manifest,
            "shimcache_row_manifest_hash": manifest["manifest_sha256"],
            "shimcache_execution_caveat_profile": shimcache_execution_caveat_profile(
                validation_checks=validation_checks,
                report_grade=report_grade,
                executable_path=executable_path,
                timestamp=timestamp,
                source_format=source_format,
            ),
            "shimcache_report_citation_manifest": citation_manifest,
            "shimcache_report_citation_manifest_hash": citation_manifest["manifest_sha256"],
            "shimcache_binary_decode": schema_decode_profile,
            "parser_confidence": float(cluster.get("parser_confidence") or 0.52),
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "core_accuracy_gates": core_accuracy_gates,
            "commercial_uplift_evidence": execution_commercial_uplift_evidence(
                "shimcache-entry",
                {
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "source_format": source_format,
                    "shimcache_row_manifest_hash": manifest["manifest_sha256"],
                    "execution_validation_matrix": validation_matrix,
                    "execution_report_grade_assessment": report_grade,
                },
            ),
            "execution_analyst_review_profile": execution_analyst_review_profile(
                artifact_type="shimcache-entry",
                source_format=source_format,
                validation_checks=validation_checks,
                report_grade=report_grade,
                risk_flags=risk_flags,
                evidence_fields={
                    "executable_path": executable_path,
                    "source_offset": source_offset,
                    "nearby_metadata_candidates": metadata_candidates,
                },
            ),
            "execution_native_capabilities": EXECUTION_NATIVE_CAPABILITIES,
            "execution_caveat": "Presence in ShimCache is not proof the executable ran.",
            "validation_guidance": "The hive scan finds path strings anywhere in the SYSTEM hive; they are not tied to the AppCompatCache value. Validate OS build layout and trusted parser parity before report-grade use.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": risk_flags,
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 10),
            "raw_preview": executable_path,
        },
    )


# WHY: header format: the first DWORD is the header size, where the first entry starts (winreg-kb "Application compatibility
# cache"); size and entry signature tell the release. A signature at 0x80 alone can be a later entry of a Windows 10 cache.
SHIMCACHE_LAYOUTS = {
    (SHIMCACHE_WIN8_STATS_SIZE, b"00ts"): "win8",
    (SHIMCACHE_WIN8_STATS_SIZE, b"10ts"): "win8.1",
    (SHIMCACHE_WIN10_STATS_SIZE, b"10ts"): "win10",
    (SHIMCACHE_WIN10_STATS_SIZE + 4, b"10ts"): "win10-creators-update",
}
# WHY: header format: only the Windows 10 and 11 headers count their entries (winreg-kb; AppCompatCacheParser ``ExpectedEntries``).
WIN10_ENTRY_COUNT_OFFSETS = {"win10": 0x24, "win10-creators-update": 0x28}


def layout_behind_damaged_header(data: bytes, header_size: int) -> tuple[int, str] | None:
    """``(offset, format)`` of the first entry of a cache whose first DWORD names no layout, by the entry signature.

    WHY: format: a later Windows 10 entry can start at 0x80, so the lowest offset wins, and a Windows 10 header size rules
    out Windows 8.1, whose entries have the same signature."""
    for (offset, signature), name in sorted(SHIMCACHE_LAYOUTS.items()):
        if data[offset : offset + 4] == signature and not (name == "win8.1" and (header_size, b"10ts") in SHIMCACHE_LAYOUTS):
            return offset, name
    return None


class EntryTableLayout(NamedTuple):
    """Fixed-size entry of the Windows 2003 to Windows 7 caches: u16 path size, u16 maximum size, then these offsets."""

    bits: int
    entry_size: int
    path_offset_at: int
    time_at: int
    flags_at: int


# WHY: format identification: signature -> name, header size and entry layouts (winreg-kb, AppCompatCacheParser ``EntryTable.cs``).
SHIMCACHE_ENTRY_TABLES = {
    0xBADC0FFE: ("nt5.2", 8, (EntryTableLayout(64, 32, 8, 16, 24), EntryTableLayout(32, 24, 4, 8, 16))),
    0xBADC0FEE: ("nt6.1", 128, (EntryTableLayout(64, 48, 8, 16, 24), EntryTableLayout(32, 32, 4, 8, 16))),
}
WINXP_HEADER_SIZE = 400
WINXP_LRU_OFFSET = 16
WINXP_SLOT_SIZE = 552
WINXP_PATH_BYTES = 528


def table_path_bounds(data: bytes, at: int, layout: EntryTableLayout) -> tuple[int, int, int]:
    """``(path size, maximum path size, path offset)`` of the table entry at ``at``."""
    offset_at = at + layout.path_offset_at
    offset = int.from_bytes(data[offset_at : offset_at + layout.bits // 8], "little")
    return read_u16(data, at), read_u16(data, at + 2), offset


def detect_entry_table_layout(
    data: bytes, header_size: int, count: int, layouts: Sequence[EntryTableLayout]
) -> tuple[EntryTableLayout, int] | None:
    """``(layout, entries in the table)``: the layout under which the first readable entry points at a path behind the
    table (32 and 64 bit share the signature). A header count larger than the table is answered by
    :func:`entries_before_paths`."""
    for index in range(count):
        for layout in layouts:
            at = header_size + index * layout.entry_size
            if at + layout.entry_size > len(data):
                continue
            size, maximum, offset = table_path_bounds(data, at, layout)
            table_end = header_size + count * layout.entry_size
            if size and size % 2 == 0 and maximum >= size and table_end <= offset <= len(data) - size:
                return layout, count
        if header_size + index * layouts[-1].entry_size >= len(data):
            break
    for layout in layouts:
        entries = entries_before_paths(data, header_size, count, layout)
        if entries:
            return layout, entries
    return None


def entries_before_paths(data: bytes, header_size: int, count: int, layout: EntryTableLayout) -> int:
    """Entries of a table whose header ``count`` reaches past its first path: the table ends at the lowest path offset.

    WHY: a header count that is too high (a cache copied while it was rewritten) moves the computed table end behind
    the paths, though entries and paths are intact; 0 when no entry points at a path behind itself."""
    lowest = len(data)
    for index in range(count):
        at = header_size + index * layout.entry_size
        if at + layout.entry_size > lowest:
            break
        size, maximum, offset = table_path_bounds(data, at, layout)
        if size and size % 2 == 0 and maximum >= size and at + layout.entry_size <= offset <= len(data) - size:
            lowest = min(lowest, offset)
    if lowest == len(data):
        return 0
    return min(count, (lowest - header_size) // layout.entry_size)


def decode_entry_table_cache(
    data: bytes, profile: dict[str, object], name: str, header_size: int, layouts: Sequence[EntryTableLayout]
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Windows 2003, Vista, 2008 (``nt5.2``) and Windows 7, 2008 R2 (``nt6.1``): entry table, paths behind it."""
    count = read_u32(data, 4)
    profile.update(format=name, expected_entry_count=count)
    detected = detect_entry_table_layout(data, header_size, count, layouts)
    if detected is None:
        profile["decode_status"] = "entry-layout-undetermined" if count else "no-entries"
        return [], profile
    layout, table_count = detected
    profile["entry_bits"] = layout.bits
    profile["decode_status"] = "decoded"
    if table_count < count:
        profile["decode_status"] = "fewer-entries-than-header"
        profile["stopped_at_offset"] = header_size + table_count * layout.entry_size
    entries: list[dict[str, object]] = []
    words: list[tuple[int, int]] = []
    for index in range(min(table_count, SHIMCACHE_MAX_ENTRIES)):
        at = header_size + index * layout.entry_size
        if at + layout.entry_size > len(data):
            profile["decode_status"] = "entry-table-out-of-bounds"
            profile["stopped_at_offset"] = at
            break
        size, _maximum, offset = table_path_bounds(data, at, layout)
        readable = size % 2 == 0 and size <= _maximum and header_size + table_count * layout.entry_size <= offset <= len(data) - size
        entries.append(
            {
                "cache_order": index,
                "entry_offset": at,
                "path": data[offset : offset + size].decode("utf-16le", errors="replace") if readable else "",
                "last_mod_date": filetime_to_iso_ticks(read_u64(data, at + layout.time_at)),
                "entry_decode_status": "decoded" if readable else "path-out-of-bounds",
            }
        )
        words.append((read_u32(data, at + layout.flags_at), read_u32(data, at + layout.flags_at + 4)))
    # WHY: format ambiguity: Windows 2003 stores the file size where Vista and 2008 store insertion and shim flags. Vista
    # uses the two low flag bits only, so one larger value means sizes (ShimCacheParser); all zero says neither.
    # One entry alone can be a file of 1-3 bytes, a table of them cannot.
    if name == "nt5.2" and any(low > 3 for low, _high in words):
        profile["flag_words"] = "file-size"
        for entry, (low, high) in zip(entries, words, strict=True):
            entry["size_bytes"] = low | high << 32
    elif name == "nt6.1" or any(high or (low and len(words) > 1) for low, high in words):
        profile["flag_words"] = "insertion-and-shim-flags"
        for entry, (low, _high) in zip(entries, words, strict=True):
            entry["exec_flag"] = bool(low & 0x2)
            entry["exec_flag_source"] = "insertion-flag-0x2"
    else:
        profile["flag_words"] = "undetermined"
    profile["entry_count"] = len(entries)
    profile["truncated_by_cap"] = table_count > SHIMCACHE_MAX_ENTRIES
    return entries, profile


def decode_winxp_cache(
    data: bytes, profile: dict[str, object]
) -> tuple[list[dict[str, object]], dict[str, object]]:
    """32 bit Windows XP: slot numbers in the header, most recently updated first, then 552 byte slots."""
    count = read_u32(data, 8)
    room = (WINXP_HEADER_SIZE - WINXP_LRU_OFFSET) // 4
    profile.update(format="winxp", expected_entry_count=count, decode_status="decoded" if count else "no-entries")
    if count > room:
        profile["decode_status"] = "lru-count-out-of-bounds"
        count = room
    entries: list[dict[str, object]] = []
    seen: set[int] = set()
    for order in range(count):
        lru_at = WINXP_LRU_OFFSET + order * 4
        if lru_at + 4 > len(data):
            profile["decode_status"] = "entry-table-out-of-bounds"
            profile["stopped_at_offset"] = lru_at
            break
        slot = read_u32(data, lru_at)
        at = WINXP_HEADER_SIZE + slot * WINXP_SLOT_SIZE
        entry: dict[str, object] = {"cache_order": order, "entry_offset": at, "path": ""}
        entries.append(entry)
        if slot in seen or at + WINXP_PATH_BYTES > len(data):
            entry["entry_offset"] = lru_at
            entry["entry_decode_status"] = "slot-repeated" if slot in seen else "slot-out-of-bounds"
            continue
        seen.add(slot)
        path = data[at : at + WINXP_PATH_BYTES].decode("utf-16le", errors="replace")
        entry["path"] = path.partition("\0")[0]
        if at + WINXP_SLOT_SIZE > len(data):
            entry["entry_decode_status"] = "partial-slot"
            if at + WINXP_PATH_BYTES + 8 <= len(data):
                entry["last_mod_date"] = filetime_to_iso_ticks(read_u64(data, at + WINXP_PATH_BYTES))
            if at + WINXP_PATH_BYTES + 16 <= len(data):
                entry["size_bytes"] = read_u64(data, at + WINXP_PATH_BYTES + 8)
            continue
        entry["last_mod_date"] = filetime_to_iso_ticks(read_u64(data, at + WINXP_PATH_BYTES))
        entry["size_bytes"] = read_u64(data, at + WINXP_PATH_BYTES + 8)
        entry["cache_entry_updated_at"] = filetime_to_iso_ticks(read_u64(data, at + WINXP_PATH_BYTES + 16))
    profile["entry_count"] = len(entries)
    return entries, profile


WIN10_EXECUTED_TAG = 0x100


def win10_data_tags(data: bytes, size: int) -> set[int] | None:
    """Tags of a Windows 10/11 entry's data (4 byte aligned records of tag, size, value); None when a record does not fit."""
    if size > len(data):
        return None
    tags: set[int] = set()
    position = 0
    while position < size:
        value_end = position + 8 + read_u32(data, position + 4)
        if position + 8 > size or value_end > size:
            return None
        tags.add(read_u32(data, position))
        position = value_end + 3 & ~3
    return tags


def decode_shimcache_value_data(data: bytes) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"format": "unknown", "value_size": len(data)}
    if len(data) < 16:
        profile["decode_status"] = "value-too-small"
        return [], profile
    magic = int.from_bytes(data[0:4], "little")
    if magic == 0xDEADBEEF:
        return decode_winxp_cache(data, profile)
    if magic in SHIMCACHE_ENTRY_TABLES:
        return decode_entry_table_cache(data, profile, *SHIMCACHE_ENTRY_TABLES[magic])
    position = magic
    layout = SHIMCACHE_LAYOUTS.get((position, data[position : position + 4]))
    if layout == "win8.1":
        earlier = layout_behind_damaged_header(data, magic)
        if earlier and earlier[0] < position:
            first = earlier[0]
            if first + 12 + read_u32(data, first + 8) == position:
                layout = None
    if layout is None:
        profile["magic_hex"] = hex(magic)
        found = layout_behind_damaged_header(data, magic)
        if found is None:
            profile["decode_status"] = "unrecognized-magic"
            return [], profile
        position, layout = found
        profile["header_status"] = "header-size-damaged"
        profile["header_note_ko"] = (
            f"캐시 헤더 손상: 헤더 크기 값({magic:#x})이 알려진 형식과 맞지 않아 {position:#x} 위치의 항목 서명으로 형식({layout})을 "
            "정했습니다. 항목 값은 기록된 그대로이며, 다른 도구로 확인하십시오."
        )
    profile["format"] = layout

    entries: list[dict[str, object]] = []
    order = 0
    while position + SHIMCACHE_ENTRY_META_LEN <= len(data) and order < SHIMCACHE_MAX_ENTRIES:
        entry_magic = data[position : position + 4]
        if entry_magic not in {b"00ts", b"10ts"}:
            # WHY: format rule: Windows leaves the unused end of the value zero; that is the end of the cache, not damage.
            if not any(data[position:]):
                break
            profile["decode_status"] = "entry-magic-mismatch"
            profile["stopped_at_offset"] = position
            return entries, profile
        crc32 = read_u32(data, position + 4)
        entry_len = read_u32(data, position + 8)
        entry_start = position + SHIMCACHE_ENTRY_META_LEN
        if entry_len <= 0 or entry_start + entry_len > len(data):
            profile["decode_status"] = "entry-length-out-of-bounds"
            profile["stopped_at_offset"] = position
            return entries, profile
        body = data[entry_start : entry_start + entry_len]
        path_len = int.from_bytes(body[0:2], "little")
        if 2 + path_len > entry_len:
            # WHY: format rule: the path lies inside its entry; other bytes are not a path, but the entry size still leads on.
            entries.append(
                {
                    "cache_order": order,
                    "entry_offset": position,
                    "path": "",
                    "crc32": crc32,
                    "entry_decode_status": "path-length-out-of-bounds",
                }
            )
            order += 1
            position = entry_start + entry_len
            continue
        path = body[2 : 2 + path_len].decode("utf-16le", errors="replace") if path_len else ""
        entry: dict[str, object] = {
            "cache_order": order,
            "entry_offset": position,
            "path": path,
            "crc32": crc32,
        }
        cursor = 2 + path_len
        if profile["format"] in {"win8", "win8.1"}:
            package_len = int.from_bytes(body[cursor : cursor + 2], "little") if cursor + 2 <= len(body) else 0
            cursor += 2 + package_len
            if cursor + 16 <= len(body):
                # WHY: entry format: insertion flags, shim flags (4 bytes each), then the last modified FILETIME.
                entry["exec_flag"] = bool(read_u32(body, cursor) & 0x2)
                entry["exec_flag_source"] = "insertion-flag-0x2"
                entry["last_mod_date"] = filetime_to_iso_ticks(int.from_bytes(body[cursor + 8 : cursor + 16], "little"))
        else:
            if cursor + 8 <= len(body):
                entry["last_mod_date"] = filetime_to_iso_ticks(read_u64(body, cursor))
            if cursor + 12 <= len(body):
                tags = win10_data_tags(body[cursor + 12 :], read_u32(body, cursor + 8))
                if tags is not None:
                    entry["exec_flag"] = WIN10_EXECUTED_TAG in tags
                    entry["exec_flag_source"] = "entry-data-tag-0x100"
            fields = path.split("\t")
            if len(fields) == 7:
                # WHY: record format: a packaged app has tab separated package fields where other entries have the path.
                entry["packaged_app"] = f"{fields[4]}_{fields[5]}"
        entries.append(entry)
        order += 1
        position = entry_start + entry_len
    profile["decode_status"] = "decoded" if entries else "no-entries"
    count_offset = WIN10_ENTRY_COUNT_OFFSETS.get(str(profile["format"]))
    if count_offset is not None:
        profile["expected_entry_count"] = read_u32(data, count_offset)
        if order < profile["expected_entry_count"]:
            profile["decode_status"] = "fewer-entries-than-header"
            profile["stopped_at_offset"] = position
    profile["entry_count"] = len(entries)
    profile["truncated_by_cap"] = order >= SHIMCACHE_MAX_ENTRIES and position < len(data)
    return entries, profile


def decode_shimcache_schema(blob: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    return decode_native_hive(blob, decode_shimcache_schema_native)


def win32_path(stored: str) -> str:
    """Windows XP to 7 store NT paths: ``\\??\\C:\\a.exe`` is ``C:\\a.exe``, ``\\??\\UNC\\server`` is ``\\\\server``."""
    if not stored.startswith("\\??\\"):
        return stored
    path = stored[4:]
    return "\\" + path[3:] if path[:4].upper() == "UNC\\" else path


def build_shimcache_schema_entry_record(
    path: Path,
    source_hashes: Mapping[str, str],
    row: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    stored_path = str(row.get("executable_path") or "")
    executable_path = "" if row.get("packaged_app") else win32_path(stored_path)
    timestamp = str(row.get("last_mod_date") or "")
    header_damaged = bool(row.get("cache_header_status"))
    validation_checks = {
        "has_executable_path": bool(executable_path),
        "has_cache_order": True,
        "has_timestamp_candidate": bool(timestamp),
        "has_source_offset": bool(row.get("entry_offset") is not None),
        "has_value_cell_offset": bool(row.get("value_cell_offset")),
        "requires_correlation": True,
        "requires_second_parser_validation": True,
        "native_binary_layout_decoding_available": True,
        "correlation_targets": execution_correlation_targets("shimcache-entry"),
    }
    source_path = str(path.resolve())
    validation_matrix = execution_validation_matrix(validation_checks)
    report_grade = execution_report_grade_assessment(
        validation_matrix,
        validation_required=True,
        gap_ids=["#8"],
        extra_blockers=["shimcache-entry-semantic-validation-required", "os-build-layout-validation-required"],
    )
    source_key = (
        f"SYSTEM\\{row.get('control_set')}\\Control\\Session Manager\\{row.get('cache_key', 'AppCompatCache')}"
        if row.get("control_set")
        else "SYSTEM\\ControlSet*\\Control\\Session Manager\\AppCompatCache"
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="shimcache-schema-entry",
        path=source_path,
        supported=True,
        details={
            "parser": "windows-shimcache-schema-entry",
            "parser_version": PARSER_VERSION,
            "coverage_status": "native-binary-decode",
            "reportability": "review",
            "source_path": source_path,
            "source_format": "system-hive-native-shimcache-decode",
            "source_hashes": dict(source_hashes),
            "source_key": source_key,
            "source_index": index,
            "control_set": row.get("control_set", ""),
            "key_cell_offset": row.get("key_cell_offset", 0),
            "value_cell_offset": row.get("value_cell_offset", 0),
            "entry_offset": row.get("entry_offset", 0),
            "value_format": row.get("value_format", ""),
            "cache_order": row.get("cache_order", index),
            "executable_path": executable_path,
            "timestamp": timestamp,
            "timestamp_source": "native-shimcache-entry-filetime" if timestamp else "not_present_in_entry",
            "timestamp_label": "file_last_modified" if timestamp else "",
            "timestamp_semantics": "ShimCache 항목의 파일 최종 수정 시각(실행 시각 아님)",
            "packaged_app": row.get("packaged_app", ""),
            "exec_flag": row.get("exec_flag", ""),
            "exec_flag_source": row.get("exec_flag_source", ""),
            "size_bytes": row.get("size_bytes", ""),
            "cache_entry_updated_at": row.get("cache_entry_updated_at", ""),
            "entry_decode_status": row.get("entry_decode_status", ""),
            # WHY: evidence completeness: a cache that stops at a damaged entry has more entries than rows.
            "cache_decode_status": row.get("cache_decode_status", ""),
            "cache_stopped_at_offset": row.get("cache_stopped_at_offset", ""),
            **(
                {"cache_header_status": row["cache_header_status"], "cache_header_note_ko": row["cache_header_note_ko"]}
                if header_damaged
                else {}
            ),
            "key_last_written_at": row.get("key_last_written_at", ""),
            "native_binary_layout_decoding_available": True,
            "evidence_strength": "program-presence-not-proof-of-execution",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#8",
                artifact_goal="ShimCache entry reconstruction",
                primary_evidence=[
                    f"path={executable_path}" if executable_path else "",
                    f"cache_order={row.get('cache_order', '')}",
                    f"last_mod_date={timestamp}" if timestamp else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "ShimCache presence proves the file was shimmed/checked, not that it executed",
                    "entry order and last-mod semantics require trusted-tool confirmation",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": [
                *execution_risk_flags("shimcache-entry", executable_path, {}),
                *(["shimcache-header-damaged"] if header_damaged else []),
            ],
            "risk_score": min(100, len(execution_path_risk_flags(executable_path)) * 25 + 10),
            "raw_preview": stored_path,
        },
    )


def decode_shimcache_schema_native(hive: object) -> tuple[list[dict[str, object]], dict[str, object]]:
    profile: dict[str, object] = {"decode_status": "no-key", "values_seen": 0, "reader": "native-regf-tree-walk"}
    rows: list[dict[str, object]] = []
    for control_set in native_control_sets(hive):
        # WHY: format rule: 32 bit Windows XP keeps the cache under AppCompatibility, later versions under AppCompatCache.
        for cache_key in ("AppCompatCache", "AppCompatibility"):
            node = hive.open_key(rf"Control\Session Manager\{cache_key}", start=control_set)  # type: ignore[attr-defined]
            value = hive.value(node, "AppCompatCache") if node is not None else None  # type: ignore[attr-defined]
            if value is None:
                continue
            profile["values_seen"] = int(profile["values_seen"]) + 1
            entries, value_profile = decode_shimcache_value_data(hive.value_bytes(value))  # type: ignore[attr-defined]
            profile[f"decode_{control_set.name}_{cache_key}"] = value_profile
            profile[f"decode_{control_set.name}"] = value_profile  # type: ignore[attr-defined]
            for entry in entries:
                rows.append(
                    {
                        "control_set": str(control_set.name),  # type: ignore[attr-defined]
                        "cache_key": cache_key,
                        "key_cell_offset": 4096 + int(node.offset or 0),  # type: ignore[attr-defined]
                        "value_cell_offset": 4096 + int(value.offset or 0),  # type: ignore[attr-defined]
                        "value_format": value_profile.get("format", ""),
                        "cache_order": entry.get("cache_order", 0),
                        "entry_offset": entry.get("entry_offset", 0),
                        "executable_path": entry.get("path", ""),
                        "last_mod_date": entry.get("last_mod_date", ""),
                        "packaged_app": entry.get("packaged_app", ""),
                        "exec_flag": entry.get("exec_flag", ""),
                        "exec_flag_source": entry.get("exec_flag_source", ""),
                        "size_bytes": entry.get("size_bytes", ""),
                        "cache_entry_updated_at": entry.get("cache_entry_updated_at", ""),
                        "entry_decode_status": entry.get("entry_decode_status", "decoded"),
                        "cache_decode_status": value_profile.get("decode_status", ""),
                        "cache_stopped_at_offset": value_profile.get("stopped_at_offset", ""),
                        "cache_header_status": value_profile.get("header_status", ""),
                        "cache_header_note_ko": value_profile.get("header_note_ko", ""),
                        "key_last_written_at": node.last_written_at,  # type: ignore[attr-defined]
                    }
                )
    profile["decode_status"] = "decoded" if rows else "no-decodable-rows"
    profile["schema_row_count"] = len(rows)
    return rows, profile
