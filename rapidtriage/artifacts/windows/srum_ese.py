from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from itertools import islice
from pathlib import Path

from ...core.text_runs import ascii_runs
from .ese import (
    ESE_SCAN_READ_SIZE,
    URL_RE,
    WINDOWS_PATH_RE,
    iter_utf16le_runs,
    read_prefix,
)
from .ese_native import PAGE_CHECKSUM_MISMATCH, EseDatabase, EseTable

ESE_PAGE_SIZES = {2048, 4096, 8192, 16384, 32768}
SRUM_NATIVE_DECODE_MAX_BYTES = 512 * 1024 * 1024
# Locations listed per decode; the counts always cover every undecodable record
# (each one is also emitted as a schema row carrying its marker and offset).
SRUM_UNDECODABLE_RECORD_LOCATION_CAP = 100
SRUM_ROW_CLUSTER_WINDOW_BYTES = 4096
SID_RE = re.compile(r"\bS-\d(?:-\d+){2,}\b")
ISO_TIMESTAMP_RE = re.compile(r"\b20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?\b")
KEY_VALUE_RE = re.compile(r"(?i)\b([a-z][a-z0-9_ -]{1,40})\s*[:=]\s*(.*?)(?=\s+[a-z][a-z0-9_ -]{1,40}\s*[:=]|[;,|]|$)")

SRUM_TABLE_FAMILY_MARKERS: dict[str, tuple[str, ...]] = {
    "network-usage": (
        "networkusage",
        "network usage",
        "network data",
        "bytesreceived",
        "bytesrecvd",
        "bytes received",
        "bytessent",
        "bytes sent",
        "interfaceluid",
        "networkprofile",
    ),
    "app-resource": (
        "appresource",
        "app resource",
        "applicationresource",
        "application",
        "cputime",
        "cpu time",
    ),
    "energy": (
        "energyusage",
        "energy usage",
        "energy",
        "battery",
        "foregroundcycle",
    ),
    "user": (
        "usersid",
        "user sid",
        "username",
        "user name",
        "user",
    ),
}


def analyze_srudb_native(path: Path, *, ese_header: Mapping[str, object]) -> dict[str, object]:
    blob = read_prefix(path, ESE_SCAN_READ_SIZE)
    string_hits = list(islice(unique_string_hits(iter_printable_string_hits(blob)), 400))
    table_candidates = build_srum_table_candidates(string_hits)
    row_candidates = build_srum_row_candidates(string_hits)
    ese_decode = decode_srudb_ese_catalog(path)
    return {
        "native_srudb_validation": build_srudb_validation(path, ese_header, blob, ese_decode=ese_decode),
        "native_string_hit_count": len(string_hits),
        "native_srum_table_candidates": table_candidates,
        "native_srum_row_candidates": row_candidates,
        "native_ese_catalog": ese_decode,
    }


def _split_losses(losses: list[dict[str, object]]) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """``(pages not read, pages read although their checksum does not hold)``."""
    damaged = [loss for loss in losses if loss["reason"] == PAGE_CHECKSUM_MISMATCH]
    return [loss for loss in losses if loss["reason"] != PAGE_CHECKSUM_MISMATCH], damaged


def decode_srudb_ese_catalog(path: Path, *, max_bytes: int = SRUM_NATIVE_DECODE_MAX_BYTES) -> dict[str, object]:
    try:
        stat_result = path.stat()
    except OSError:
        return {"decode_status": "unreadable", "tables": [], "table_count": 0, "total_rows": 0}
    if stat_result.st_size > max_bytes:
        return {
            "decode_status": "size-bound-skipped",
            "tables": [],
            "table_count": 0,
            "total_rows": 0,
            "file_size": stat_result.st_size,
        }
    try:
        blob = path.read_bytes()
    except OSError:
        return {"decode_status": "unreadable", "tables": [], "table_count": 0, "total_rows": 0}
    db = EseDatabase(blob)
    # Page references the catalog bootstrap itself could not read.
    loss_locations, damaged_locations = _split_losses(
        [{"table": "", "scope": "catalog", **loss} for loss in db.page_failure_locations()]
    )
    tables: list[dict[str, object]] = []
    total_rows = 0
    for table in db.tables:
        failure_start = len(db.page_failures)
        record_failure_start = len(db.record_failures)
        count = sum(1 for _ in db.iter_table_rows(table))
        losses, damaged = _split_losses(db.page_failure_locations(failure_start))
        undecodable = db.record_failure_locations(record_failure_start)
        root_lost = any(loss["page_number"] == table.root_page for loss in losses)
        tables.append(
            {
                "name": table.name,
                "root_page": table.root_page,
                "column_count": len(table.columns),
                # Undecodable records are counted here too: each is still
                # emitted at its location with a record-structure-invalid marker.
                "row_count": count,
                "lv_root_page": table.lv_root_page,
                # A catalog record of this table could not be decoded: its
                # column set may be incomplete (rows carry table-catalog-incomplete).
                "walk_status": (
                    "root-page-unreadable"
                    if root_lost
                    else "catalog-incomplete"
                    if table.catalog_incomplete
                    else "partial"
                    if losses or undecodable
                    else PAGE_CHECKSUM_MISMATCH
                    if damaged
                    else "complete"
                ),
                "catalog_incomplete": list(table.catalog_incomplete),
                "unreadable_pages": losses,
                "damaged_pages": damaged,
                "undecodable_record_count": len(undecodable),
                "undecodable_records": undecodable[:SRUM_UNDECODABLE_RECORD_LOCATION_CAP],
            }
        )
        loss_locations.extend({"table": table.name, "scope": "table", **loss} for loss in losses)
        damaged_locations.extend({"table": table.name, "scope": "table", **loss} for loss in damaged)
        total_rows += count
    record_failures = db.record_failure_locations()
    # Catalog record failures are already in db.errors.
    errors = list(db.errors) + [
        f"{loss['scope']}-page-unreadable:{loss['table'] or '-'}:page={loss['page_number']}"
        f":{loss['reason']}:offset={loss['declared_file_offset']}:file_size={loss['file_size']}"
        for loss in loss_locations
    ] + [
        f"{loss['scope']}-{PAGE_CHECKSUM_MISMATCH}:{loss['table'] or '-'}:page={loss['page_number']}:offset={loss['declared_file_offset']}"
        for loss in damaged_locations
    ] + [
        f"table-record-undecodable:{failure['table']}:page={failure['page_number']}:tag={failure['tag_number']}"
        f":{failure['reason']}:offset={failure['record_file_offset']}"
        for failure in record_failures[:SRUM_UNDECODABLE_RECORD_LOCATION_CAP]
        if failure["scope"] == "table"
    ]
    if not db.tables:
        decode_status = "no-tables"
    elif (
        loss_locations
        or damaged_locations
        or db.suspect_pages
        or record_failures
        or db.catalog_anomalies
        or any(table.catalog_incomplete for table in db.tables)
    ):
        decode_status = "partial"
    else:
        decode_status = "decoded"
    return {
        "decode_status": decode_status,
        "page_size": db.page_size,
        "page_count": db.page_count,
        "file_size": len(blob),
        "pages_read": db.pages_read_count,
        "unreadable_page_count": len({loss["page_number"] for loss in loss_locations}),
        "cut_page_count": db.cut_page_count,
        "loss_locations": loss_locations,
        "damaged_page_count": len(db.damaged_pages),
        "damaged_page_locations": damaged_locations,
        "unchecked_page_count": len(db.unchecked_pages),
        "suspect_page_count": len(db.suspect_pages),
        "undecodable_record_count": len(record_failures),
        "undecodable_records": record_failures[:SRUM_UNDECODABLE_RECORD_LOCATION_CAP],
        # Decodable catalog records not applied (out of key order, no table).
        "catalog_anomaly_count": len(db.catalog_anomalies),
        "catalog_anomalies": [dict(item) for item in db.catalog_anomalies[:SRUM_UNDECODABLE_RECORD_LOCATION_CAP]],
        "format_major": db.format_major,
        "format_minor": db.format_minor,
        "tables": tables,
        "table_count": len(db.tables),
        "total_rows": total_rows,
        "limitations": list(db.limitations),
        "errors": errors,
    }


SRUM_ID_MAP_TABLE = "SruDbIdMapTable"


def is_srum_data_table(name: str) -> bool:
    """Tables whose rows are emitted. MSys* tables are ESE catalog metadata; ``{FEE4E14F-...}LT`` is the
    long-term Energy Usage table, not a long-value tree (those are catalog objects, never tables)."""
    return not name.startswith("MSys")


def _same_mapping(first: Mapping[str, object], other: Mapping[str, object]) -> bool:
    if first.get("IdType") != other.get("IdType"):
        return False
    a, b = first.get("IdBlob"), other.get("IdBlob")
    if a == b:
        return True
    if first.get("IdType") == 3 or not isinstance(a, bytes) or not isinstance(b, bytes):
        return False
    try:
        return a.decode("utf-16le").rstrip("\0").lower() == b.decode("utf-16le").rstrip("\0").lower()
    except UnicodeDecodeError:
        return False


def srum_id_map(tables: Iterable[EseTable], db: EseDatabase) -> dict[int, dict[str, object] | str]:
    """Map each IdIndex to its unique live value or the reason it cannot identify usage."""
    entries: dict[int, dict[str, object] | str] = {}
    for table in tables:
        if table.name == SRUM_ID_MAP_TABLE:
            for node, row, _markers in db.iter_table_rows(table):
                index = row.get("IdIndex")
                if not isinstance(index, int):
                    continue
                if node.deleted:
                    entries.setdefault(index, "deleted-id-map")
                    continue
                previous = entries.get(index)
                if previous is None or previous == "deleted-id-map":
                    entries[index] = row
                elif isinstance(previous, dict) and not _same_mapping(previous, row):
                    entries[index] = "ambiguous-id-map"
    return entries


def srum_row_limits(row_counts: Mapping[str, int], limit: int) -> dict[str, int]:
    """Rows to list of each SRUM table: ``limit`` rows shared by the usage tables and as many of SruDbIdMapTable.

    Each usage table gets an equal share; what a short table leaves goes to the longer ones, so a table with many
    rows never hides another table. The id map only names what the usage rows point at and has its own limit."""
    limits = {SRUM_ID_MAP_TABLE: limit}
    usage = sorted((count, name) for name, count in row_counts.items() if is_srum_data_table(name) and name != SRUM_ID_MAP_TABLE)
    remaining = limit
    for position, (count, name) in enumerate(usage):
        limits[name] = min(count, remaining // (len(usage) - position))
        remaining -= limits[name]
    return limits


def iter_srudb_schema_rows(
    path: Path, *, row_limits: Mapping[str, int], max_bytes: int = SRUM_NATIVE_DECODE_MAX_BYTES
) -> Iterable[dict[str, object]]:
    """Rows of the SRUM tables, up to ``row_limits`` of each table (:func:`srum_row_limits`)."""
    try:
        stat_result = path.stat()
        if stat_result.st_size > max_bytes:
            return
        blob = path.read_bytes()
    except OSError:
        return
    db = EseDatabase(blob)
    id_map = srum_id_map(db.tables, db)
    for table in db.tables:
        for node, row, markers in islice(db.iter_table_rows(table), row_limits.get(table.name, 0)):
            yield {
                "table_name": table.name,
                "table_root_page": table.root_page,
                "page_num": node.page_num,
                "tag_num": node.tag_num,
                "record_file_offset": node.record_file_offset,
                "deleted": node.deleted,
                "row": row,
                "id_map": id_map,
                "markers": list(markers),
                "unreadable_values": dict(row.unreadable_values),
            }


def build_srudb_validation(path: Path, ese_header: Mapping[str, object], blob: bytes, *, ese_decode: Mapping[str, object] | None = None) -> dict[str, object]:
    try:
        file_size = path.stat().st_size
    except OSError:
        file_size = 0
    page_size = int(ese_header.get("page_size") or 0)
    file_page_count = file_size // page_size if page_size else 0
    trailing_bytes = file_size % page_size if page_size else file_size
    page_size_plausible = page_size in ESE_PAGE_SIZES
    signature_valid = bool(ese_header.get("signature_valid"))
    header_readable = bool(ese_header.get("header_readable"))
    status = "not-validated"
    if header_readable and signature_valid and page_size_plausible and file_size >= page_size:
        status = "header-size-plausible"
    if status == "header-size-plausible" and trailing_bytes == 0:
        status = "header-size-page-aligned"
    decode = ese_decode or {}
    decode_status = str(decode.get("decode_status") or "not-attempted")
    table_count = int(decode.get("table_count") or 0)
    if status == "header-size-page-aligned" and decode_status == "decoded" and table_count:
        status = "ese-catalog-and-rows-decoded"
    elif decode_status == "partial" and table_count:
        # Declared page references fell outside the readable file, a table's
        # catalog is incomplete, or records could not be decoded: never a
        # complete decode, whatever the header alignment says.
        catalog_incomplete = any(
            isinstance(table, Mapping) and table.get("catalog_incomplete") for table in decode.get("tables") or []
        )
        if decode.get("unreadable_page_count"):
            status = "ese-partial-decode-pages-unreadable"
        elif catalog_incomplete:
            status = "ese-partial-decode-catalog-incomplete"
        elif decode.get("undecodable_record_count"):
            status = "ese-partial-decode-records-undecodable"
        elif decode.get("damaged_page_count"):
            status = "ese-partial-decode-page-checksum-mismatch"
        elif decode.get("suspect_page_count"):
            status = "ese-partial-decode-pages-without-checksum"
        else:
            status = "ese-partial-decode-pages-unreadable"
    return {
        "validation_scope": "ese-header-native-catalog-row-decode-and-bounded-string-scan",
        "validation_status": status,
        "header_readable": header_readable,
        "ese_signature_valid": signature_valid,
        "signature_expected_hex": "efcdab89",
        "page_size": page_size,
        "page_size_plausible": page_size_plausible,
        "file_size": file_size,
        "file_page_count": file_page_count,
        "file_size_page_aligned": bool(page_size and trailing_bytes == 0),
        "trailing_bytes_after_pages": trailing_bytes,
        "has_at_least_header_page": bool(page_size and file_size >= page_size),
        "scan_bytes": len(blob),
        "scan_truncated": file_size > len(blob),
        "first_page_sha256": hashlib.sha256(blob[:page_size]).hexdigest() if page_size and len(blob) >= page_size else "",
        "ese_decode_status": decode_status,
        "ese_table_count": table_count,
        "ese_total_rows": int(decode.get("total_rows") or 0),
        "ese_decode_limitations": list(decode.get("limitations") or []),
        "ese_decode_complete": decode_status == "decoded" and bool(table_count),
        "ese_pages_read": int(decode.get("pages_read") or 0),
        "ese_unreadable_page_count": int(decode.get("unreadable_page_count") or 0),
        "ese_loss_locations": list(decode.get("loss_locations") or []),
        "ese_damaged_page_count": int(decode.get("damaged_page_count") or 0),
        "ese_unchecked_page_count": int(decode.get("unchecked_page_count") or 0),
        "ese_undecodable_record_count": int(decode.get("undecodable_record_count") or 0),
        "ese_undecodable_records": list(decode.get("undecodable_records") or []),
        "catalog_decoded": decode_status in ("decoded", "partial") and bool(table_count),
        "table_pages_decoded": decode_status == "decoded" and bool(table_count),
        "page_checksums_verified": bool(decode.get("pages_read"))
        and not decode.get("damaged_page_count")
        and not decode.get("unchecked_page_count"),
        "row_level_decoding_available": decode_status in ("decoded", "partial") and bool(table_count),
        "requires_dedicated_ese_srum_parser": decode_status != "decoded",
    }


def build_srum_table_candidates(string_hits: list[dict[str, object]]) -> list[dict[str, object]]:
    table_candidates: list[dict[str, object]] = []
    for table_family, markers in SRUM_TABLE_FAMILY_MARKERS.items():
        matched_markers: set[str] = set()
        matched_strings: list[str] = []
        source_offsets: list[int] = []
        for hit in string_hits:
            value = str(hit.get("value") or "")
            normalized = normalize_key(value)
            matched = [marker for marker in markers if normalize_key(marker) in normalized]
            if not matched:
                continue
            matched_markers.update(matched)
            if len(matched_strings) < 6:
                matched_strings.append(value)
                source_offsets.append(int(hit.get("offset") or 0))
        if not matched_markers:
            continue
        table_candidates.append(
            {
                "table_family": table_family,
                "matched_markers": sorted(matched_markers),
                "matched_marker_count": len(matched_markers),
                "candidate_strings": matched_strings,
                "source_offsets": source_offsets,
                "candidate_basis": "bounded-native-string-marker-scan",
                "candidate_confidence": round(0.38 + min(0.28, len(matched_markers) * 0.04), 2),
            }
        )
    return table_candidates


def build_srum_row_candidates(string_hits: list[dict[str, object]]) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    seen: set[tuple[str, str, str, int]] = set()
    for hit in string_hits:
        value = str(hit.get("value") or "")
        if not looks_like_srum_row_string(value) and not looks_like_srum_row_cluster(hit, string_hits):
            continue
        source_offset = int(hit.get("offset") or 0)
        nearby = nearby_string_hits(string_hits, source_offset, SRUM_ROW_CLUSTER_WINDOW_BYTES)
        # WHY: evidence attribution: only one string is known to belong together; its neighbours are context, not fields.
        fields = extract_candidate_fields(value)
        table_family = classify_row_table_family(value)
        key = (
            table_family,
            str(fields.get("app_id") or fields.get("executable_path") or ""),
            str(fields.get("timestamp") or ""),
            str(fields.get("user_sid") or fields.get("user") or ""),
            str(fields.get("url") or ""),
        )
        if key in seen:
            continue
        seen.add(key)
        counters = {
            name: fields[name]
            for name in ("bytes_sent", "bytes_received", "energy_usage", "cpu_time")
            if fields.get(name) is not None
        }
        candidates.append(
            {
                "table_family": table_family,
                "candidate_basis": "bounded-native-string-row-cluster",
                "source_offset": source_offset,
                "source_encoding": str(hit.get("encoding") or ""),
                "cluster_window_bytes": SRUM_ROW_CLUSTER_WINDOW_BYTES,
                "nearby_string_count": len(nearby),
                "nearby_offsets": sorted({int(item.get("offset") or 0) for item in nearby})[:100],
                "row_cluster_strings": [str(item.get("value") or "")[:240] for item in nearby[:12]],
                "app_id": str(fields.get("app_id") or ""),
                "executable_path": str(fields.get("executable_path") or ""),
                "user": str(fields.get("user") or ""),
                "user_sid": str(fields.get("user_sid") or ""),
                "timestamp": str(fields.get("timestamp") or ""),
                "url": str(fields.get("url") or ""),
                "counter_candidates": counters,
                **{name: counters.get(name, "") for name in ("bytes_sent", "bytes_received", "energy_usage", "cpu_time")},
                "interface_luid": str(fields.get("interface_luid") or ""),
                "network_profile": str(fields.get("network_profile") or ""),
                "field_presence_profile": srum_field_presence_profile(fields),
                "candidate_confidence": row_candidate_confidence(fields, table_family),
                "raw_candidate": value[:2000],
            }
        )
    return candidates[:100]


def has_srum_subject(value: str) -> bool:
    lowered = value.lower()
    return bool(WINDOWS_PATH_RE.search(value) or SID_RE.search(value) or "application" in lowered or "appid" in lowered)


def has_srum_marker_and_measure(value: str) -> bool:
    """The text names a SRUM table marker and carries a timestamp or a counter word."""
    normalized = normalize_key(value)
    if not any(
        normalize_key(marker) in normalized for markers in SRUM_TABLE_FAMILY_MARKERS.values() for marker in markers
    ):
        return False
    lowered = value.lower()
    return bool(ISO_TIMESTAMP_RE.search(value)) or any(
        token in lowered for token in ("bytes", "energy", "cpu", "interfaceluid", "networkprofile")
    )


def looks_like_srum_row_string(value: str) -> bool:
    return has_srum_subject(value) and has_srum_marker_and_measure(value)


def looks_like_srum_row_cluster(hit: Mapping[str, object], string_hits: list[dict[str, object]]) -> bool:
    if not has_srum_subject(str(hit.get("value") or "")):
        return False
    source_offset = int(hit.get("offset") or 0)
    nearby = nearby_string_hits(string_hits, source_offset, SRUM_ROW_CLUSTER_WINDOW_BYTES)
    combined_value = " ".join(str(item.get("value") or "") for item in nearby)
    cluster_has_subject = bool(WINDOWS_PATH_RE.search(combined_value) or SID_RE.search(combined_value))
    return cluster_has_subject and has_srum_marker_and_measure(combined_value)


def nearby_string_hits(
    string_hits: list[dict[str, object]],
    source_offset: int,
    window_bytes: int,
) -> list[dict[str, object]]:
    return [
        hit
        for hit in string_hits
        if abs(int(hit.get("offset") or 0) - source_offset) <= window_bytes
    ]


def extract_candidate_fields(value: str) -> dict[str, object]:
    key_values = {normalize_key(match.group(1)): match.group(2).strip() for match in KEY_VALUE_RE.finditer(value)}
    executable_path = trim_windows_path_candidate(first_regex(WINDOWS_PATH_RE, value))
    url = first_regex(URL_RE, value)
    app_id = first_key_value(key_values, "application", "appid", "app", "executable", "executablepath") or executable_path
    return {
        "app_id": app_id,
        "executable_path": executable_path,
        "user": first_key_value(key_values, "user", "username", "useraccount") or "",
        "user_sid": first_regex(SID_RE, value),
        "timestamp": first_regex(ISO_TIMESTAMP_RE, value).replace("Z", "+00:00"),
        "url": url,
        "bytes_sent": int_key_value(key_values, "bytessent", "bytes sent", "sendbytes", "networkbytessent"),
        "bytes_received": int_key_value(
            key_values, "bytesreceived", "bytesrecvd", "bytes received", "receivebytes", "networkbytesreceived"
        ),
        "energy_usage": int_key_value(key_values, "energyusage", "energy usage", "energy"),
        "cpu_time": int_key_value(key_values, "cputime", "cpu time", "cpu"),
        "interface_luid": first_key_value(key_values, "interfaceluid", "interface luid") or "",
        "network_profile": first_key_value(key_values, "networkprofile", "network profile", "profile", "ssid") or "",
    }


def classify_row_table_family(value: str) -> str:
    normalized = normalize_key(value)
    best_family = "unknown"
    best_count = 0
    for table_family, markers in SRUM_TABLE_FAMILY_MARKERS.items():
        count = sum(1 for marker in markers if normalize_key(marker) in normalized)
        if count > best_count:
            best_family = table_family
            best_count = count
    return best_family


def row_candidate_confidence(fields: Mapping[str, object], table_family: str) -> float:
    score = 0.34
    if table_family != "unknown":
        score += 0.08
    if fields.get("app_id") or fields.get("executable_path"):
        score += 0.08
    if fields.get("timestamp"):
        score += 0.06
    if fields.get("user") or fields.get("user_sid"):
        score += 0.05
    if fields.get("bytes_sent") or fields.get("bytes_received") or fields.get("energy_usage") or fields.get("cpu_time"):
        score += 0.08
    return round(min(score, 0.62), 2)


def srum_field_presence_profile(fields: Mapping[str, object]) -> dict[str, bool]:
    return {
        "app_id": bool(fields.get("app_id")),
        "executable_path": bool(fields.get("executable_path")),
        "user": bool(fields.get("user")),
        "user_sid": bool(fields.get("user_sid")),
        "timestamp": bool(fields.get("timestamp")),
        "url": bool(fields.get("url")),
        "network_counters": fields.get("bytes_sent") is not None or fields.get("bytes_received") is not None,
        "resource_counters": fields.get("energy_usage") is not None or fields.get("cpu_time") is not None,
        "network_context": bool(fields.get("interface_luid") or fields.get("network_profile")),
    }


def iter_printable_string_hits(blob: bytes) -> Iterable[dict[str, object]]:
    yield from iter_ascii_string_hits(blob)
    yield from iter_utf16le_string_hits(blob)


def iter_ascii_string_hits(blob: bytes, *, min_chars: int = 5) -> Iterable[dict[str, object]]:
    for offset, text in ascii_runs(blob, min_chars=min_chars):
        yield {"value": text, "offset": offset, "encoding": "ascii"}


def iter_utf16le_string_hits(blob: bytes, *, min_chars: int = 4) -> Iterable[dict[str, object]]:
    for offset, text in iter_utf16le_runs(blob, min_chars=min_chars):
        yield {"value": text, "offset": offset, "encoding": "utf-16le"}


def unique_string_hits(hits: Iterable[dict[str, object]]) -> Iterable[dict[str, object]]:
    seen: set[str] = set()
    for hit in hits:
        cleaned = " ".join(str(hit.get("value") or "").split()).strip()
        if not cleaned:
            continue
        key = cleaned.lower()
        if key in seen:
            continue
        seen.add(key)
        yield {**hit, "value": cleaned}


def first_regex(pattern: re.Pattern[str], value: str) -> str:
    match = pattern.search(value)
    return match.group(0).rstrip(".,);]") if match else ""


def trim_windows_path_candidate(value: str) -> str:
    if not value:
        return ""
    match = re.search(
        r"(?i)\s+(?:srudbtable|application|appid|app|usersid|timestamp|bytessent|bytesreceived|interfaceluid|networkprofile|url|energyusage|cputime)\s*[:=]",
        value,
    )
    if match:
        return value[: match.start()].strip()
    return value.strip()


def first_key_value(values: Mapping[str, str], *keys: str) -> str:
    for key in keys:
        value = values.get(normalize_key(key))
        if value:
            return value.strip().strip("\"'")
    return ""


def int_key_value(values: Mapping[str, str], *keys: str) -> int | None:
    """The number under one of ``keys``; None when the text has none (a written 0 stays 0)."""
    raw_value = first_key_value(values, *keys).replace(",", "")
    match = re.search(r"\d+", raw_value)
    return int(match.group(0)) if match else None


def normalize_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())
