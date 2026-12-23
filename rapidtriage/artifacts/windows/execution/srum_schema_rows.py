"""SRUM rows decoded from the SRUDB.dat ESE catalog."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import lru_cache
from itertools import islice
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._coverage import truncated_source_record
from ..._shared import file_hashes
from ..common import build_forensic_review
from ..ese_native import RECORD_STRUCTURE_INVALID, TABLE_CATALOG_INCOMPLETE
from ..os_account import decode_sid
from ..srum_ese import (
    SRUM_NATIVE_DECODE_MAX_BYTES,
    is_srum_data_table,
    iter_srudb_schema_rows,
)
from .constants import MAX_NATIVE_SRUM_SCHEMA_ROWS, PARSER_VERSION, PROVIDER_NAME
from .srum_evidence import srum_candidate_risk_flags
from .validation import execution_report_grade_assessment, execution_validation_matrix


def build_srum_schema_row_records(path: Path, inventory_details: Mapping[str, object]) -> Iterable[ArtifactRecord]:
    catalog = inventory_details.get("native_ese_catalog")
    if not isinstance(catalog, Mapping):
        return
    if catalog.get("decode_status") == "size-bound-skipped":
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}의 크기가 상한({SRUM_NATIVE_DECODE_MAX_BYTES // 1024**2} MiB)을 넘어 SRUM 행을 읽지 않았습니다. "
            "SrumECmd 같은 전용 도구로 내보낸 CSV를 입력 폴더에 넣어 다시 분석하세요.",
            rows_read=0,
        )
        return
    if catalog.get("decode_status") not in ("decoded", "partial"):
        return
    # A partial decode still yields the rows of intact tables; each row
    # carries its table's walk state so a lost page is never read as "no rows".
    walk_status = {
        str(table.get("name") or ""): str(table.get("walk_status") or "")
        for table in catalog.get("tables") or []
        if isinstance(table, Mapping)
    }
    source_hashes = file_hashes(path)
    path = path.resolve()
    emitted = 0
    for entry in islice(iter_srudb_schema_rows(path), MAX_NATIVE_SRUM_SCHEMA_ROWS):
        entry = {**entry, "table_walk_status": walk_status.get(str(entry.get("table_name") or ""), "")}
        yield build_srum_schema_row_record(path, source_hashes, entry, emitted)
        emitted += 1
    total = sum(
        int(table.get("row_count") or 0)
        for table in catalog.get("tables") or []
        if isinstance(table, Mapping) and is_srum_data_table(str(table.get("name") or ""))
    )
    if total > emitted:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}의 SRUM {total:,}행 중 {emitted:,}행까지만 읽었습니다(상한 {MAX_NATIVE_SRUM_SCHEMA_ROWS:,}행). "
            "나머지는 SrumECmd 같은 전용 도구로 내보낸 CSV를 입력 폴더에 넣어 확인하세요.",
            rows_read=emitted,
            rows_total=total,
            source_hashes=source_hashes,
        )


@lru_cache(maxsize=256)
def _row_assessment(checks: tuple[tuple[str, bool], ...]) -> tuple[list[dict[str, object]], dict[str, object]]:
    """Validation matrix and report grade of a set of check results, shared by the rows that have the same results."""
    matrix = execution_validation_matrix(dict(checks))
    grade = execution_report_grade_assessment(
        matrix,
        validation_required=True,
        gap_ids=["#10"],
        extra_blockers=[
            "ese-transaction-log-replay-not-performed",
            "srum-table-semantic-mapping-required",
            "trusted-srum-parser-diff-required",
        ],
    )
    return matrix, grade


def build_srum_schema_row_record(
    path: Path,
    source_hashes: Mapping[str, str],
    entry: Mapping[str, object],
    index: int,
) -> ArtifactRecord:
    source_path = str(path)
    row = dict(entry.get("row") or {})
    markers = [str(marker) for marker in entry.get("markers") or []]
    table_name = str(entry.get("table_name") or "")
    record_offset = int(entry.get("record_file_offset") or 0)
    app_identity = srum_schema_row_identity(row)
    user_sid = srum_schema_row_user_sid(row)
    timestamp = str(row.get("TimeStamp") or row.get("EndTime") or row.get("Timestamp") or "")
    # A record whose structure could not be decoded is still emitted at its
    # offset (counted, never dropped) but carries no decoded values; a row of
    # a table whose catalog is incomplete may lack columns (fixed values past
    # an identifier gap are withheld).
    record_decoded = not any(marker.startswith(RECORD_STRUCTURE_INVALID) for marker in markers)
    catalog_complete = TABLE_CATALOG_INCOMPLETE not in markers
    coverage_status = (
        "native-ese-row-decode"
        if record_decoded and catalog_complete
        else "native-ese-row-decode-catalog-incomplete"
        if record_decoded
        else "native-ese-record-undecodable"
    )
    validation_checks = {
        "has_table_name": bool(table_name),
        "has_source_offset": bool(record_offset),
        "row_level_decoding_available": record_decoded and catalog_complete,
        "native_table_catalog_decoding_available": catalog_complete,
        "has_app_identity": bool(app_identity),
        "has_user_sid": bool(user_sid),
        "has_timestamp_candidate": bool(timestamp),
        "has_long_value_marker": any(
            "long_value" in marker or "separated" in marker or "lv-key" in marker for marker in markers
        ),
        "requires_unreadable_value_review": bool(entry.get("unreadable_values")),
        "deleted_row": bool(entry.get("deleted")),
        "requires_correlation": True,
        "requires_second_parser_validation": True,
    }
    validation_matrix, report_grade = _row_assessment(tuple(validation_checks.items()))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="srum-schema-row",
        path=source_path,
        supported=record_decoded,
        details={
            "parser": "windows-srum-ese-schema-row",
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage_status,
            "reportability": "review",
            "source_path": source_path,
            "source_format": "ese-srum-native-decode",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            "source_offset": record_offset,
            "table_name": table_name,
            "table_root_page": entry.get("table_root_page", 0),
            "page_num": entry.get("page_num", 0),
            "tag_num": entry.get("tag_num", 0),
            "deleted_row": bool(entry.get("deleted")),
            "table_walk_status": str(entry.get("table_walk_status") or ""),
            "app_identity": app_identity,
            # IdType 3 IdBlob decoded as a binary SID (the raw bytes stay in row_fields).
            "user_sid": user_sid,
            "id_map_identity_kind": (
                ("user-sid" if user_sid else "user-sid-undecodable")
                if srum_id_map_row_is_user_sid(row)
                else ("app-identifier" if app_identity else "")
            ),
            "timestamp": timestamp,
            "timestamp_source": "native-ese-row-field" if timestamp else "not-decoded",
            "row_fields": _json_safe_row_fields(row),
            "decode_markers": markers,
            # Columns whose stored value could not be read (e.g. long-value
            # pages missing): the value is unknown and absent from
            # row_fields; the reference key and failure location live here.
            "unreadable_fields": dict(entry.get("unreadable_values") or {}),
            "row_level_decoding_available": record_decoded and catalog_complete,
            "evidence_strength": "srum-row-indicator-candidate" if record_decoded else "none-record-undecodable",
            "validation_required": True,
            "validation_checks": validation_checks,
            "execution_validation_matrix": validation_matrix,
            "execution_report_grade_assessment": report_grade,
            "forensic_review": build_forensic_review(
                gap_id="#10",
                artifact_goal="SRUM ESE row-level decode",
                primary_evidence=[
                    f"table={table_name}",
                    f"identity={app_identity}" if app_identity else "",
                    f"user_sid={user_sid}" if user_sid else "",
                    f"timestamp={timestamp}" if timestamp else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                caveats=[
                    "ESE transaction-log replay not performed; dirty-database tail rows may be missing",
                    "SRUM table GUID/semantic mapping requires independent validation",
                    "row counters are not standalone proof of execution",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": srum_candidate_risk_flags("srum-schema-row", app_identity),
            "risk_score": 30,
            "raw_preview": repr(row)[:2000],
        },
    )


SRUM_ROW_FIELD_UTF16_PREVIEW_CHARS = 120


def _json_safe_row_fields(row: Mapping[str, object]) -> dict[str, object]:
    """Return ESE row columns with binary values converted to JSON objects.

    Native ESE decoding yields raw ``bytes`` for binary/long-value columns
    (for example ``SruDbIdMapTable.IdBlob``). Each binary value becomes
    ``{"hex", "length"}`` plus a ``utf16le_preview`` when the bytes decode as
    printable UTF-16LE text, which is the common IdBlob encoding.
    """
    return {str(key): _json_safe_row_value(value) for key, value in row.items()}


def _json_safe_row_value(value: object) -> object:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
        converted: dict[str, object] = {"hex": raw.hex(), "length": len(raw)}
        preview = _utf16le_preview(raw)
        if preview:
            converted["utf16le_preview"] = preview
        return converted
    if isinstance(value, Mapping):
        return _json_safe_row_fields(value)
    if isinstance(value, (list, tuple)):
        return [_json_safe_row_value(item) for item in value]
    return value


def _utf16le_preview(raw: bytes) -> str:
    if not raw or len(raw) % 2:
        return ""
    try:
        text = raw.decode("utf-16le")
    except UnicodeDecodeError:
        return ""
    text = text.rstrip("\x00")
    if not text or not text.isprintable():
        return ""
    return text[:SRUM_ROW_FIELD_UTF16_PREVIEW_CHARS]


# SruDbIdMapTable.IdType 3 rows map an index to a user: IdBlob is a binary SID, not UTF-16 text.
SRUM_ID_TYPE_USER_SID = 3


def srum_id_map_row_is_user_sid(row: Mapping[str, object]) -> bool:
    id_type = row.get("IdType")
    return isinstance(id_type, int) and not isinstance(id_type, bool) and id_type == SRUM_ID_TYPE_USER_SID


def srum_schema_row_user_sid(row: Mapping[str, object]) -> str:
    """Decoded ``S-1-...`` SID of an IdType 3 SruDbIdMapTable row (``""`` otherwise)."""
    blob = row.get("IdBlob")
    if not srum_id_map_row_is_user_sid(row) or not isinstance(blob, (bytes, bytearray)):
        return ""
    return decode_sid(bytes(blob))


def srum_schema_row_identity(row: Mapping[str, object]) -> str:
    """App identifier of a row; never set for an IdType 3 (user SID) row."""
    if srum_id_map_row_is_user_sid(row):
        return ""
    blob = row.get("IdBlob")
    if isinstance(blob, (bytes, bytearray)):
        text = bytes(blob).decode("utf-16le", errors="replace").strip("\x00")
        # SruDbIdMapTable IdBlob values are "!"-separated: identity, install
        # timestamp, and context tokens; the leading segment is the app/user path.
        return next((part for part in text.split("!") if part.strip()), text.strip())
    return str(row.get("IdBlob") or row.get("AppId") or row.get("UserId") or "")
