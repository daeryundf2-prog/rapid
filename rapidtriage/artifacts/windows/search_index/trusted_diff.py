"""Row-level diff of Windows.edb output against trusted parsers."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence

from .citation import windows_edb_trusted_diff_contract
from .constants import (
    WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
    WINDOWS_SEARCH_TRUSTED_TOOLS,
)
from .values import normalize_key


def build_windows_edb_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
) -> dict[str, object]:
    rapid_index = index_search_rows(rapid_rows)
    trusted_index = index_search_rows(trusted_rows)
    diff = build_simple_trusted_row_diff(
        rapid_index,
        trusted_index,
        trusted_tool=trusted_tool,
        recognized_tools=WINDOWS_SEARCH_TRUSTED_TOOLS,
        mode="windows-edb-trusted-parser-diff-v1",
        blocker="windows-edb-trusted-parser-diff-required",
        key_label="search_key",
    )
    diff["trusted_diff_contract"] = windows_edb_trusted_diff_contract("row-candidate")
    diff["rapid_required_field_coverage"] = windows_edb_required_field_coverage(rapid_index.values())
    diff["trusted_required_field_coverage"] = windows_edb_required_field_coverage(trusted_index.values())
    return diff


def index_search_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, dict[str, str]]:
    indexed: dict[str, dict[str, str]] = {}
    for row in rows:
        payload = search_diff_row_payload(row)
        normalized = {
            "artifact_type": normalized_diff_value(first_alias(payload, "artifact_type")),
            "path": normalized_diff_value(first_alias(payload, "item_path", "path", "file_path", "system.itempathdisplay")),
            "url": normalized_diff_value(first_alias(payload, "url", "item_url", "itemurl", "system.itemurl")),
            "content": normalized_diff_value(first_alias(payload, "content", "content_snippet", "system.search.contents", "text")),
            "deleted_state": normalized_deleted_state(first_alias(payload, "deleted_state", "isdeleted", "deleted", "index_state")),
            "deleted_state_semantics": normalized_diff_value(
                first_alias(payload, "deleted_state_semantics", "DeletedStateSemantics")
            ),
            "table": normalized_diff_value(first_alias(payload, "table", "table_family", "table_name")),
            "table_family_candidates": normalized_diff_list(
                first_alias(payload, "table_family_candidates", "table_families", "TableFamilies")
            ),
            "timestamp": normalized_diff_value(first_alias(payload, "timestamp", "modified_at", "System.DateModified")),
            "timestamp_semantics": normalized_diff_value(first_alias(payload, "timestamp_semantics", "TimestampSemantics")),
            "page_offset": normalized_int_text(first_alias(payload, "page_offset", "PageOffset", "offset")),
            "page_sha256": normalized_diff_value(first_alias(payload, "page_sha256", "PageSHA256", "page_hash")),
            "page_index": normalized_int_text(first_alias(payload, "page_index", "PageIndex")),
            "source_format": normalized_diff_value(first_alias(payload, "source_format", "SourceFormat")),
            "edb_semantics_warning": normalized_diff_value(first_alias(payload, "edb_semantics_warning", "Warning")),
        }
        key = search_diff_key(normalized)
        if key:
            indexed[key] = normalized
    return indexed


def search_diff_row_payload(row: Mapping[str, object]) -> Mapping[str, object]:
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    if not details:
        return row
    payload = dict(details)
    manifest = (
        payload.get("windows_edb_report_citation_manifest")
        if isinstance(payload.get("windows_edb_report_citation_manifest"), Mapping)
        else {}
    )
    if manifest:
        row_identity = manifest.get("row_identity") if isinstance(manifest.get("row_identity"), Mapping) else {}
        for key, value in row_identity.items():
            if key == "page_locator" and isinstance(value, Mapping):
                for locator_key, locator_value in value.items():
                    payload.setdefault(str(locator_key), locator_value)
                continue
            payload.setdefault(str(key), value)
        reportability = manifest.get("reportability") if isinstance(manifest.get("reportability"), Mapping) else {}
        if reportability.get("semantics_warning"):
            payload.setdefault("edb_semantics_warning", reportability.get("semantics_warning"))
    for key, value in row.items():
        if key == "details":
            continue
        payload.setdefault(key, value)
    return payload


def windows_edb_required_field_coverage(rows: Iterable[Mapping[str, str]]) -> dict[str, object]:
    rows_list = [dict(row) for row in rows]
    if not rows_list:
        return {
            "row_count": 0,
            "required_fields": WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
            "present_fields": [],
            "missing_fields": WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
        }
    present: set[str] = set()
    for row in rows_list:
        if row.get("source_format"):
            present.add("source_format")
        if row.get("path") or row.get("url") or row.get("content"):
            present.add("path_or_url_or_content")
        if row.get("deleted_state_semantics") or row.get("deleted_state"):
            present.add("deleted_state_semantics")
        if row.get("timestamp_semantics") or row.get("timestamp"):
            present.add("timestamp_semantics")
        if row.get("edb_semantics_warning"):
            present.add("edb_semantics_warning")
    missing = [field for field in WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS if field not in present]
    return {
        "row_count": len(rows_list),
        "required_fields": WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS,
        "present_fields": [field for field in WINDOWS_EDB_TRUSTED_DIFF_REQUIRED_FIELDS if field in present],
        "missing_fields": missing,
    }


def search_diff_key(normalized: Mapping[str, str]) -> str:
    base = normalized.get("path") or normalized.get("url") or normalized.get("content")
    if not base:
        return ""
    page_ref = normalized.get("page_sha256") or normalized.get("page_offset")
    table_ref = normalized.get("table") or normalized.get("table_family_candidates")
    return "|".join(value for value in (base, page_ref, table_ref) if value)


def build_simple_trusted_row_diff(
    rapid_index: Mapping[str, Mapping[str, str]],
    trusted_index: Mapping[str, Mapping[str, str]],
    *,
    trusted_tool: str,
    recognized_tools: set[str],
    mode: str,
    blocker: str,
    key_label: str,
) -> dict[str, object]:
    tool_key = trusted_tool.strip().lower().replace(" ", "")
    recognized = tool_key in {item.replace(" ", "") for item in recognized_tools}
    common = sorted(set(rapid_index) & set(trusted_index))
    missing = sorted(set(rapid_index) - set(trusted_index))
    extra = sorted(set(trusted_index) - set(rapid_index))
    mismatches: list[dict[str, object]] = []
    for key in common:
        rapid = rapid_index[key]
        trusted = trusted_index[key]
        for field, rapid_value in rapid.items():
            trusted_value = trusted.get(field, "")
            if rapid_value and trusted_value and rapid_value != trusted_value:
                mismatches.append(
                    {
                        key_label: key,
                        "field": field,
                        "rapid_value": rapid_value,
                        "trusted_value": trusted_value,
                    }
                )
                break
    status = "pass" if recognized and common and not missing and not extra and not mismatches else "diffs-present"
    return {
        "mode": mode,
        "status": status,
        "trusted_tool": trusted_tool,
        "trusted_tool_recognized": recognized,
        "rapid_indexed_count": len(rapid_index),
        "trusted_indexed_count": len(trusted_index),
        "matched_count": len(common) - len(mismatches),
        "mismatch_count": len(mismatches),
        "missing_in_trusted_count": len(missing),
        "extra_in_trusted_count": len(extra),
        "mismatches": mismatches[:25],
        "missing_in_trusted_sample": missing[:25],
        "extra_in_trusted_sample": extra[:25],
        "commercial_grade_evidence": status == "pass",
        "reportability_decision": {
            "decision": "trusted-diff-passed" if status == "pass" else "do-not-use-native-output-as-final",
            "blockers": [] if status == "pass" else [blocker],
        },
    }


def first_alias(row: Mapping[str, object], *aliases: str) -> object:
    normalized = {normalize_key(key): value for key, value in row.items()}
    for alias in aliases:
        value = normalized.get(normalize_key(alias))
        if value not in (None, ""):
            return value
    return ""


def normalized_diff_value(value: object) -> str:
    return " ".join(str(value or "").strip().lower().replace("\\", "/").split())


def normalized_diff_list(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, str):
        parts = [part.strip() for part in re.split(r"[,;|]", value) if part.strip()]
    elif isinstance(value, Sequence):
        parts = [str(item).strip() for item in value if str(item).strip()]
    else:
        parts = [str(value).strip()]
    return "|".join(sorted({normalized_diff_value(part) for part in parts if part}))


def normalized_int_text(value: object) -> str:
    if value in (None, ""):
        return ""
    text = str(value).strip()
    if not text:
        return ""
    try:
        return str(int(text, 0))
    except ValueError:
        return normalized_diff_value(text)


def normalized_deleted_state(value: object) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    text = normalized_diff_value(value)
    if text in {"1", "yes", "y", "deleted", "true"}:
        return "true"
    if text in {"0", "no", "n", "active", "present", "false"}:
        return "false"
    return text
