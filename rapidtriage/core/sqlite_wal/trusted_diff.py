"""Comparison of deleted-record candidates with trusted tool exports."""

from __future__ import annotations

import csv
from pathlib import Path

from .btree import sqlite_deleted_record_candidate_profile, sqlite_freeblock_profile
from .wal_frames import iter_wal_page_profiles


def sqlite_trusted_semantic_diff_profile(wal_info: dict[str, object], trusted_tool_profile: dict[str, object]) -> dict[str, object]:
    candidates = sqlite_flatten_deleted_record_candidates(wal_info)
    profile: dict[str, object] = {
        "profile_version": "sqlite-trusted-semantic-diff-profile-v1",
        "status": "unavailable",
        "candidate_count": len(candidates),
        "trusted_csv_row_count": 0,
        "matched_candidate_count": 0,
        "matches": [],
        "unmatched_candidates": [],
        "exports_checked": [],
        "anomalies": [],
    }
    if not candidates:
        return {**profile, "status": "no-candidates"}
    if trusted_tool_profile.get("status") != "complete":
        return {**profile, "status": "trusted-tool-not-complete"}
    exports = trusted_tool_profile.get("exports")
    if not isinstance(exports, list) or not exports:
        return {**profile, "status": "no-trusted-exports"}
    rows: list[dict[str, str]] = []
    exports_checked = []
    anomalies = []
    for export in exports:
        if not isinstance(export, dict):
            continue
        path = Path(str(export.get("path", "")))
        if path.suffix.lower() != ".csv":
            continue
        try:
            export_rows = sqlite_read_trusted_csv_rows(path, max_rows=10_001)
            if len(export_rows) > 10_000:
                export_rows.pop()
                anomalies.append({"path": str(path), "error": "csv-row-limit", "limit": 10_000})
            rows.extend(export_rows)
            exports_checked.append({"path": str(path), "row_count": len(export_rows), "sha256": export.get("sha256")})
        except (OSError, UnicodeError, csv.Error) as exc:
            anomalies.append({"path": str(path), "error": str(exc)})
    if not exports_checked:
        return {**profile, "status": "no-csv-exports", "anomalies": anomalies}
    matches = []
    matched_ids: set[str] = set()
    for candidate in candidates:
        for row_index, row in enumerate(rows):
            match = sqlite_candidate_matches_trusted_row(candidate, row)
            if match["matched"]:
                candidate_id = str(candidate["candidate_id"])
                matched_ids.add(candidate_id)
                matches.append({"candidate_id": candidate_id, "trusted_row_index": row_index, **match})
                break
    unmatched = [candidate for candidate in candidates if str(candidate["candidate_id"]) not in matched_ids]
    return {
        **profile,
        "status": "matched" if matches and not unmatched else "partial-match" if matches else "partial-comparison" if anomalies else "no-match",
        "trusted_csv_row_count": len(rows),
        "matched_candidate_count": len(matched_ids),
        "matches": matches[:50],
        "unmatched_candidates": unmatched[:50],
        "exports_checked": exports_checked,
        "anomalies": anomalies,
    }


def sqlite_read_trusted_csv_rows(path: Path, *, max_rows: int = 10_000) -> list[dict[str, str]]:
    rows = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for index, row in enumerate(reader):
            if index >= max_rows:
                break
            normalized = {str(key or "").strip().lower(): str(value or "").strip() for key, value in row.items()}
            rows.append(normalized)
    return rows


def sqlite_flatten_deleted_record_candidates(wal_info: dict[str, object]) -> list[dict[str, object]]:
    rows = []
    for frame, candidate_profile in iter_wal_page_profiles(wal_info, "deleted_record_candidate_profile"):
        candidates = candidate_profile.get("candidates")
        if not isinstance(candidates, list):
            continue
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            mapping = candidate.get("schema_mapping") if isinstance(candidate.get("schema_mapping"), dict) else {}
            column_values = sqlite_schema_mapping_column_values(mapping if isinstance(mapping, dict) else {})
            candidate_id = f"frame-{frame.get('frame_index')}-page-{frame.get('page_number')}-candidate-{candidate.get('candidate_index')}"
            rows.append(
                {
                    "candidate_id": candidate_id,
                    "table_name": mapping.get("table_name") if isinstance(mapping, dict) else None,
                    "rowid": str(candidate["rowid"]) if candidate.get("rowid") is not None else "",
                    "rowid_aliases": [
                        str(column["name"]).lower() for column in mapping.get("columns", [])
                        if isinstance(column, dict) and "rowid_alias_value" in column and column.get("name")
                    ],
                    "column_names": [str(c["name"]).lower() for c in mapping.get("columns", []) if isinstance(c, dict) and c.get("name")],
                    "column_values": column_values,
                    "payload_sha256": candidate.get("payload_sha256"),
                }
            )
    return rows


def sqlite_schema_mapping_column_values(mapping: dict[str, object]) -> dict[str, str]:
    values = {}
    columns = mapping.get("columns")
    if not isinstance(columns, list):
        return values
    for column in columns:
        if not isinstance(column, dict) or not isinstance(column.get("name"), str):
            continue
        preview = column.get("value_preview") if isinstance(column.get("value_preview"), dict) else {}
        rendered = sqlite_render_value_preview(preview if isinstance(preview, dict) else {})
        if rendered == "" and "rowid_alias_value" in column:
            rendered = str(column["rowid_alias_value"])
        if rendered != "":
            values[str(column["name"])] = rendered
    return values


def sqlite_render_value_preview(preview: dict[str, object]) -> str:
    value_type = preview.get("type")
    if value_type == "null":
        return ""
    if "text_preview" in preview:
        return str(preview["text_preview"])
    if "value" in preview and preview.get("value") is not None:
        return str(preview["value"])
    if "preview_hex" in preview:
        return str(preview["preview_hex"])
    return ""


def sqlite_candidate_matches_trusted_row(candidate: dict[str, object], trusted_row: dict[str, str]) -> dict[str, object]:
    table_name = str(candidate.get("table_name") or "").strip().lower()
    row_table = trusted_row.get("table") or trusted_row.get("table_name") or trusted_row.get("tbl_name") or ""
    if table_name and row_table and table_name != normalize_match_text(row_table):
        return {"matched": False, "reason": "table-mismatch"}
    rowid = normalize_match_text(str(candidate["rowid"])) if candidate.get("rowid") is not None else ""
    column_values = candidate.get("column_values") if isinstance(candidate.get("column_values"), dict) else {}
    names = {str(name).lower() for name in candidate.get("column_names", column_values)}
    keys = [key for key in ("rowid", "_rowid_", "oid") if key not in names]
    keys.extend(candidate.get("rowid_aliases", []))
    exported = {normalize_match_text(trusted_row[key]) for key in keys if trusted_row.get(key)}
    rowid_match = bool(rowid and {rowid} == exported)
    if rowid and exported and not rowid_match:
        return {"matched": False, "reason": "rowid-mismatch"}
    if rowid and not exported:
        # WHY: without a schema, a column named like a rowid that holds the carved rowid can refute a match, never confirm one.
        for name, value in column_values.items():
            key = str(name).strip().lower()
            other = normalize_match_text(trusted_row.get(key, ""))
            if key in {"id", "rowid", "_rowid_", "oid"} and normalize_match_text(str(value)) == rowid and other and other != rowid:
                return {"matched": False, "reason": "rowid-mismatch"}
    column_values = {name: value for name, value in column_values.items() if str(name).lower() not in keys and str(value).strip()}
    matched_columns = []
    for name, value in column_values.items():
        normalized_name = str(name).strip().lower()
        if normalized_name in trusted_row and normalize_match_text(trusted_row[normalized_name]) == normalize_match_text(str(value)):
            matched_columns.append(normalized_name)
    non_empty_value_count = sum(1 for value in column_values.values() if str(value).strip())
    value_threshold = min(2, max(1, non_empty_value_count))
    matched = (rowid_match and bool(matched_columns)) or len(matched_columns) >= value_threshold
    return {"matched": matched, "rowid_match": rowid_match, "matched_columns": matched_columns}


def normalize_match_text(value: str) -> str:
    return str(value or "").strip().lower()


def sqlite_deleted_candidate_false_positive_profile(*, sample_count: int = 32, page_size: int = 1024) -> dict[str, object]:
    total_candidates = 0
    sample_rows = []
    for index in range(sample_count):
        page = bytearray(b"\x00" * page_size)
        freeblock_offset = 100
        block_size = 64
        page[0] = 0x0D
        page[1:3] = freeblock_offset.to_bytes(2, "big")
        page[5:7] = (900).to_bytes(2, "big")
        page[freeblock_offset : freeblock_offset + 2] = (0).to_bytes(2, "big")
        page[freeblock_offset + 2 : freeblock_offset + 4] = block_size.to_bytes(2, "big")
        page[freeblock_offset + 4 : freeblock_offset + block_size] = bytes([0x80]) * (block_size - 4)
        freeblock_profile = sqlite_freeblock_profile(page=bytes(page), page_size=page_size, first_freeblock_offset=freeblock_offset, header_offset=0)
        candidate_profile = sqlite_deleted_record_candidate_profile(
            page=bytes(page),
            page_size=page_size,
            freeblock_profile=freeblock_profile,
            header_offset=0,
            cell_count=0,
        )
        candidate_count = int(candidate_profile.get("candidate_count") or 0)
        total_candidates += candidate_count
        sample_rows.append({"sample_index": index, "candidate_count": candidate_count, "freeblock_sha256": freeblock_profile["blocks"][0]["content_sha256"]})
    return {
        "profile_version": "sqlite-deleted-candidate-false-positive-stress-v1",
        "status": "passed-zero-candidates" if total_candidates == 0 else "candidates-observed",
        "sample_count": sample_count,
        "deterministic_pattern": "0x80 repeated varint-continuation bytes inside valid freeblock bodies",
        "candidate_count": total_candidates,
        "false_positive_rate": total_candidates / sample_count if sample_count else None,
        "samples": sample_rows[:10],
    }
