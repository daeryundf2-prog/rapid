"""Bounded text and SQLite search inside one source."""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..sqlite_snapshot import open_sqlite_snapshot
from ..textnorm import lowered_offset_map
from ..zip_members import SourceReadError
from .constants import (
    DEFAULT_MAX_HEX_BYTES,
    DEFAULT_SOURCE_SEARCH_BYTES,
    MAX_SOURCE_READ_TEXT_CHARS,
    MAX_SOURCE_SEARCH_BYTES,
)
from .read import run_source_read
from .sqlite_tables import (
    decode_sqlite_text,
    is_sqlite_text_type,
    quote_sqlite_identifier,
    sqlite_holds_text,
    sqlite_table_has_rowid,
    sqlite_text_only_sql,
)
from .values import (
    int_or_default,
    is_probably_binary,
    is_probably_binary_bytes,
    normalize_limit,
)


def run_source_search(
    run_summary: Mapping[str, object] | Path,
    raw_path: str,
    keywords: Sequence[str],
    *,
    limit: int = 100,
    context: int = 120,
    max_chars: int = MAX_SOURCE_READ_TEXT_CHARS,
    byte_offset: int = 0,
    max_search_bytes: int = DEFAULT_SOURCE_SEARCH_BYTES,
    sqlite_row_scan_limit: int = 5_000,
) -> dict[str, object]:
    normalized = [item.strip().lower() for item in keywords if item.strip()]
    if not normalized:
        raise SourceReadError("at least one keyword is required")
    source_payload = run_source_read(
        run_summary,
        raw_path,
        include_hashes=False,
        max_chars=max_chars,
        hex_bytes=DEFAULT_MAX_HEX_BYTES,
    )
    preview = source_payload.get("preview")
    if not isinstance(preview, Mapping):
        raise SourceReadError("source-read preview is missing")
    source_path = Path(str(source_payload.get("path") or ""))
    is_archive_entry = bool(source_payload.get("archive_entry"))
    is_sqlite_candidate = (
        not is_archive_entry
        and source_path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}
        and source_path.is_file()
    )
    if is_sqlite_candidate:
        matches, sqlite_summary = search_sqlite_source(
            source_path,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
            row_scan_limit=sqlite_row_scan_limit,
        )
        searchable = True
        search_mode = "bounded-sqlite-table-scan"
    elif can_stream_search_source(source_path, preview):
        matches, stream_summary = search_plain_text_source_stream(
            source_path,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
            byte_offset=byte_offset,
            max_search_bytes=max_search_bytes or max_chars,
        )
        searchable = stream_summary["stream_status"] == "searched"
        sqlite_summary = stream_summary
        search_mode = "bounded-plain-text-stream"
    else:
        searchable = preview.get("preview_type") == "text"
        text = str(preview.get("text") or "") if searchable else ""
        matches = search_preview_text(
            text,
            normalized,
            relative_path=str(source_payload.get("relative_path") or raw_path),
            limit=limit,
            context=context,
        ) if searchable else []
        sqlite_summary = {}
        search_mode = "bounded-source-read-preview"
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    return {
        "command": "source-search",
        "profile_version": "source-search-cli-v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_summary": source_payload.get("run_summary", ""),
        "path": source_payload.get("path", ""),
        "relative_path": source_payload.get("relative_path", raw_path),
        "container_relative_path": source_payload.get("container_relative_path", ""),
        "name": source_payload.get("name", ""),
        "extension": source_payload.get("extension", ""),
        "size": source_payload.get("size", 0),
        "archive_entry": source_payload.get("archive_entry", {}),
        "keywords": normalized,
        "searchable": searchable,
        "truncated": bool(preview.get("truncated"))
        or len(matches) >= normalized_limit
        or bool(sqlite_summary.get("sqlite_scan_truncated")),
        "summary": {
            "match_count": len(matches),
            "limit": normalized_limit,
            "context": normalize_limit(context, default=120, maximum=2_000),
            "search_mode": search_mode,
            "zip_entry_search": is_archive_entry,
            **sqlite_summary,
        },
        "matches": matches,
        "source_locator": source_payload.get("source_locator", {}),
        "source_citation_package": source_payload.get("source_citation_package", {}),
        "reportability_decision": {
            "decision": "source-search-hit-is-review-lead-not-standalone-proof",
            "allowed_use": "current-file-keyword-hit-context",
            "required_before_report": [
                "open source-read/source viewer for the same locator",
                "record review status and analyst note",
                "cite path plus line/offset and preserve container provenance",
            ],
        },
    }


def can_stream_search_source(source_path: Path, preview: object) -> bool:
    if source_path.suffix.lower() in {".db", ".sqlite", ".sqlite3"}:
        return False
    if not source_path.is_file():
        return False
    if isinstance(preview, Mapping) and preview.get("container_type") == "zip":
        return False
    return not is_probably_binary(source_path)


def search_plain_text_source_stream(
    source_path: Path,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
    byte_offset: int,
    max_search_bytes: int,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    normalized_offset = max(0, int_or_default(byte_offset, 0))
    normalized_bytes = normalize_limit(
        max_search_bytes,
        default=DEFAULT_SOURCE_SEARCH_BYTES,
        maximum=MAX_SOURCE_SEARCH_BYTES,
    )
    try:
        total_size = source_path.stat().st_size
        with source_path.open("rb") as handle:
            handle.seek(min(normalized_offset, total_size))
            blob = handle.read(normalized_bytes)
    except OSError as exc:
        return [], {
            "plain_text_stream_search": True,
            "stream_status": f"read-failed: {exc}",
            "byte_offset": normalized_offset,
            "bytes_read": 0,
            "max_search_bytes": normalized_bytes,
            "next_byte_offset": normalized_offset,
            "stream_truncated": False,
        }

    if is_probably_binary_bytes(blob):
        return [], {
            "plain_text_stream_search": True,
            "stream_status": "binary-window-skipped",
            "byte_offset": normalized_offset,
            "bytes_read": len(blob),
            "max_search_bytes": normalized_bytes,
            "next_byte_offset": min(total_size, normalized_offset + len(blob)),
            "stream_truncated": normalized_offset + len(blob) < total_size,
        }

    text = blob.decode("utf-8", errors="replace")
    matches = search_preview_text(
        text,
        keywords,
        relative_path=relative_path,
        limit=limit,
        context=context,
    )
    for match in matches:
        local_offset = int_or_default(match.get("offset"), 0)
        match["offset"] = normalized_offset + local_offset
        match["window_offset"] = local_offset
        match["byte_offset"] = normalized_offset
        match["citation"] = (
            f"{relative_path} byte-window {normalized_offset} offset {match['offset']} "
            f"keyword {match['keyword']}"
        )
        match["source_path"] = relative_path

    next_offset = min(total_size, normalized_offset + len(blob))
    return matches, {
        "plain_text_stream_search": True,
        "stream_status": "searched",
        "byte_offset": normalized_offset,
        "bytes_read": len(blob),
        "max_search_bytes": normalized_bytes,
        "next_byte_offset": next_offset,
        "stream_truncated": next_offset < total_size,
        "offset_semantics": "decoded-character-offset-from-byte-window",
    }


def search_preview_text(
    text: str,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
) -> list[dict[str, object]]:
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    normalized_context = normalize_limit(context, default=120, maximum=2_000)
    lower_text = text.lower()
    original_offset = lowered_offset_map(text, lower_text)
    matches: list[dict[str, object]] = []
    for keyword in keywords:
        start = 0
        while len(matches) < normalized_limit:
            index = lower_text.find(keyword, start)
            if index < 0:
                break
            offset = original_offset(index)
            line = text.count("\n", 0, offset) + 1
            line_start = text.rfind("\n", 0, offset) + 1
            snippet_start = max(0, offset - normalized_context)
            snippet_end = min(len(text), offset + len(keyword) + normalized_context)
            matches.append(
                {
                    "match_id": f"{hashlib.sha256(f'{relative_path}:{keyword}:{offset}'.encode('utf-8', 'surrogatepass')).hexdigest()[:16]}",
                    "keyword": keyword,
                    "line": line,
                    "offset": offset,
                    "line_offset": offset - line_start,
                    "snippet": text[snippet_start:snippet_end].replace("\n", "\\n"),
                    "citation": f"{relative_path} line {line} offset {offset} keyword {keyword}",
                    "source_path": relative_path,
                }
            )
            start = index + max(1, len(keyword))
        if len(matches) >= normalized_limit:
            break
    matches.sort(key=lambda item: int(item["offset"]))
    return matches[:normalized_limit]


def search_sqlite_source(
    source_path: Path,
    keywords: Sequence[str],
    *,
    relative_path: str,
    limit: int,
    context: int,
    row_scan_limit: int = 5_000,
) -> tuple[list[dict[str, object]], dict[str, object]]:
    normalized_limit = normalize_limit(limit, default=100, maximum=10_000)
    normalized_context = normalize_limit(context, default=120, maximum=2_000)
    max_rows = normalize_limit(row_scan_limit, default=5_000, maximum=100_000)
    matches: list[dict[str, object]] = []
    scanned_tables = 0
    scanned_rows = 0
    searchable_columns = 0
    scan_truncated = False
    provenance: dict[str, object] = {}
    with contextlib.ExitStack() as stack:
        try:
            connection = stack.enter_context(open_sqlite_snapshot(source_path, provenance=provenance))
        except sqlite3.Error as exc:
            return [], {
                "sqlite_search": True,
                "sqlite_status": f"open-failed: {exc}",
                "sqlite_scanned_tables": 0,
                "sqlite_scanned_rows": 0,
                "sqlite_searchable_columns": 0,
            }
        connection.text_factory = decode_sqlite_text
        try:
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
            ).fetchall()
        except sqlite3.Error as exc:
            return [], {
                "sqlite_search": True,
                "sqlite_status": f"schema-read-failed: {exc}",
                "sqlite_scanned_tables": 0,
                "sqlite_scanned_rows": 0,
                "sqlite_searchable_columns": 0,
            }
        for table_row in table_rows:
            if len(matches) >= normalized_limit or scanned_rows >= max_rows:
                scan_truncated = True
                break
            table = str(table_row["name"])
            row_budget = max_rows - scanned_rows
            columns = sqlite_searchable_columns(connection, table, max_rows=row_budget)
            if not columns:
                scan_truncated = scan_truncated or _sqlite_has_more_rows(connection, table, row_budget)
                continue
            scanned_tables += 1
            searchable_columns += len(columns)
            select_columns = ", ".join(
                quote_sqlite_identifier(column) if is_text else sqlite_text_only_sql(column) for column, is_text in columns.items()
            )
            has_rowid = sqlite_table_has_rowid(connection, table)
            rowid_select = "rowid AS __rapid_rowid, " if has_rowid else ""
            try:
                rows = connection.execute(
                    f"SELECT {rowid_select}{select_columns} "
                    f"FROM {quote_sqlite_identifier(table)} LIMIT ?",
                    (row_budget + 1,),
                )
            except sqlite3.Error:
                continue
            try:
                for row in rows:
                    if scanned_rows >= max_rows:
                        scan_truncated = True
                        break
                    scanned_rows += 1
                    rowid = row["__rapid_rowid"] if has_rowid and "__rapid_rowid" in row.keys() else ""
                    for column in columns:
                        value = row[column]
                        if value is None:
                            continue
                        text = str(value)
                        for match in search_preview_text(
                            text,
                            keywords,
                            relative_path=relative_path,
                            limit=normalized_limit - len(matches),
                            context=normalized_context,
                        ):
                            match.update(
                                {
                                    "table": table,
                                    "column": column,
                                    "rowid": rowid,
                                    "citation": (
                                        f"{relative_path} table {table} rowid {rowid} "
                                        f"column {column} offset {match['offset']} keyword {match['keyword']}"
                                    ),
                                    "source_path": relative_path,
                                }
                            )
                            matches.append(match)
                            if len(matches) >= normalized_limit:
                                break
                        if len(matches) >= normalized_limit:
                            break
                    if len(matches) >= normalized_limit:
                        scan_truncated = True
                        break
            finally:
                # A mid-iteration cursor keeps the snapshot file locked on
                # Windows and breaks tempdir cleanup; always finalize it.
                rows.close()
    return matches[:normalized_limit], {
        "sqlite_search": True,
        "sqlite_status": "searched",
        "sqlite_scanned_tables": scanned_tables,
        "sqlite_scanned_rows": scanned_rows,
        "sqlite_searchable_columns": searchable_columns,
        "sqlite_row_scan_limit": max_rows,
        "sqlite_scan_truncated": scan_truncated,
        "sqlite_snapshot": provenance,
    }


def _sqlite_has_more_rows(connection: sqlite3.Connection, table: str, rows: int) -> bool:
    try:
        return connection.execute(f"SELECT 1 FROM {quote_sqlite_identifier(table)} LIMIT 1 OFFSET ?", (rows,)).fetchone() is not None
    except sqlite3.Error:
        return True


def sqlite_searchable_columns(connection: sqlite3.Connection, table: str, *, max_rows: int) -> dict[str, bool]:
    """Column -> whether its declared type is a text type; empty when the table has no text to search.

    A table without a text type is searched only when one of its first ``max_rows`` rows holds text,
    so tables of numbers do not use up the row limit.
    """
    try:
        rows = connection.execute(f"PRAGMA table_info({quote_sqlite_identifier(table)})").fetchall()
        columns = {str(row[1]): is_sqlite_text_type(str(row[2] or "")) for row in rows}
        if columns and not any(columns.values()) and not sqlite_holds_text(connection, table, list(columns), max_rows=max_rows):
            return {}
    except sqlite3.Error:
        return {}
    return columns
