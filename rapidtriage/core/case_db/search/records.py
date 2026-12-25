"""File record, artifact and event search: FTS with a bounded scan fallback."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable

from ...textnorm import json_search_text
from ..helpers import artifact_match_source, matched_keywords
from ..row_matches import artifact_match, event_match, file_match
from ..schema import (
    EVENT_TARGET_KEY_SQL,
    artifact_data_select_sql,
    artifact_row_data_json,
)
from .row_filter import NO_ROW_FILTER, CaseRowFilter

ARTIFACT_SOURCES = frozenset({"artifacts", "indicators"})


def fts_has_rows(connection: sqlite3.Connection, table: str, case_id: str) -> bool:
    """True when ``<table>_fts`` indexes any row of the case."""
    try:
        row = connection.execute(
            f"""
            SELECT 1
            FROM {table}_fts
            JOIN {table} ON {table}_fts.rowid = {table}.id
            WHERE {table}.case_id = ?
            LIMIT 1
            """,
            (case_id,),
        ).fetchone()
    except sqlite3.OperationalError:
        return False
    return row is not None


def _search_records(
    connection: sqlite3.Connection,
    table: str,
    case_id: str,
    keywords: list[str],
    limit: int,
    fts: Callable[[str], list[dict[str, object]]],
    scan: Callable[[list[str]], list[dict[str, object]]],
) -> list[dict[str, object]]:
    """Matches of ``fts`` (every row the index says may hold a keyword) and of ``scan`` for the keywords
    the index cannot narrow, or for all of them when the index has no match."""
    from ...search_fts import split_indexed_keywords

    if not fts_has_rows(connection, table, case_id):
        return scan(keywords)
    indexed, unindexed = split_indexed_keywords(connection, f"{table}_fts", keywords)
    query = " OR ".join(dict.fromkeys(query for query in indexed.values() if query))
    matches = fts(query) if query else []
    if unindexed or not matches:
        found = {match["target_id"] for match in matches}
        matches += [match for match in scan(unindexed or keywords) if match["target_id"] not in found]
    return matches[:limit] if limit else matches


def keywords_outside_index(connection: sqlite3.Connection, table: str, case_id: str, keywords: list[str]) -> list[str]:
    """The keywords ``<table>_fts`` cannot narrow (symbols only, too many index words): a bounded scan looks them up."""
    from ...search_fts import split_indexed_keywords

    return split_indexed_keywords(connection, f"{table}_fts", keywords)[1] if fts_has_rows(connection, table, case_id) else []


def search_file_records(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    row_filter: CaseRowFilter = NO_ROW_FILTER,
) -> list[dict[str, object]]:
    return _search_records(
        connection,
        "file_record",
        case_id,
        keywords,
        limit,
        lambda query: search_file_records_fts(connection, case_id, keywords, limit, query, row_filter),
        lambda wanted: search_file_records_scan(connection, case_id, keywords, limit, scan_candidate_limit, wanted, row_filter),
    )


def search_file_records_scan(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    wanted: list[str],
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    """The first ``scan_candidate_limit`` rows that hold one of ``wanted``."""
    where, filter_params = row_filter.where("file_record")
    rows = connection.execute(
        f"""
        SELECT citation_id, id, path, normalized_path, extension, size_bytes, modified_at, hash_md5, hash_sha1, hash_sha256
        FROM file_record
        WHERE case_id = ?{where}
        ORDER BY id ASC
        LIMIT ?
        """,
        (case_id, *filter_params, scan_candidate_limit),
    ).fetchall()
    matches = []
    for row in rows:
        haystack = " ".join(
            str(row[key] or "")
            for key in ("path", "extension", "size_bytes", "modified_at")
        )
        if not matched_keywords(haystack, wanted):
            continue
        hits = matched_keywords(haystack, keywords)
        match = file_match(row, hits, str(row["path"]), from_fts=False)
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches


def search_file_records_fts(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    query: str,
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    where, filter_params = row_filter.where("file_record")
    try:
        rows = connection.execute(
            f"""
            SELECT
                file_record.citation_id,
                file_record.id,
                file_record.path,
                file_record.normalized_path,
                file_record.extension,
                file_record.size_bytes,
                file_record.modified_at,
                file_record.hash_md5,
                file_record.hash_sha1,
                file_record.hash_sha256,
                snippet(file_record_fts, 0, '[', ']', ' ... ', 24) AS snippet
            FROM file_record_fts
            JOIN file_record ON file_record_fts.rowid = file_record.id
            WHERE file_record.case_id = ?
              AND file_record_fts MATCH ?{where}
            ORDER BY rank
            """,
            (case_id, query, *filter_params),
        )
    except sqlite3.OperationalError:
        return []
    matches: list[dict[str, object]] = []
    for examined, row in enumerate(rows):
        if not row_filter.within_budget("files", examined):
            break
        haystack = " ".join(str(row[key] or "") for key in ("path", "extension", "hash_md5", "hash_sha1", "hash_sha256"))
        hits = matched_keywords(haystack, keywords)
        if not hits:
            continue
        match = file_match(row, hits, str(row["snippet"] or row["path"]), from_fts=True)
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches


def search_artifacts(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    sources: frozenset[str] = ARTIFACT_SOURCES,
    row_filter: CaseRowFilter = NO_ROW_FILTER,
) -> list[dict[str, object]]:
    """Artifact and/or indicator rows (``sources``)."""
    return _search_records(
        connection,
        "artifact",
        case_id,
        keywords,
        limit,
        lambda query: search_artifacts_fts(connection, case_id, keywords, limit, query, sources, row_filter),
        lambda wanted: search_artifacts_scan(connection, case_id, keywords, limit, scan_candidate_limit, wanted, sources, row_filter),
    )


def search_artifacts_scan(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    wanted: list[str],
    sources: frozenset[str],
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    """The first ``scan_candidate_limit`` rows that hold one of ``wanted``."""
    where, filter_params = row_filter.where("artifact")
    rows = connection.execute(
        f"""
        SELECT citation_id, id, artifact_type, title, summary, {artifact_data_select_sql(connection)}
        FROM artifact
        WHERE case_id = ?{where}
        ORDER BY id ASC
        LIMIT ?
        """,
        (case_id, *filter_params, scan_candidate_limit),
    ).fetchall()
    matches = []
    for row in rows:
        if artifact_match_source(str(row["artifact_type"])) not in sources:
            continue
        data_json = artifact_row_data_json(row)
        haystack = " ".join(str(value or "") for value in (row["artifact_type"], row["title"], row["summary"], json_search_text(data_json)))
        if not matched_keywords(haystack, wanted):
            continue
        hits = matched_keywords(haystack, keywords)
        match = artifact_match(row, data_json, hits, str(row["summary"] or row["artifact_type"]))
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches


def search_artifacts_fts(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    query: str,
    sources: frozenset[str],
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    where, filter_params = row_filter.where("artifact")
    try:
        rows = connection.execute(
            f"""
            SELECT
                artifact.citation_id,
                artifact.id,
                artifact.artifact_type,
                artifact.title,
                artifact.summary,
                {artifact_data_select_sql(connection, "artifact")},
                snippet(artifact_fts, 2, '[', ']', ' ... ', 18) AS snippet
            FROM artifact_fts
            JOIN artifact ON artifact_fts.rowid = artifact.id
            WHERE artifact.case_id = ?
              AND artifact_fts MATCH ?{where}
            ORDER BY rank
            """,
            (case_id, query, *filter_params),
        )
    except sqlite3.OperationalError:
        return []
    matches: list[dict[str, object]] = []
    for examined, row in enumerate(rows):
        if not row_filter.within_budget("artifacts", examined):
            break
        if artifact_match_source(str(row["artifact_type"])) not in sources:
            continue
        data_json = artifact_row_data_json(row)
        hits = matched_keywords(f"{row['title']} {row['summary']} {json_search_text(data_json)}", keywords)
        if not hits:
            continue
        match = artifact_match(row, data_json, hits, str(row["summary"] or row["snippet"] or row["artifact_type"]))
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches


def search_events(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    row_filter: CaseRowFilter = NO_ROW_FILTER,
) -> list[dict[str, object]]:
    return _search_records(
        connection,
        "event",
        case_id,
        keywords,
        limit,
        lambda query: search_events_fts(connection, case_id, keywords, limit, query, row_filter),
        lambda wanted: search_events_scan(connection, case_id, keywords, limit, scan_candidate_limit, wanted, row_filter),
    )


def search_events_scan(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    scan_candidate_limit: int,
    wanted: list[str],
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    """The first ``scan_candidate_limit`` rows that hold one of ``wanted``."""
    where, filter_params = row_filter.where("event")
    rows = connection.execute(
        f"""
        SELECT citation_id, id, event_type, timestamp, target, description, source, {EVENT_TARGET_KEY_SQL}
        FROM event
        WHERE case_id = ?{where}
        ORDER BY timestamp ASC, id ASC
        LIMIT ?
        """,
        (case_id, *filter_params, scan_candidate_limit),
    ).fetchall()
    matches = []
    for row in rows:
        haystack = " ".join(str(row[key] or "") for key in ("event_type", "timestamp", "target", "description", "source"))
        if not matched_keywords(haystack, wanted):
            continue
        hits = matched_keywords(haystack, keywords)
        match = event_match(row, hits, str(row["description"] or row["target"] or row["event_type"]))
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches


def search_events_fts(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    query: str,
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    where, filter_params = row_filter.where("event")
    try:
        rows = connection.execute(
            f"""
            SELECT
                event.citation_id,
                event.id,
                event.event_type,
                event.timestamp,
                event.target,
                event.description,
                event.source,
                {EVENT_TARGET_KEY_SQL},
                snippet(event_fts, 3, '[', ']', ' ... ', 24) AS snippet
            FROM event_fts
            JOIN event ON event_fts.rowid = event.id
            WHERE event.case_id = ?
              AND event_fts MATCH ?{where}
            ORDER BY rank
            """,
            (case_id, query, *filter_params),
        )
    except sqlite3.OperationalError:
        return []
    matches: list[dict[str, object]] = []
    for examined, row in enumerate(rows):
        if not row_filter.within_budget("timeline", examined):
            break
        haystack = " ".join(str(row[key] or "") for key in ("event_type", "timestamp", "target", "description", "source"))
        hits = matched_keywords(haystack, keywords)
        if not hits:
            continue
        match = event_match(
            row,
            hits,
            str(row["snippet"] or row["description"] or row["target"] or row["event_type"]),
        )
        match["metadata"] = {
            "timeline_source": str(row["source"] or ""),
            "search_backend": "sqlite-fts5",
        }
        if not row_filter.accepts(match):
            continue
        matches.append(match)
        if limit and len(matches) >= limit:
            break
    return matches
