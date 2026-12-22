"""Case DB schema, index, FTS and cursor profile."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Sequence
from pathlib import Path

from ..case_db import (
    build_fts_query,
    case_db_fts_optimization_assessment,
    case_db_search_index_health,
)
from ..search_backend import stable_backend_sha256
from .constants import CASE_DB_PROFILE_TABLES, LargeCaseReadinessError


def profile_case_db(path: Path, *, keyword: str = "needle") -> dict[str, object]:
    if not path.is_file():
        raise LargeCaseReadinessError(f"Case DB not found: {path}")
    with contextlib.closing(sqlite3.connect(f"file:{path}?mode=ro", uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        tables = [
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        indexes = [
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
        ]
        fts_tables = [
            str(row["name"])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%_fts' ORDER BY name"
            ).fetchall()
        ]
        table_counts = {
            table_name: safe_table_count(connection, table_name)
            for table_name in CASE_DB_PROFILE_TABLES
            if table_name in tables
        }
        pragmas = {
            "journal_mode": read_pragma(connection, "journal_mode"),
            "page_count": read_pragma(connection, "page_count"),
            "page_size": read_pragma(connection, "page_size"),
            "freelist_count": read_pragma(connection, "freelist_count"),
        }
        assessment = case_db_fts_optimization_assessment(connection)
        search_diagnostics = case_db_search_diagnostics(connection, keyword=keyword, fts_tables=fts_tables)
        case_ids = [
            str(row["case_id"])
            for row in connection.execute("SELECT case_id FROM case_record ORDER BY case_id").fetchall()
        ]
        search_index_health = case_db_search_index_health_summary(connection, case_ids=case_ids)

    profile_without_hash: dict[str, object] = {
        "attached": True,
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "table_count": len(tables),
        "tables": tables,
        "index_count": len(indexes),
        "indexes": indexes,
        "fts_table_count": len(fts_tables),
        "fts_tables": fts_tables,
        "table_counts": table_counts,
        "total_profiled_rows": sum(table_counts.values()),
        "sqlite_pragmas": pragmas,
        "case_db_fts_optimization": assessment,
        "search_diagnostics": search_diagnostics,
        "search_index_health": search_index_health,
    }
    profile = dict(profile_without_hash)
    profile["profile_hash"] = stable_backend_sha256(profile_without_hash)
    return profile


def case_db_search_index_health_summary(
    connection: sqlite3.Connection,
    *,
    case_ids: Sequence[str],
) -> dict[str, object]:
    profiles = [case_db_search_index_health(connection, case_id) for case_id in case_ids]
    missing_total = sum(int(((profile.get("summary") or {}).get("missing_index_rows")) or 0) for profile in profiles)
    orphan_total = sum(int(((profile.get("summary") or {}).get("orphan_fts_rows")) or 0) for profile in profiles)
    error_total = sum(int(((profile.get("summary") or {}).get("error_count")) or 0) for profile in profiles)
    unhealthy_case_ids = [str(profile.get("case_id") or "") for profile in profiles if profile.get("status") != "healthy"]
    core: dict[str, object] = {
        "profile_version": "case-db-search-index-health-summary-v1",
        "case_count": len(profiles),
        "status": "healthy" if profiles and not unhealthy_case_ids else "needs-rebuild",
        "ready_for_large_case_search": bool(profiles) and not unhealthy_case_ids,
        "summary": {
            "missing_index_rows": missing_total,
            "orphan_fts_rows": orphan_total,
            "error_count": error_total,
            "unhealthy_case_count": len(unhealthy_case_ids),
        },
        "case_ids": list(case_ids),
        "unhealthy_case_ids": unhealthy_case_ids,
        "case_profiles": profiles,
        "blockers": []
        if profiles and not unhealthy_case_ids
        else [
            "run rapidtriage case-db <db> --case-id <case> --rebuild-search-indexes for every unhealthy case",
            "do not make no-hit or absence claims from this Case DB until search_index_health is healthy",
        ],
    }
    return {**core, "profile_hash": stable_backend_sha256(core)}


def safe_table_count(connection: sqlite3.Connection, table_name: str) -> int:
    try:
        row = connection.execute(f"SELECT COUNT(*) AS count FROM {table_name}").fetchone()
    except sqlite3.DatabaseError:
        return -1
    return int(row["count"]) if row is not None else 0


def read_pragma(connection: sqlite3.Connection, pragma_name: str) -> object:
    try:
        row = connection.execute(f"PRAGMA {pragma_name}").fetchone()
    except sqlite3.DatabaseError as exc:
        return f"pragma-error:{exc}"
    if row is None:
        return None
    return row[0]


def case_db_search_diagnostics(
    connection: sqlite3.Connection,
    *,
    keyword: str,
    fts_tables: Sequence[str],
) -> dict[str, object]:
    normalized_keyword = keyword.strip() or "needle"
    table_profiles = [
        case_db_fts_table_search_profile(connection, table_name=table_name, keyword=normalized_keyword)
        for table_name in fts_tables
    ]
    cursor_diagnostics = case_db_cursor_diagnostics(
        connection,
        keyword=normalized_keyword,
        fts_tables=fts_tables,
    )
    ready = (
        bool(table_profiles)
        and all(bool(item.get("query_plan_available")) for item in table_profiles)
        and bool(cursor_diagnostics.get("ready"))
    )
    core: dict[str, object] = {
        "profile_version": "case-db-search-diagnostics-v1",
        "keyword": normalized_keyword,
        "ready": ready,
        "fts_table_count": len(table_profiles),
        "fts_tables": table_profiles,
        "cursor_diagnostics": cursor_diagnostics,
        "diagnostic_scope": [
            "fts-row-count",
            "keyword-match-count",
            "explain-query-plan",
            "cursor-page-window-hashes",
            "stable-table-profile-hash",
        ],
        "commercial_gap_ids": ["#66", "#74", "#78", "#79"],
        "commercial_claim_allowed": False,
        "blockers": [
            "attach-real-million-row-case-db-search-run-before-commercial-claim",
            "attach-ui-virtualization-evidence-for-large-result-review",
            "attach-trusted-tool-query-plan-or-known-answer-diff",
        ],
    }
    return {**core, "profile_hash": stable_backend_sha256(core)}


def case_db_cursor_diagnostics(
    connection: sqlite3.Connection,
    *,
    keyword: str,
    fts_tables: Sequence[str],
    page_size: int = 1,
) -> dict[str, object]:
    normalized_keyword = keyword.strip() or "needle"
    normalized_page_size = max(1, min(100, int(page_size)))
    table_profiles = [
        case_db_fts_table_cursor_profile(
            connection,
            table_name=table_name,
            keyword=normalized_keyword,
            page_size=normalized_page_size,
        )
        for table_name in fts_tables
    ]
    pagination_proven_count = sum(bool(item.get("pagination_proven")) for item in table_profiles)
    errored_count = sum(1 for item in table_profiles if item.get("errors"))
    ready = bool(table_profiles) and all(bool(item.get("cursor_contract_ready")) for item in table_profiles)
    core: dict[str, object] = {
        "profile_version": "case-db-cursor-diagnostics-v1",
        "keyword": normalized_keyword,
        "page_size": normalized_page_size,
        "ready": ready,
        "summary": {
            "fts_table_count": len(table_profiles),
            "cursor_contract_ready_table_count": sum(
                bool(item.get("cursor_contract_ready")) for item in table_profiles
            ),
            "pagination_proven_table_count": pagination_proven_count,
            "errored_table_count": errored_count,
        },
        "tables": table_profiles,
        "diagnostic_scope": [
            "deterministic-rowid-order",
            "page-one-row-hash",
            "page-two-row-hash-when-available",
            "next-offset-hash",
            "non-overlap-proof",
        ],
        "commercial_gap_ids": ["#78", "#79"],
        "commercial_claim_allowed": False,
        "blockers": []
        if pagination_proven_count
        else [
            "seed-at-least-two-matching-case-db-rows-to-prove-next-cursor-pagination",
            "attach-browser-row-window-evidence-before-ui-virtualization-claims",
        ],
    }
    return {**core, "profile_hash": stable_backend_sha256(core)}


def case_db_fts_table_cursor_profile(
    connection: sqlite3.Connection,
    *,
    table_name: str,
    keyword: str,
    page_size: int,
) -> dict[str, object]:
    quoted = quote_sqlite_identifier(table_name)
    query = build_fts_query([keyword])
    errors: list[str] = []
    page_one_rowids: list[int] = []
    page_two_rowids: list[int] = []
    has_more = False
    next_offset = 0

    def read_page(offset: int) -> list[int]:
        rows = connection.execute(
            f"""
            SELECT rowid
            FROM {quoted}
            WHERE {quoted} MATCH ?
            ORDER BY rowid ASC
            LIMIT ?
            OFFSET ?
            """,
            (query, page_size + 1, offset),
        ).fetchall()
        return [int(row["rowid"] if isinstance(row, sqlite3.Row) else row[0]) for row in rows]

    try:
        first_window = read_page(0)
        page_one_rowids = first_window[:page_size]
        has_more = len(first_window) > page_size
        if has_more:
            next_offset = page_size
            second_window = read_page(next_offset)
            page_two_rowids = second_window[:page_size]
    except sqlite3.DatabaseError as exc:
        errors.append(f"cursor-page-error:{exc}")

    scope = {
        "table": table_name,
        "keyword": keyword,
        "page_size": page_size,
        "ordering": "rowid-ascending",
    }
    page_one_hash = stable_backend_sha256(
        {"scope": scope, "offset": 0, "rowids": page_one_rowids}
    )
    page_two_hash = (
        stable_backend_sha256({"scope": scope, "offset": next_offset, "rowids": page_two_rowids})
        if has_more
        else ""
    )
    non_overlapping_pages = not (set(page_one_rowids) & set(page_two_rowids))
    core: dict[str, object] = {
        "table": table_name,
        "keyword": keyword,
        "page_size": page_size,
        "ordering": "rowid-ascending",
        "cursor_contract_ready": not errors,
        "pagination_proven": bool(has_more and page_two_rowids and non_overlapping_pages),
        "has_more": has_more,
        "next_offset": next_offset if has_more else None,
        "next_offset_hash": stable_backend_sha256({"scope": scope, "offset": next_offset}) if has_more else "",
        "page_one_rowids": page_one_rowids,
        "page_two_rowids": page_two_rowids,
        "page_one_hash": page_one_hash,
        "page_two_hash": page_two_hash,
        "non_overlapping_pages": non_overlapping_pages,
        "rowid_sample_count": len(page_one_rowids) + len(page_two_rowids),
        "errors": errors,
    }
    return {**core, "cursor_profile_hash": stable_backend_sha256(core)}


def case_db_fts_table_search_profile(
    connection: sqlite3.Connection,
    *,
    table_name: str,
    keyword: str,
) -> dict[str, object]:
    quoted = quote_sqlite_identifier(table_name)
    errors: list[str] = []
    row_count = -1
    keyword_match_count = -1
    plan_details: list[str] = []
    try:
        row = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted}").fetchone()
        row_count = int(row["count"] if isinstance(row, sqlite3.Row) else row[0])
    except sqlite3.DatabaseError as exc:
        errors.append(f"row-count-error:{exc}")
    try:
        row = connection.execute(f"SELECT COUNT(*) AS count FROM {quoted} WHERE {quoted} MATCH ?", (keyword,)).fetchone()
        keyword_match_count = int(row["count"] if isinstance(row, sqlite3.Row) else row[0])
    except sqlite3.DatabaseError as exc:
        errors.append(f"match-count-error:{exc}")
    try:
        rows = connection.execute(
            f"EXPLAIN QUERY PLAN SELECT rowid FROM {quoted} WHERE {quoted} MATCH ? LIMIT 100",
            (keyword,),
        ).fetchall()
        plan_details = [str(row["detail"] if isinstance(row, sqlite3.Row) else row[-1]) for row in rows]
    except sqlite3.DatabaseError as exc:
        errors.append(f"query-plan-error:{exc}")
    core: dict[str, object] = {
        "table": table_name,
        "row_count": row_count,
        "keyword_match_count": keyword_match_count,
        "query_plan_available": bool(plan_details) and not any(item.startswith("query-plan-error:") for item in errors),
        "query_plan_details": plan_details,
        "errors": errors,
    }
    return {**core, "table_profile_hash": stable_backend_sha256(core)}


def quote_sqlite_identifier(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'
