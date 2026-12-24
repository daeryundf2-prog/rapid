"""Indexed document search: FTS, substring scan and extraction errors."""

from __future__ import annotations

import itertools
import sqlite3
from collections.abc import Mapping

from ...textnorm import normalize_nfc
from ..helpers import build_fts_query, matched_keywords, parse_json_object
from ..schema import DOCUMENT_TRIGRAM_TABLE, document_trigram_available
from .row_filter import NO_ROW_FILTER, CaseRowFilter


def search_indexed_documents(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    limit: int,
    row_filter: CaseRowFilter = NO_ROW_FILTER,
) -> list[dict[str, object]]:
    """Document hits: trigram substring index for 3+ character keywords (Korean
    particles attached), unicode61 prefix terms for shorter ones. A document hit
    carries no metadata, so a metadata condition matches none."""
    if row_filter.metadata:
        return []
    where, filter_params = row_filter.where("indexed_document")
    if document_trigram_available(connection):
        long_terms = [keyword for keyword in keywords if len(normalize_nfc(keyword.strip())) >= 3]
        short_terms = [keyword for keyword in keywords if keyword not in long_terms]
        results: list[dict[str, object]] = []
        seen: set[str] = set()
        if long_terms:
            for row in _document_rows(connection, case_id, DOCUMENT_TRIGRAM_TABLE, build_fts_query(long_terms), limit, row_filter):
                if row["target_id"] not in seen:
                    seen.add(str(row["target_id"]))
                    results.append(_document_match(connection, row, keywords))
        if short_terms:
            # Parser-quality r2: trigram cannot match 1-2 character terms and
            # unicode61 prefix terms miss them inside words ("근로계약서" for
            # "계약"): scan the document bodies for the substring (bounded).
            for match in _document_substring_matches(connection, case_id, short_terms, keywords, limit, row_filter):
                if match["target_id"] not in seen:
                    seen.add(str(match["target_id"]))
                    results.append(match)
        return results[:limit] if limit else results
    query = build_fts_query(keywords)
    rows = connection.execute(
        f"""
        SELECT
            indexed_document.citation_id,
            indexed_document.id,
            indexed_document.source_type,
            indexed_document.field_name,
            indexed_document.title,
            snippet(indexed_document_fts, 1, '[', ']', ' ... ', 16) AS snippet
        FROM indexed_document_fts
        JOIN indexed_document ON indexed_document_fts.rowid = indexed_document.id
        WHERE indexed_document.case_id = ?
          AND indexed_document_fts MATCH ?{where}
        ORDER BY rank
        LIMIT ?
        """,
        (case_id, query, *filter_params, limit or -1),
    ).fetchall()
    return [
        {
            "source": "documents",
            "citation_id": str(row["citation_id"]),
            "target_type": "indexed_document",
            "target_id": str(row["id"]),
            "title": str(row["title"]),
            "kind": str(row["field_name"]),
            "matched_keywords": _document_keywords(connection, row["id"], str(row["snippet"]), keywords),
            "preview": str(row["snippet"]),
        }
        for row in rows
    ]


# Documents scanned by the short-term substring fallback (newest rows past
# the budget are not scanned; the match rows say so in ``recall_note``).
DOCUMENT_SUBSTRING_SCAN_BUDGET = 200_000


def _letter_case_spellings(term: str) -> list[str]:
    """Every upper/lower-case spelling of a short ``term``, A-Z in lower case.

    WHY: SQLite lower() folds A-Z only, so other letters must be compared in each case they can have in a document.
    """
    if not term:
        return []
    choices = [{char.lower()} if char.isascii() else {char, char.lower(), char.upper()} for char in term]
    return sorted("".join(chars) for chars in itertools.product(*choices))


def document_substring_scan_capped(connection: sqlite3.Connection, case_id: str, keywords: list[str]) -> bool:
    """Whether a 1-2 character keyword is looked up in fewer documents than the case holds."""
    if not document_trigram_available(connection) or all(len(normalize_nfc(keyword.strip())) >= 3 for keyword in keywords):
        return False
    row = connection.execute(
        "SELECT 1 FROM indexed_document WHERE case_id = ? LIMIT 1 OFFSET ?", (case_id, DOCUMENT_SUBSTRING_SCAN_BUDGET)
    ).fetchone()
    return row is not None


def _document_substring_matches(
    connection: sqlite3.Connection,
    case_id: str,
    terms: list[str],
    keywords: list[str],
    limit: int,
    row_filter: CaseRowFilter = NO_ROW_FILTER,
    *,
    budget: int = DOCUMENT_SUBSTRING_SCAN_BUDGET,
) -> list[dict[str, object]]:
    where, filter_params = row_filter.where("indexed_document")
    total = connection.execute(
        f"SELECT count(*) FROM indexed_document WHERE case_id = ?{where}", (case_id, *filter_params)
    ).fetchone()[0]
    capped = int(total or 0) > budget
    note = (
        f"1~2글자 검색어는 문서 본문 부분 문자열 검사(최대 {budget}건)로 찾았습니다"
        + (f": 전체 {total}건 중 {budget}건만 검사해 일부 누락될 수 있습니다." if capped else ".")
    )
    matches: list[dict[str, object]] = []
    seen: set[str] = set()
    for term in terms:
        spellings = _letter_case_spellings(normalize_nfc(term.strip()))
        if not spellings:
            continue
        found_in = " OR ".join(f"instr(lower({column}), ?) > 0" for column in ("body", "title") for _ in spellings)
        first_hit = ", ".join("instr(lower(body), ?) - 40" for _ in spellings)
        rows = connection.execute(
            f"""
            SELECT id, citation_id, field_name, title,
                   substr(body, max(1, {first_hit}), 120) AS snippet
            FROM (
                SELECT id, citation_id, field_name, title, body
                FROM indexed_document
                WHERE case_id = ?{where}
                ORDER BY id
                LIMIT ?
            )
            WHERE {found_in}
            ORDER BY id
            LIMIT ?
            """,
            (*spellings, case_id, *filter_params, budget, *spellings, *spellings, limit or -1),
        ).fetchall()
        for row in rows:
            target_id = str(row["id"])
            if target_id in seen:
                continue
            seen.add(target_id)
            snippet = str(row["snippet"] or row["title"] or "")
            matches.append(
                {
                    "source": "documents",
                    "citation_id": str(row["citation_id"]),
                    "target_type": "indexed_document",
                    "target_id": target_id,
                    "title": str(row["title"]),
                    "kind": str(row["field_name"]),
                    "matched_keywords": _document_keywords(connection, target_id, snippet, keywords) or [term],
                    "preview": snippet,
                    "match_method": "substring-scan",
                    "recall_note": note,
                }
            )
    return matches


def _document_rows(
    connection: sqlite3.Connection,
    case_id: str,
    fts_table: str,
    query: str,
    limit: int,
    row_filter: CaseRowFilter,
) -> list[dict[str, object]]:
    where, filter_params = row_filter.where("indexed_document")
    rows = connection.execute(
        f"""
        SELECT
            indexed_document.citation_id,
            indexed_document.id,
            indexed_document.source_type,
            indexed_document.field_name,
            indexed_document.title,
            snippet({fts_table}, 1, '[', ']', ' ... ', 16) AS snippet
        FROM {fts_table}
        JOIN indexed_document ON {fts_table}.rowid = indexed_document.id
        WHERE indexed_document.case_id = ?
          AND {fts_table} MATCH ?{where}
        ORDER BY rank
        LIMIT ?
        """,
        (case_id, query, *filter_params, limit or -1),
    ).fetchall()
    return [
        {
            "citation_id": str(row["citation_id"]),
            "target_id": str(row["id"]),
            "title": str(row["title"]),
            "kind": str(row["field_name"]),
            "snippet": str(row["snippet"]),
        }
        for row in rows
    ]


def _document_keywords(connection: sqlite3.Connection, target_id: object, preview: str, keywords: list[str]) -> list[str]:
    """The ``keywords`` in the whole document (read only when the preview does not show them all)."""
    hits = matched_keywords(preview, keywords)
    if len(hits) == len(keywords):
        return hits
    row = connection.execute("SELECT title, body FROM indexed_document WHERE id = ?", (target_id,)).fetchone()
    return matched_keywords(f"{row['title']}\n{row['body']}", keywords)


def _document_match(connection: sqlite3.Connection, row: Mapping[str, object], keywords: list[str]) -> dict[str, object]:
    return {
        "source": "documents",
        "citation_id": str(row["citation_id"]),
        "target_type": "indexed_document",
        "target_id": str(row["target_id"]),
        "title": str(row["title"]),
        "kind": str(row["kind"]),
        "matched_keywords": _document_keywords(connection, row["target_id"], str(row["snippet"]), keywords),
        "preview": str(row["snippet"]),
    }


def case_document_extraction_errors(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    limit: int = 100,
) -> list[dict[str, object]]:
    rows = connection.execute(
        """
        SELECT citation_id, target_id, timestamp, params_json, error
        FROM audit_event
        WHERE case_id = ?
          AND action = 'document-text-extraction'
          AND result = 'failed'
        ORDER BY id DESC
        LIMIT ?
        """,
        (case_id, max(1, int(limit))),
    ).fetchall()
    errors: list[dict[str, object]] = []
    for row in rows:
        params = parse_json_object(str(row["params_json"] or "{}"))
        error = str(row["error"] or "document extraction failed")
        error_type = error.split(":", 1)[0] if ":" in error else "DocumentExtractionError"
        errors.append(
            {
                "citation_id": str(row["citation_id"]),
                "target_id": str(row["target_id"] or ""),
                "timestamp": str(row["timestamp"] or ""),
                "path": str(params.get("path") or ""),
                "kind": str(params.get("kind") or ""),
                "error": error,
                "reason": "case-db-document-text-extraction-failed",
                "error_type": error_type,
                "message": error.split(":", 1)[1].strip() if ":" in error else error,
                "recoverable": True,
                "effect": "case-search-documents-partial-coverage",
            }
        )
    return errors
