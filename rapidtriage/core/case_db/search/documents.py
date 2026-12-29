"""Indexed document search: FTS, substring scan and extraction errors."""

from __future__ import annotations

import functools
import sqlite3
import sys
from collections.abc import Mapping

from ...textnorm import (
    locate_normalized,
    normalize_nfc,
    normalize_search_term,
    normalize_search_text,
)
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
    trigram = document_trigram_available(connection)
    table = DOCUMENT_TRIGRAM_TABLE if trigram else "indexed_document_fts"
    # WHY: SQLite trigram indexes cannot match terms shorter than three characters.
    spellings = {term: index_spellings(term) for term in keywords}
    indexed_terms = [form for forms in spellings.values() for form in forms if not trigram or len(normalize_nfc(form.strip())) >= 3]
    scan_terms = [term for term, forms in spellings.items() if trigram and _needs_scan(forms)]
    results: list[dict[str, object]] = []
    seen: set[str] = set()
    if indexed_terms:
        for row in _document_rows(connection, case_id, table, build_fts_query(indexed_terms), limit, row_filter):
            if row["target_id"] not in seen:
                seen.add(str(row["target_id"]))
                results.append(_document_match(connection, row, keywords))
    if scan_terms and (not limit or len(results) < limit):
        for match in _document_substring_matches(connection, case_id, scan_terms, keywords, limit, row_filter):
            if match["target_id"] not in seen:
                seen.add(str(match["target_id"]))
                results.append(match)
    return results[:limit] if limit else results


# Documents scanned by the short-term substring fallback (newest rows past
# the budget are not scanned; the match rows say so in ``recall_note``).
DOCUMENT_SUBSTRING_SCAN_BUDGET = 200_000


MAX_INDEX_SPELLINGS = 32


@functools.cache
def _expanding_letters() -> dict[str, tuple[str, ...]]:
    """Case folds of several characters and the letters that have them ("ss": ß and ẞ)."""
    found: dict[str, list[str]] = {}
    for char in map(chr, range(sys.maxunicode + 1)):
        folded = char.casefold()
        if len(folded) > 1:
            found.setdefault(folded, []).append(char)
    return {folded: tuple(letters) for folded, letters in found.items()}


def index_spellings(term: str) -> list[str]:
    """``term`` as typed, then the other spellings of the same letters: SQLite's tokenizers fold case one character
    at a time, so "strasse" does not find "Straße" by itself."""
    folded = normalize_search_term(term.strip())
    # WHY: the SQLite document indexes match both cases of a letter, so one of them is enough.
    expansions = [
        (fold, tuple({letter.lower(): letter for letter in reversed(letters)}.values()))
        for fold, letters in _expanding_letters().items() if fold in folded
    ]
    forms = [folded]
    seen = {folded}
    for form in forms:
        for fold, letters in expansions:
            offset = form.find(fold)
            while offset >= 0:
                for letter in letters:
                    variant = form[:offset] + letter + form[offset + len(fold):]
                    if variant not in seen:
                        seen.add(variant)
                        forms.append(variant)
                        if len(forms) == MAX_INDEX_SPELLINGS:
                            return list(dict.fromkeys([term, *forms]))
                offset = form.find(fold, offset + 1)
    return list(dict.fromkeys([term, *forms]))


def _needs_scan(forms: list[str]) -> bool:
    return len(forms) >= MAX_INDEX_SPELLINGS or any(len(normalize_nfc(form.strip())) < 3 for form in forms)


def document_substring_scan_capped(connection: sqlite3.Connection, case_id: str, keywords: list[str]) -> bool:
    """Whether a 1-2 character keyword is looked up in fewer documents than the case holds."""
    if not document_trigram_available(connection) or not any(_needs_scan(index_spellings(term)) for term in keywords):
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
        f"1~2글자 또는 표기가 많은 검색어는 문서 본문 부분 문자열 검사(최대 {budget}건)로 찾았습니다"
        + (f": 전체 {total}건 중 {budget}건만 검사해 일부 누락될 수 있습니다." if capped else ".")
    )
    matches: list[dict[str, object]] = []
    seen: set[str] = set()
    # WHY: Existing SQLite FTS tables hold the original text. The fallback folds both operands after NFC normalization.
    connection.create_function("case_search_text", 1, normalize_search_text, deterministic=True)
    def excerpt(text: str, needle: str) -> str:
        hit = locate_normalized(text, needle)
        if not hit:
            return ""
        display, start, end = hit
        left = max(0, start - 40)
        return display[left:max(left + 120, end)]

    connection.create_function("case_excerpt", 2, excerpt, deterministic=True)
    for term in terms:
        needle = normalize_search_term(term.strip())
        if not needle:
            continue
        # WHY: the SQLite index found every document that spells a longer term letter by letter; only one that holds a letter
        # folding to several can still match, and looking for that letter is far cheaper than folding every body.
        letters = [letter for fold, found in _expanding_letters().items() if fold in needle for letter in found] if len(needle) >= 3 else []
        holds_letter = f"({' OR '.join('instr(body, ?) > 0 OR instr(title, ?) > 0' for _ in letters)}) AND " if letters else ""
        rows = connection.execute(
            f"""
            SELECT id, citation_id, field_name, title,
                   case_excerpt(body, ?) AS snippet
            FROM (
                SELECT id, citation_id, field_name, title, body
                FROM indexed_document
                WHERE case_id = ?{where}
                ORDER BY id
                LIMIT ?
            )
            WHERE {holds_letter}(instr(case_search_text(body), ?) > 0 OR instr(case_search_text(title), ?) > 0)
            ORDER BY id
            LIMIT ?
            """,
            (needle, case_id, *filter_params, budget, *(letter for letter in letters for _ in range(2)), needle, needle, limit or -1),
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
                    "matched_keywords": _document_keywords(connection, target_id, keywords) or [term],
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


def _document_keywords(connection: sqlite3.Connection, target_id: object, keywords: list[str]) -> list[str]:
    """Only the original title and body are searchable, never FTS snippet markup."""
    row = connection.execute("SELECT title, body FROM indexed_document WHERE id = ?", (target_id,)).fetchone()
    hits = set(matched_keywords(row["title"], keywords)) | set(matched_keywords(row["body"], keywords))
    return [keyword for keyword in keywords if keyword in hits]


def _document_match(connection: sqlite3.Connection, row: Mapping[str, object], keywords: list[str]) -> dict[str, object]:
    return {
        "source": "documents",
        "citation_id": str(row["citation_id"]),
        "target_type": "indexed_document",
        "target_id": str(row["target_id"]),
        "title": str(row["title"]),
        "kind": str(row["kind"]),
        "matched_keywords": _document_keywords(connection, row["target_id"], keywords),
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
