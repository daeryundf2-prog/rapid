"""One case search: matches from every requested source, filtered, enriched and counted."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping, Sequence

from .cursors import case_search_source_requested
from .documents import case_document_extraction_errors, search_indexed_documents
from .matches import (
    CASE_SEARCH_HIT_TYPE_LABELS,
    attach_review_marks,
    case_search_hit_type,
    enrich_case_search_matches,
)
from .records import (
    ARTIFACT_SOURCES,
    search_artifacts,
    search_events,
    search_file_records,
)
from .row_filter import CaseRowFilter


def collect_case_matches(
    connection: sqlite3.Connection,
    case_id: str,
    keywords: list[str],
    *,
    source_filter: set[str],
    row_filter: CaseRowFilter,
    review_status: str | None,
    verification_status: str | None,
    query_limit: int,
    scan_candidate_limit: int,
    window: int,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """``(matches, document extraction errors)`` of the requested sources, in review-priority order within
    each ``window`` matches of a source: the order of the first windows does not depend on how many follow.

    ``row_filter`` drops rows before ``query_limit`` cuts them; the verdict checks below use the shown mark."""
    matches: list[dict[str, object]] = []
    document_errors: list[dict[str, object]] = []

    def add(found: list[dict[str, object]]) -> None:
        matches.extend({**match, "_window": place // window} for place, match in enumerate(found))

    if case_search_source_requested(source_filter, "documents"):
        add(search_indexed_documents(connection, case_id, keywords, query_limit, row_filter))
        document_errors = case_document_extraction_errors(connection, case_id)
    if case_search_source_requested(source_filter, "files"):
        add(search_file_records(connection, case_id, keywords, query_limit, scan_candidate_limit, row_filter))
    if case_search_source_requested(source_filter, "artifacts", "indicators"):
        wanted = ARTIFACT_SOURCES & source_filter or ARTIFACT_SOURCES
        add(search_artifacts(connection, case_id, keywords, query_limit, scan_candidate_limit, wanted, row_filter))
    if case_search_source_requested(source_filter, "timeline"):
        add(search_events(connection, case_id, keywords, query_limit, scan_candidate_limit, row_filter))
    matches = attach_review_marks(connection, case_id, matches)
    if source_filter:
        matches = [match for match in matches if str(match.get("source") or "") in source_filter]
    if review_status:
        matches = [
            match
            for match in matches
            if str((match.get("review") or {}).get("status") or "unreviewed") == review_status
        ]
    if verification_status:
        matches = [
            match
            for match in matches
            if str((match.get("review") or {}).get("verification_status") or "unverified") == verification_status
        ]
    matches = enrich_case_search_matches(matches, keywords)
    matches.sort(key=lambda match: match["_window"])
    for match in matches:
        del match["_window"]
        # One record can hit as its raw row, a detection, a summary and a timeline event.
        match["hit_type"] = case_search_hit_type(match)
        match["hit_type_label"] = CASE_SEARCH_HIT_TYPE_LABELS[match["hit_type"]]
    return matches, document_errors


def count_case_matches(matches: Sequence[Mapping[str, object]], keywords: Iterable[str]) -> dict[str, dict[str, int]]:
    """The page's match counts by source, hit type, keyword and review priority."""
    source_counts: dict[str, int] = {}
    hit_type_counts: dict[str, int] = {}
    keyword_counts: dict[str, int] = {keyword.lower(): 0 for keyword in keywords}
    priority_counts: dict[str, int] = {}
    for match in matches:
        source = str(match.get("source") or "unknown")
        source_counts[source] = source_counts.get(source, 0) + 1
        hit_type_counts[str(match["hit_type"])] = hit_type_counts.get(str(match["hit_type"]), 0) + 1
        priority_level = str((match.get("review_priority") or {}).get("level") or "low")
        priority_counts[priority_level] = priority_counts.get(priority_level, 0) + 1
        for keyword in match.get("matched_keywords", []):
            keyword_counts[str(keyword).lower()] = keyword_counts.get(str(keyword).lower(), 0) + 1
    return {
        "source_counts": source_counts,
        "hit_type_counts": hit_type_counts,
        "keyword_counts": keyword_counts,
        "priority_counts": priority_counts,
    }
