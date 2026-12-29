"""Search execution plan, result window and what an empty result may claim."""

from __future__ import annotations

import sqlite3
from collections.abc import Collection, Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    CASE_DB_SEARCH_MIN_SCAN_ROWS,
    CASE_DB_SEARCH_SCAN_OVERSAMPLE,
    CASE_DB_SEARCH_SCAN_ROW_LIMIT,
    CASE_SEARCH_CURSOR_VERSION,
)
from ..fts import case_db_search_index_health
from ..helpers import stable_payload_sha256
from ..review import build_review_queue_source_viewer_locator
from ..run_search_rows import outdated_imports, run_imports
from .cursors import case_search_source_requested
from .documents import DOCUMENT_SUBSTRING_SCAN_BUDGET, document_substring_scan_capped
from .records import fts_has_rows, keywords_outside_index


def case_table_has_more_than_scan_limit(
    connection: sqlite3.Connection,
    *,
    table_name: str,
    case_id: str,
    scan_candidate_limit: int,
) -> bool:
    if scan_candidate_limit <= 0:
        return False
    row = connection.execute(
        f"""
        SELECT 1
        FROM {table_name}
        WHERE case_id = ?
        ORDER BY id ASC
        LIMIT 1 OFFSET ?
        """,
        (case_id, scan_candidate_limit),
    ).fetchone()
    return row is not None


def build_case_search_execution_plan(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    source_filter: set[str],
    limit: int,
    cursor_offset: int,
    retrieval_limit: int,
    scan_candidate_limit: int,
    keywords: Sequence[str] = (),
) -> dict[str, object]:
    requested_sources = sorted(source_filter)
    search_index_health = case_db_search_index_health(connection, case_id)
    health_by_source = {
        str(row.get("source") or ""): row
        for row in search_index_health.get("indexes", [])
        if isinstance(row, Mapping)
    }
    sources: list[dict[str, object]] = []

    def add_source(
        *,
        source: str,
        requested: bool,
        backend: str,
        table_name: str,
        uses_scan_cap: bool,
        fts_table: str = "",
        notes: Sequence[str] = (),
    ) -> None:
        scanned = keywords_outside_index(connection, table_name, case_id, list(keywords)) if fts_table and source != "documents" else []
        if scanned:
            uses_scan_cap = True
            notes = (*notes, f"looked up by a bounded scan, not by the index: {', '.join(scanned)}")
        health = health_by_source.get(source, {})
        health_status = str(health.get("status") or "unknown")
        missing_index_rows = int(health.get("missing_index_rows") or 0)
        orphan_fts_rows = int(health.get("orphan_fts_rows") or 0)
        entry: dict[str, object] = {
            "source": source,
            "requested": requested,
            "backend": backend if requested else "skipped",
            "table": table_name,
            "fts_table": fts_table,
            "search_index_status": health_status,
            "missing_index_rows": missing_index_rows,
            "orphan_fts_rows": orphan_fts_rows,
            "limit": limit,
            "cursor_offset": cursor_offset,
            "retrieval_limit": retrieval_limit,
            "scan_candidate_limit": scan_candidate_limit if uses_scan_cap else None,
            "partial_coverage_warning": False,
            "notes": list(notes),
        }
        if requested and uses_scan_cap:
            has_more = case_table_has_more_than_scan_limit(
                connection,
                table_name=table_name,
                case_id=case_id,
                scan_candidate_limit=scan_candidate_limit,
            )
            entry["partial_coverage_warning"] = has_more
            if has_more:
                entry["notes"].append(
                    "bounded scan reached candidate cap; use FTS-backed sources or narrower filters for complete large-case search"
                )
        if requested and source == "artifacts" and outdated_imports(connection, run_imports(connection, case_id)):
            entry["partial_coverage_warning"] = True
            entry["notes"].append(
                "imported by an older version: values that every row of a type shares are not indexed; run case-db --rebuild-search-indexes before absence claims"
            )
        if requested and health_status not in ("healthy", "unknown"):
            entry["partial_coverage_warning"] = True
            entry["notes"].append(
                "search index health is not clean; run case-db --search-index-health and --rebuild-search-indexes before absence claims"
            )
        sources.append(entry)

    add_source(
        source="documents",
        requested=case_search_source_requested(source_filter, "documents"),
        backend="sqlite-fts5",
        table_name="indexed_document",
        fts_table="indexed_document_fts",
        uses_scan_cap=False,
        notes=("full-text index over extracted/OCR/document text",),
    )
    documents = sources[-1]
    if documents["requested"] and document_substring_scan_capped(connection, case_id, list(keywords)):
        documents["partial_coverage_warning"] = True
        documents["notes"].append(
            f"1-2 character keywords or terms with many alternative spellings are looked up by a substring scan of the first {DOCUMENT_SUBSTRING_SCAN_BUDGET:,} documents only"
        )
    file_requested = case_search_source_requested(source_filter, "files")
    file_uses_fts = file_requested and fts_has_rows(connection, "file_record", case_id)
    add_source(
        source="files",
        requested=file_requested,
        backend="sqlite-fts5" if file_uses_fts else "bounded-scan",
        table_name="file_record",
        fts_table="file_record_fts" if file_uses_fts else "",
        uses_scan_cap=not file_uses_fts,
        notes=("file path/extension/hash metadata search uses FTS5 when file_record_fts rows are present",),
    )
    artifact_requested = case_search_source_requested(source_filter, "artifacts", "indicators")
    artifact_uses_fts = artifact_requested and fts_has_rows(connection, "artifact", case_id)
    add_source(
        source="artifacts",
        requested=artifact_requested,
        backend="sqlite-fts5" if artifact_uses_fts else "bounded-scan",
        table_name="artifact",
        fts_table="artifact_fts" if artifact_uses_fts else "",
        uses_scan_cap=not artifact_uses_fts,
        notes=("artifact and indicator rows share this backend; source filters are applied after matching",),
    )
    timeline_requested = case_search_source_requested(source_filter, "timeline")
    timeline_uses_fts = timeline_requested and fts_has_rows(connection, "event", case_id)
    add_source(
        source="timeline",
        requested=timeline_requested,
        backend="sqlite-fts5" if timeline_uses_fts else "bounded-scan",
        table_name="event",
        fts_table="event_fts" if timeline_uses_fts else "",
        uses_scan_cap=not timeline_uses_fts,
        notes=("timeline event type/time/target/description/source search uses FTS5 when event_fts rows are present",),
    )
    return {
        "profile_version": "case-search-large-case-plan-v1",
        "case_id": case_id,
        "requested_sources": requested_sources,
        "scan_policy": {
            "scan_candidate_limit": scan_candidate_limit,
            "cursor_offset": cursor_offset,
            "retrieval_limit": retrieval_limit,
            "min_scan_rows": CASE_DB_SEARCH_MIN_SCAN_ROWS,
            "max_scan_rows": CASE_DB_SEARCH_SCAN_ROW_LIMIT,
            "oversample_per_requested_result": CASE_DB_SEARCH_SCAN_OVERSAMPLE,
        },
        "sources": sources,
        "search_index_health": search_index_health,
        "commercial_gap_ids": ["#61", "#74", "#78", "#79"],
        "status": "validated-local-search-plan-validation-required"
        if search_index_health["status"] == "healthy"
        else "search-index-rebuild-required-before-absence-claims",
    }


_SOURCE_LABELS = {"documents": "문서", "files": "파일", "artifacts": "아티팩트·지표", "timeline": "타임라인"}


def partial_search_warning(plan: Mapping[str, object], cut_sources: Collection[str]) -> str:
    """That some requested sources were not searched to the end (empty: all were)."""
    sources = plan.get("sources")
    partial = {
        str(row["source"])
        for row in (sources if isinstance(sources, list) else [])
        if row.get("requested") and row.get("partial_coverage_warning")
    } | set(cut_sources)
    if not partial:
        return ""
    names = ", ".join(_SOURCE_LABELS.get(source, source) for source in sorted(partial))
    return f"일부 행만 검색했습니다: {names}. 나오지 않은 항목이 없다는 뜻이 아닙니다. 검색어나 조건을 좁혀 다시 검색하세요"


def _window_match_row(position: int, match: Mapping[str, object]) -> dict[str, object]:
    source_reference = match.get("source_reference") if isinstance(match.get("source_reference"), Mapping) else {}
    locator = build_review_queue_source_viewer_locator(match, {})
    raw_matched_terms = match.get("matched_keywords")
    matched_terms = raw_matched_terms if isinstance(raw_matched_terms, (list, tuple, set)) else []
    row_core = {
        "window_position": position,
        "source": str(match.get("source") or "unknown"),
        "target_type": str(match.get("target_type") or ""),
        "target_id": str(match.get("target_id") or ""),
        "citation_id": str(match.get("citation_id") or ""),
        "kind": str(match.get("kind") or ""),
        "title": str(match.get("title") or match.get("path") or ""),
        "path": str(match.get("path") or source_reference.get("path") or ""),
        "matched_keywords": [str(item) for item in matched_terms],
        "review_status": str((match.get("review") or {}).get("status") or "unreviewed")
        if isinstance(match.get("review"), Mapping)
        else "unreviewed",
        "verification_status": str((match.get("review") or {}).get("verification_status") or "unverified")
        if isinstance(match.get("review"), Mapping)
        else "unverified",
        "source_reference_hash": stable_payload_sha256(source_reference) if source_reference else "",
        "source_viewer_locator": locator,
    }
    return {**row_core, "row_hash": stable_payload_sha256(row_core)}


def build_case_search_result_window_manifest(
    *,
    case_id: str,
    keywords: Sequence[str],
    source_filter: set[str],
    metadata_filter: Mapping[str, str],
    review_status: str | None,
    verification_status: str | None,
    cursor_scope: str,
    page_offset: int,
    page_size: int,
    retrieval_limit: int,
    scan_candidate_limit: int,
    total_returnable_count: int,
    returned_matches: Sequence[Mapping[str, object]],
    source_counts: Mapping[str, int],
    keyword_counts: Mapping[str, int],
    priority_counts: Mapping[str, int],
    has_more: bool,
    next_cursor: str,
    large_case_search_plan: Mapping[str, object],
    review_workflow_summary: Mapping[str, object],
) -> dict[str, object]:
    source_plan_rows = [
        row for row in large_case_search_plan.get("sources", []) if isinstance(row, Mapping)
    ]
    partial_sources = [
        str(row.get("source") or "")
        for row in source_plan_rows
        if row.get("requested") and row.get("partial_coverage_warning")
    ]
    backend_counts: dict[str, int] = {}
    for row in source_plan_rows:
        if not row.get("requested"):
            continue
        backend = str(row.get("backend") or "unknown")
        backend_counts[backend] = backend_counts.get(backend, 0) + 1

    match_rows = [
        _window_match_row(position, match)
        for position, match in enumerate(returned_matches[:200], start=page_offset + 1)
    ]
    filter_after_retrieval = bool(metadata_filter)
    page_core = {
        "case_id": case_id,
        "query_scope_hash": cursor_scope,
        "page_offset": page_offset,
        "page_size": page_size,
        "match_row_hashes": [str(row.get("row_hash") or "") for row in match_rows],
    }
    satisfied = [
        "opaque cursor scope hash emitted",
        "page window row hashes emitted",
        "source viewer locators emitted",
        "source backend plan emitted",
        "bounded scan partial coverage disclosure emitted",
        "review workflow manifest linked",
    ]
    if next_cursor:
        satisfied.append("next cursor emitted for continued pagination")
    if not partial_sources:
        satisfied.append("no bounded source reported scan cap truncation")
    if filter_after_retrieval:
        satisfied.append("post-retrieval filter disclosure emitted")

    manifest_core: dict[str, object] = {
        "profile_version": "case-search-result-window-manifest-v1",
        "commercial_gap_ids": ["#61", "#74", "#78", "#79"],
        "case_id": case_id,
        "query_scope_hash": cursor_scope,
        "query_hash": stable_payload_sha256(
            {
                "case_id": case_id,
                "keywords": [str(keyword).strip().lower() for keyword in keywords],
                "sources": sorted(source_filter),
                "metadata": dict(sorted(metadata_filter.items())),
                "review_status": review_status or "",
                "verification_status": verification_status or "",
            }
        ),
        "page_window_hash": stable_payload_sha256(page_core),
        "cursor": {
            "profile_version": CASE_SEARCH_CURSOR_VERSION,
            "offset": page_offset,
            "page_size": page_size,
            "retrieval_limit": retrieval_limit,
            "scan_candidate_limit": scan_candidate_limit,
            "has_more": bool(has_more),
            "next_cursor_hash": stable_payload_sha256({"next_cursor": next_cursor}) if next_cursor else "",
        },
        "filters": {
            "sources": sorted(source_filter),
            "metadata": dict(sorted(metadata_filter.items())),
            "review_status": review_status or "",
            "verification_status": verification_status or "",
            "post_retrieval_filtering": filter_after_retrieval,
            "post_retrieval_filtering_warning": (
                "metadata filters are checked on each retrieved row before the result limit; treat absence as validation-required "
                "when bounded sources report partial coverage"
                if filter_after_retrieval
                else ""
            ),
        },
        "counts": {
            "returned_count": len(returned_matches),
            "total_returnable_count": total_returnable_count,
            "source_counts": dict(sorted(source_counts.items())),
            "keyword_counts": dict(sorted(keyword_counts.items())),
            "priority_counts": dict(sorted(priority_counts.items())),
            "backend_counts": dict(sorted(backend_counts.items())),
            "partial_source_count": len(partial_sources),
        },
        "large_case_controls": {
            "source_plan_profile": str(large_case_search_plan.get("profile_version") or ""),
            "source_plan_status": str(large_case_search_plan.get("status") or ""),
            "partial_sources": partial_sources,
            "bounded_window_rows": len(match_rows),
            "bounded_window_limit": 200,
            "window_truncated": len(returned_matches) > len(match_rows),
            "review_assignment_manifest_hash": str(review_workflow_summary.get("review_assignment_manifest_hash") or ""),
        },
        "match_rows": match_rows,
        "core_accuracy_gates": [
            build_accuracy_gate(
                61,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"query_scope_hash:{cursor_scope}",
                    f"page_window_hash:{stable_payload_sha256(page_core)}",
                    f"returned_count:{len(returned_matches)}",
                ],
            ),
            build_accuracy_gate(
                78,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"cursor_offset:{page_offset}",
                    f"page_size:{page_size}",
                    f"has_more:{bool(has_more)}",
                ],
            ),
            build_accuracy_gate(
                79,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"bounded_window_rows:{len(match_rows)}",
                    f"window_truncated:{len(returned_matches) > len(match_rows)}",
                    "ui:virtualized-table-compatible-window",
                ],
            ),
        ],
        "ready_for_court_absence_claim": not partial_sources and not filter_after_retrieval,
        "operator_warning": (
            "Use manifest_hash, page_window_hash, source locators, and source-plan warnings when moving search hits "
            "into review or reports; bounded-source no-hit claims still require validation evidence."
        ),
    }
    return {**manifest_core, "manifest_hash": stable_payload_sha256(manifest_core)}


def case_search_reportability_decision(
    *,
    result_window_manifest: Mapping[str, object],
    large_case_search_plan: Mapping[str, object],
    returned_matches: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    search_index_health = (
        large_case_search_plan.get("search_index_health")
        if isinstance(large_case_search_plan.get("search_index_health"), Mapping)
        else {}
    )
    health_summary = search_index_health.get("summary") if isinstance(search_index_health.get("summary"), Mapping) else {}
    large_case_controls = (
        result_window_manifest.get("large_case_controls")
        if isinstance(result_window_manifest.get("large_case_controls"), Mapping)
        else {}
    )
    filters = result_window_manifest.get("filters") if isinstance(result_window_manifest.get("filters"), Mapping) else {}
    partial_sources = [str(item) for item in large_case_controls.get("partial_sources", [])]
    blockers: list[str] = [
        "open-source-viewer-and-record-review-mark-before-report",
        "trusted-parser-or-known-answer-validation-required-before-court-use",
    ]
    if partial_sources:
        blockers.append("bounded-or-stale-search-source-partial-coverage")
    if search_index_health.get("status") not in ("healthy", None, ""):
        blockers.append("case-search-index-rebuild-required-before-absence-claims")
    if filters.get("post_retrieval_filtering"):
        blockers.append("post-retrieval-filtering-blocks-absence-claims")
    ready_for_absence_claim = bool(result_window_manifest.get("ready_for_court_absence_claim")) and not any(
        blocker
        in {
            "bounded-or-stale-search-source-partial-coverage",
            "case-search-index-rebuild-required-before-absence-claims",
            "post-retrieval-filtering-blocks-absence-claims",
        }
        for blocker in blockers
    )
    core: dict[str, object] = {
        "profile_version": "case-search-reportability-decision-v1",
        "decision": "case-search-results-are-review-leads-not-standalone-proof",
        "allowed_use": "triage-search-pivot-and-review-queue",
        "match_count": len(returned_matches),
        "ready_for_review_queue": bool(returned_matches),
        "ready_for_absence_claim": ready_for_absence_claim,
        "ready_for_court_report": False,
        "source_plan_status": str(large_case_search_plan.get("status") or ""),
        "result_window_manifest_hash": str(result_window_manifest.get("manifest_hash") or ""),
        "search_index_health_status": str(search_index_health.get("status") or "unknown"),
        "search_index_missing_rows": int(health_summary.get("missing_index_rows") or 0),
        "partial_sources": partial_sources,
        "blockers": blockers,
        "required_before_report": [
            "open the source viewer for selected hits",
            "record review status and analyst note",
            "carry citation/source locator into report item",
            "attach trusted validation evidence before court/report-grade claims",
        ],
        "commercial_gap_ids": ["#52", "#61", "#64", "#65", "#74", "#78", "#79"],
    }
    return {**core, "decision_hash": stable_payload_sha256(core)}
