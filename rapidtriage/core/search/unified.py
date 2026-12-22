"""Unified search over a completed run: case index first, output scan otherwise."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..analysis import build_search_analysis
from ..search_backend import build_search_backend_contract
from ..search_budget import SearchBudget, resolve_scan_budget_seconds
from ..textnorm import normalize_search_text
from .filters import (
    apply_known_good_search_suppression,
    filter_matches,
    normalize_extensions,
)
from .hit_manifests import (
    build_advanced_search_query_hit_manifest,
    enrich_unified_search_matches,
)
from .matching import (
    SEARCH_FEATURE_GAP_ID,
    normalize_keywords,
    normalize_search_mode,
    reject_unsafe_regexes,
)
from .outputs import SearchError, load_run_summary
from .review_evidence import (
    SEARCH_NATIVE_CAPABILITIES,
    advanced_search_profile,
    build_advanced_search_report_grade_validation_plan,
    search_commercial_uplift_evidence,
    search_core_accuracy_gates,
    search_report_grade_assessment,
    workbench_search_profile,
)
from .sources import (
    search_artifacts,
    search_docs,
    search_files,
    search_indicators,
    search_ocr,
    search_timeline,
)

SEARCH_BACKEND_FTS = "fts"
SEARCH_BACKEND_SCAN = "scan"
# Scan order (and the order matches are concatenated in): the scan backend
# skips unrequested sources before scanning and hands each source the limit
# still left after the previous ones.
SCAN_SOURCE_ORDER = ("documents", "files", "artifacts", "indicators", "timeline", "ocr")


def run_unified_search(
    run_summary: Mapping[str, object] | Path,
    keywords: Sequence[str],
    *,
    include_ocr: bool = True,
    limit: int = 500,
    sources: Sequence[str] | None = None,
    extensions: Sequence[str] | None = None,
    path_contains: str | None = None,
    include_analysis: bool = True,
    search_mode: str = "exact",
    fuzzy_distance: int = 1,
    proximity_window: int = 0,
    hide_known_good: bool = False,
    use_case_db: bool = True,
    case_db_path: Path | None = None,
    scan_budget_seconds: float | None = None,
) -> dict[str, object]:
    """Search a completed run's outputs.

    Uses the run-local case DB index (``backend: "fts"``) when it exists
    (``case_db_path`` or the run's ``rapidtriage-case.db``), else scans the
    outputs (``backend: "scan"``). Both backends stop at ``limit`` and at the
    wall-clock budget (``scan_budget_seconds``, default
    ``RAPIDTRIAGE_SEARCH_SCAN_BUDGET_SECONDS`` or 20 s); a budget stop
    returns the matches found so far with ``truncated: true``.
    """
    summary = load_run_summary(run_summary)
    normalized = normalize_keywords(keywords, search_mode=search_mode)
    if not normalized:
        raise SearchError("at least one keyword is required")
    normalized_search_mode = normalize_search_mode(search_mode)
    if normalized_search_mode == "regex":
        reject_unsafe_regexes(normalized)
    normalized_fuzzy_distance = max(0, min(int(fuzzy_distance or 0), 2))
    normalized_proximity_window = max(0, min(int(proximity_window or 0), 100))
    normalized_sources = {item.strip().lower() for item in (sources or []) if item.strip()}
    normalized_extensions = normalize_extensions(extensions or [])
    normalized_path_fragment = normalize_search_text((path_contains or "").strip())

    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        raise SearchError("run summary does not include outputs")

    search_options = {
        "search_mode": normalized_search_mode,
        "fuzzy_distance": normalized_fuzzy_distance,
        "proximity_window": normalized_proximity_window,
    }
    budget = SearchBudget(resolve_scan_budget_seconds(scan_budget_seconds))
    backend = SEARCH_BACKEND_SCAN
    index_error = ""
    index_path = None
    if use_case_db:
        from ..search_fts import resolve_run_case_db

        index_path = Path(case_db_path) if case_db_path is not None else resolve_run_case_db(summary)
    fts_result = None
    if index_path is not None and index_path.is_file():
        from ..search_fts import CaseIndexError, fts_unified_matches

        try:
            fts_result = fts_unified_matches(
                index_path,
                summary,
                normalized,
                search_options=search_options,
                sources=normalized_sources,
                extensions=normalized_extensions,
                path_fragment=normalized_path_fragment,
                hide_known_good=hide_known_good,
                include_ocr=include_ocr,
                limit=limit,
                budget=budget,
                # Index backend: OCR sidecars only; live Tesseract over every
                # image runs only when the OCR source is requested explicitly.
                ocr_search=lambda remaining, scan: search_ocr(
                    outputs,
                    normalized,
                    limit=remaining,
                    search_options=search_options,
                    scan=scan,
                    live_ocr="ocr" in normalized_sources,
                ),
            )
        except CaseIndexError as exc:
            index_error = str(exc)
            budget = SearchBudget(budget.seconds)
    if fts_result is not None:
        backend = SEARCH_BACKEND_FTS
        matches, document_errors, ocr_errors = fts_result
    else:
        matches, document_errors, ocr_errors = scan_unified_matches(
            outputs,
            normalized,
            search_options=search_options,
            sources=normalized_sources,
            extensions=normalized_extensions,
            path_fragment=normalized_path_fragment,
            include_ocr=include_ocr,
            limit=limit,
            budget=budget,
        )
    matches = filter_matches(
        matches,
        sources=normalized_sources,
        extensions=normalized_extensions,
        path_fragment=normalized_path_fragment,
    )
    matches, known_good_search_profile = apply_known_good_search_suppression(
        matches,
        hide_known_good=hide_known_good,
    )

    if limit:
        matches = matches[:limit]
    matches = enrich_unified_search_matches(matches, search_options=search_options)
    query_hit_manifest = build_advanced_search_query_hit_manifest(
        matches=matches,
        keywords=normalized,
        options=search_options,
        limit=limit,
    )
    source_counts: dict[str, int] = {}
    keyword_counts: dict[str, int] = {keyword: 0 for keyword in normalized}
    for match in matches:
        source = str(match.get("source", "unknown"))
        source_counts[source] = source_counts.get(source, 0) + 1
        for keyword in match.get("matched_keywords", []):
            keyword_counts[str(keyword)] = keyword_counts.get(str(keyword), 0) + 1

    report_grade = search_report_grade_assessment()
    advanced_profile = advanced_search_profile(
        keywords=normalized,
        matches=matches,
        options=search_options,
        include_ocr=include_ocr,
        include_analysis=include_analysis,
        limit=limit,
        query_hit_manifest=query_hit_manifest,
    )
    validation_plan = build_advanced_search_report_grade_validation_plan(
        keywords=normalized,
        matches=matches,
        options=search_options,
        limit=limit,
        advanced_profile=advanced_profile,
        query_hit_manifest=query_hit_manifest,
        trusted_diff=None,
    )
    advanced_profile["report_grade_validation_plan_hash"] = validation_plan["validation_plan_sha256"]
    advanced_profile["report_grade_ready_slot_count"] = validation_plan["ready_slot_count"]
    advanced_profile["report_grade_blocking_slot_count"] = validation_plan["blocking_slot_count"]
    core_accuracy_gates = search_core_accuracy_gates(
        matches=matches,
        options=search_options,
        query_hit_manifest=query_hit_manifest,
        validation_plan=validation_plan,
    )
    search_backend_contract = build_search_backend_contract(
        keywords=normalized,
        limit=limit,
        corpus_estimate={
            "document_rows": len(source_counts),
            "artifact_rows": len(matches),
            "target_rows": 1_000_000,
        },
    )
    payload: dict[str, object] = {
        "command": "search",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_summary": str(summary.get("outputs", {}).get("summary", "")),
        "keywords": normalized,
        "options": {
            "include_ocr": include_ocr,
            "limit": limit,
            "sources": sorted(normalized_sources),
            "extensions": sorted(normalized_extensions),
            "path_contains": normalized_path_fragment,
            "hide_known_good": bool(hide_known_good),
            **search_options,
        },
            "summary": {
                "match_count": len(matches),
                "source_counts": source_counts,
                "keyword_counts": keyword_counts,
                "known_good_match_count": known_good_search_profile["known_good_match_count"],
                "known_good_suppressed_count": known_good_search_profile["suppressed_match_count"],
                "document_error_count": len(document_errors),
                "ocr_error_count": len(ocr_errors),
                "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
                "commercial_grade_ready": False,
            },
            "matches": matches,
            "documents": {
                "errors": document_errors,
            },
            "ocr": {
                "enabled": include_ocr,
                "errors": ocr_errors,
        },
        "known_good_search_suppression_profile": known_good_search_profile,
        "advanced_search_profile": advanced_profile,
        "advanced_search_query_hit_manifest": query_hit_manifest,
        "advanced_search_query_hit_manifest_hash": query_hit_manifest["manifest_hash"],
        "advanced_search_report_grade_validation_plan": validation_plan,
        "advanced_search_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "search_backend_contract": search_backend_contract,
        "search_backend_contract_hash": search_backend_contract["contract_hash"],
        "search_native_capabilities": dict(SEARCH_NATIVE_CAPABILITIES),
        "workbench_search_profile": workbench_search_profile(
            matches=matches,
            source_counts=source_counts,
            include_ocr=include_ocr,
            include_analysis=include_analysis,
            limit=limit,
            options=search_options,
            known_good_search_profile=known_good_search_profile,
        ),
        "search_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": search_commercial_uplift_evidence(
            matches=matches,
            options=search_options,
            core_accuracy_gates=core_accuracy_gates,
            report_grade=report_grade,
            limit=limit,
            query_hit_manifest=query_hit_manifest,
            validation_plan=validation_plan,
        ),
    }
    if include_analysis:
        payload["analysis"] = build_search_analysis(matches, normalized)
    payload["backend"] = backend
    payload["truncated"] = budget.truncated
    payload["scanned"] = budget.scanned()
    payload["scan_budget_seconds"] = budget.seconds
    if index_error:
        payload["index_error"] = index_error
    payload["elapsed_ms"] = budget.elapsed_ms()
    return payload


def scan_unified_matches(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object],
    sources: set[str],
    extensions: set[str],
    path_fragment: str,
    include_ocr: bool,
    limit: int,
    budget: SearchBudget,
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, str]]]:
    """Scan backend: requested sources only, in scan order, each stopping at
    the limit still open and at its share of the wall-clock budget."""
    planned = [
        source
        for source in SCAN_SOURCE_ORDER
        if (source != "ocr" or include_ocr)
        and (not sources or source in sources or (source == "artifacts" and "web" in sources))
    ]
    matches: list[dict[str, object]] = []
    document_errors: list[dict[str, object]] = []
    ocr_errors: list[dict[str, str]] = []
    visible = 0
    for position, source in enumerate(planned):
        remaining = max(0, limit - visible) if limit else 0
        if limit and remaining == 0:
            budget.skip_source(source, "limit")
            continue
        scan = budget.start_source(source, sources_left=len(planned) - position)
        if source == "documents":
            found, document_errors = search_docs(
                outputs, keywords, limit=remaining, search_options=search_options, scan=scan
            )
        elif source == "files":
            found = search_files(outputs, keywords, limit=remaining, search_options=search_options, scan=scan)
        elif source == "artifacts":
            found = search_artifacts(
                outputs,
                keywords,
                limit=remaining,
                search_options=search_options,
                scan=scan,
                include_web=not sources or "web" in sources,
                include_other=not sources or "artifacts" in sources,
            )
        elif source == "indicators":
            found = search_indicators(outputs, keywords, limit=remaining, search_options=search_options, scan=scan)
        elif source == "timeline":
            found = search_timeline(outputs, keywords, limit=remaining, search_options=search_options, scan=scan)
        else:
            found, ocr_errors = search_ocr(outputs, keywords, limit=remaining, search_options=search_options, scan=scan)
        kept = filter_matches(found, sources=sources, extensions=extensions, path_fragment=path_fragment)
        matches.extend(kept)
        visible += len(kept)
        scan.finish(matches=len(kept), limit_reached=bool(limit) and len(found) >= remaining)
    return matches, document_errors, ocr_errors
