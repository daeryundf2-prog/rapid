"""Unified search over a completed run: case index first, output scan otherwise."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..docs.redaction import redact_json_value
from ..run_summary_file import unopened_row_outputs
from ..search_backend import build_search_backend_contract
from ..search_budget import SearchBudget, resolve_scan_budget_seconds
from ..search_sources import (
    RUN_SEARCH_SOURCES,
    SearchSourceError,
    checked_search_sources,
)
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
from .known_good_files import KnownGoodFiles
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
    MatchLimit,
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
    ``RAPIDTRIAGE_SEARCH_SCAN_BUDGET_SECONDS`` or 20 s); either stop
    returns the matches found so far with ``truncated: true``, its
    ``truncated_reasons`` and a sentence in ``warnings``.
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
    try:
        normalized_sources = checked_search_sources(sources, RUN_SEARCH_SOURCES)
    except SearchSourceError as exc:
        raise SearchError(str(exc)) from exc
    normalized_extensions = normalize_extensions(extensions or []) - {"."}
    if extensions and not normalized_extensions:
        raise SearchError("확장자(extension) 값이 비어 있습니다. 예: pdf")
    normalized_path_fragment = normalize_search_text((path_contains or "").strip())

    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        raise SearchError("run summary does not include outputs")

    search_options = {
        "search_mode": normalized_search_mode,
        "fuzzy_distance": normalized_fuzzy_distance,
        "proximity_window": normalized_proximity_window,
    }
    case_db = None
    if use_case_db:
        from ..search_fts import confirm_case_index, resolve_run_case_db

        case_db = Path(case_db_path) if case_db_path is not None else resolve_run_case_db(summary)
        if case_db is not None:
            confirm_case_index(case_db, summary)
    budget = SearchBudget(resolve_scan_budget_seconds(scan_budget_seconds))
    backend, budget, index_error, (matches, document_errors, ocr_errors) = _collect_matches(
        summary,
        outputs,
        normalized,
        case_db=case_db,
        budget=budget,
        search_options=search_options,
        sources=normalized_sources,
        extensions=normalized_extensions,
        path_fragment=normalized_path_fragment,
        hide_known_good=hide_known_good,
        include_ocr=include_ocr,
        # WHY: only a further match proves that the limit left evidence rows out of the result.
        limit=limit + 1 if limit else 0,
    )
    matches = filter_matches(
        matches,
        sources=normalized_sources,
        extensions=normalized_extensions,
        path_fragment=normalized_path_fragment,
    )
    known_good_files = KnownGoodFiles(outputs)
    matches, known_good_search_profile = apply_known_good_search_suppression(
        matches,
        hide_known_good=hide_known_good,
        known_good_files=known_good_files,
    )

    limit_cut = bool(limit) and len(matches) > limit
    if limit:
        matches = matches[:limit]
    # WHY: evidence: a result row keeps what its source holds (a mail's first lines), which can be a secret. It is found
    # by that text and shown without it, as the documents are.
    matches = [
        {**match, **{key: redact_json_value(Path(), match[key]) for key in ("title", "metadata") if key in match}}
        for match in matches
    ]
    matches = enrich_unified_search_matches(matches, search_options=search_options)
    query_hit_manifest = build_advanced_search_query_hit_manifest(
        matches=matches,
        keywords=normalized,
        options=search_options,
        limit=limit,
    )
    source_counts, keyword_counts = _count_matches(matches, normalized)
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
        **_review_sections(
            matches,
            normalized,
            search_options=search_options,
            source_counts=source_counts,
            query_hit_manifest=query_hit_manifest,
            known_good_search_profile=known_good_search_profile,
            include_ocr=include_ocr,
            limit=limit,
        ),
    }
    payload["backend"] = backend
    payload["truncated"] = budget.truncated or limit_cut
    payload["truncated_reasons"] = [reason for reason, cut in (("budget", budget.truncated), ("limit", limit_cut)) if cut]
    payload["scanned"] = budget.scanned()
    payload["scan_budget_seconds"] = budget.seconds
    warnings: list[str] = []
    if backend == SEARCH_BACKEND_FTS and case_db is not None:
        from ..search_fts import case_index_warnings

        warnings.extend(case_index_warnings(case_db, summary))
    if index_error:
        payload["index_error"] = index_error
        warnings.append(f"케이스 DB 색인을 쓰지 못해 산출물을 훑어 검색했습니다: {index_error}")
    if budget.truncated:
        warnings.append(
            f"시간 제한({budget.seconds:g}초)으로 다 찾지 못했습니다. 건수가 적거나 0건이어도 없다는 뜻이 아닙니다. "
            "검색 색인으로 찾거나 범위를 줄이세요"
        )
    if budget.unread_documents:
        warnings.append(
            f"문서 {budget.unread_documents:,}건은 원본을 읽지 못해 본문을 검색하지 못했습니다. 검색어가 없다는 뜻이 아닙니다. "
            "증거 원본이 이 PC에 연결되어 있는지 확인하세요"
        )
    # WHY: evidence: the warnings of the case DB index name the unopened outputs already.
    if unread := sorted({*budget.unread_outputs, *(unopened_row_outputs(summary) if backend != SEARCH_BACKEND_FTS else ())}):
        warnings.append(f"읽지 못한 결과 파일이 있어 그 안에 검색어가 있는지 확인하지 못했습니다: {', '.join(unread)}")
    if limit_cut:
        warnings.append(f"결과가 {limit:,}건을 넘어 처음 {limit:,}건만 보여 줍니다. 조건을 좁히거나 한도를 늘리세요")
    if hide_known_good and known_good_files.unnamed_count:
        warnings.append(
            f"처리할 때 숨긴 정상 파일 가운데 {known_good_files.unnamed_count:,}개는 경로가 결과에 남아 있지 않아, 그 파일의 문서가 검색 결과에 보일 수 있습니다"
        )
    payload["warnings"] = warnings
    payload["elapsed_ms"] = budget.elapsed_ms()
    return payload


def _collect_matches(
    summary: Mapping[str, object],
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    case_db: Path | None,
    budget: SearchBudget,
    search_options: Mapping[str, object],
    sources: set[str],
    extensions: set[str],
    path_fragment: str,
    hide_known_good: bool,
    include_ocr: bool,
    limit: int,
) -> tuple[str, SearchBudget, str, tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, str]]]]:
    """``(backend, budget, index error, (matches, document errors, OCR errors))`` from the index, else the scan.

    The scan after a failed index query gets a fresh budget, which is the one returned.
    """
    index_error = ""
    if case_db is not None and case_db.is_file():
        from ..search_fts import CaseIndexError, fts_unified_matches

        try:
            found = fts_unified_matches(
                case_db,
                summary,
                keywords,
                search_options=search_options,
                sources=sources,
                extensions=extensions,
                path_fragment=path_fragment,
                hide_known_good=hide_known_good,
                include_ocr=include_ocr,
                limit=limit,
                budget=budget,
                # Index backend: OCR sidecars only; live Tesseract over every
                # image runs only when the OCR source is requested explicitly.
                ocr_search=lambda remaining, scan: search_ocr(
                    outputs,
                    keywords,
                    limit=remaining,
                    search_options=search_options,
                    scan=scan,
                    live_ocr="ocr" in sources,
                ),
            )
            return SEARCH_BACKEND_FTS, budget, index_error, found
        except CaseIndexError as exc:
            index_error = str(exc)
            budget = SearchBudget(budget.seconds)
    found = scan_unified_matches(
        outputs,
        keywords,
        search_options=search_options,
        sources=sources,
        extensions=extensions,
        path_fragment=path_fragment,
        include_ocr=include_ocr,
        limit=limit,
        budget=budget,
        hide_known_good=hide_known_good,
    )
    return SEARCH_BACKEND_SCAN, budget, index_error, found


def _count_matches(
    matches: Sequence[Mapping[str, object]], keywords: Sequence[str]
) -> tuple[dict[str, int], dict[str, int]]:
    """Matches per source and per keyword (every requested keyword is listed, also with 0)."""
    source_counts: dict[str, int] = {}
    keyword_counts: dict[str, int] = {keyword: 0 for keyword in keywords}
    for match in matches:
        source = str(match.get("source", "unknown"))
        source_counts[source] = source_counts.get(source, 0) + 1
        for keyword in match.get("matched_keywords", []):
            keyword_counts[str(keyword)] = keyword_counts.get(str(keyword), 0) + 1
    return source_counts, keyword_counts


def _review_sections(
    matches: Sequence[Mapping[str, object]],
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object],
    source_counts: Mapping[str, int],
    query_hit_manifest: Mapping[str, object],
    known_good_search_profile: Mapping[str, object],
    include_ocr: bool,
    limit: int,
) -> dict[str, object]:
    """The payload's manifests, validation plan, accuracy gates and reportability evidence."""
    report_grade = search_report_grade_assessment()
    advanced_profile = advanced_search_profile(
        keywords=keywords,
        matches=matches,
        options=search_options,
        include_ocr=include_ocr,
        limit=limit,
        query_hit_manifest=query_hit_manifest,
    )
    validation_plan = build_advanced_search_report_grade_validation_plan(
        keywords=keywords,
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
        keywords=keywords,
        limit=limit,
        corpus_estimate={
            "document_rows": len(source_counts),
            "artifact_rows": len(matches),
            "target_rows": 1_000_000,
        },
    )
    return {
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
    hide_known_good: bool = False,
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, str]]]:
    """Scan backend: requested sources only, in scan order, each stopping at
    the limit still open and at its share of the wall-clock budget. Only rows the
    result shows (path, extension and source filters, known-good hiding) use the limit."""

    def accepts(match: Mapping[str, object]) -> bool:
        return bool(filter_matches([match], sources=sources, extensions=extensions, path_fragment=path_fragment))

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
    hidden = KnownGoodFiles(outputs).__contains__ if hide_known_good else None
    for position, source in enumerate(planned):
        if limit and visible >= limit:
            budget.skip_source(source, "limit")
            continue
        remaining = MatchLimit(limit - visible if limit else 0, accepts=accepts, hidden=hidden)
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
        matches.extend(found)
        visible += remaining.count
        scan.finish(matches=len(found), limit_reached=remaining.reached)
    return matches, document_errors, ocr_errors
