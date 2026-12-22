"""Search profiles, validation plan, accuracy gates and reportability."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from ..textnorm import normalize_nfc
from .hit_manifests import (
    SEARCH_TRUSTED_DIFF_BLOCKER_61,
    search_source_verification_summary,
    stable_search_sha256,
)
from .matching import SEARCH_FEATURE_GAP_ID, is_simple_word, normalize_search_mode

WORKBENCH_SEARCH_ITEM_NUMBER = 16
SEARCH_NATIVE_CAPABILITIES = {
    "exact_search": True,
    "regex_search": True,
    "fuzzy_levenshtein_search": True,
    "simple_suffix_stemming": True,
    "proximity_window_summary": True,
    "full_linguistic_stemming": False,
    "semantic_near_duplicate_search": False,
}
SEARCH_REPORT_GRADE_BLOCKERS = [
    "fuzzy-and-stemmed-search-are-triage-aids-not-exact-source-proof",
    "regex-pattern-quality-is-analyst-controlled-and-must-be-documented",
    "proximity-window-results-require-source-row-verification-before-reporting",
    "trusted-advanced-search-query-hit-diff-is-required-before-commercial-claim",
]
ADVANCED_SEARCH_REPORT_GRADE_VALIDATION_PLAN_VERSION = "advanced-search-report-grade-validation-plan-v1"
ADVANCED_SEARCH_REPORT_GRADE_BLOCKERS = [
    "source-row-hash-verification-required",
    "multilingual-relevance-corpus-required",
    "regex-fuzzy-proximity-false-positive-corpus-required",
    "trusted-advanced-search-query-hit-diff-required",
    "browser-query-builder-ux-validation-required",
    "large-case-search-performance-validation-required",
]


def workbench_search_profile(
    *,
    matches: Sequence[Mapping[str, object]],
    source_counts: Mapping[str, int],
    include_ocr: bool,
    include_analysis: bool,
    limit: int,
    options: Mapping[str, object],
    known_good_search_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    covered_sources = sorted(source for source, count in source_counts.items() if count)
    target_sources = ["documents", "files", "web", "artifacts", "timeline", "indicators", "ocr"]
    missing_sources = [source for source in target_sources if source not in covered_sources]
    verification_summary = search_source_verification_summary(matches)
    return {
        "profile_version": "analyst-workbench-unified-search-v1",
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": WORKBENCH_SEARCH_ITEM_NUMBER,
        "objective": "One search result set across documents, file metadata, web/browser artifacts, normalized artifacts, timeline, indicators, and OCR sidecars.",
        "implemented_sources": covered_sources,
        "target_sources": target_sources,
        "missing_sources_in_this_result": missing_sources,
        "search_modes": {
            "exact": True,
            "regex": True,
            "fuzzy": True,
            "active_mode": str(options.get("search_mode") or "exact"),
            "proximity_window": int(options.get("proximity_window") or 0),
        },
        "review_flow_contract": {
            "match_pointer": True,
            "path_for_viewer": True,
            "matched_keywords": True,
            "preview": True,
            "metadata": True,
            "source_verification_profile": True,
        },
        "source_verification_summary": verification_summary,
        "large_data_controls": {
            "bounded_result_limit": limit,
            "returned_match_count": len(matches),
            "ocr_optional": True,
            "ocr_enabled": include_ocr,
            "analysis_optional": True,
            "analysis_enabled": include_analysis,
            "known_good_suppression_available": True,
            "known_good_suppression_enabled": bool(
                (known_good_search_profile or {}).get("hide_known_good")
            ),
            "known_good_suppressed_match_count": int(
                (known_good_search_profile or {}).get("suppressed_match_count") or 0
            ),
        },
        "reportability_decision": {
            "decision": "do-not-report-search-hit-without-source-viewer-verification",
            "allowed_use": "case-wide-triage-and-review-routing",
            "required_before_report": [
                "open source viewer for each report candidate",
                "verify source hash or citation metadata",
                "record review decision and limitation wording",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "large-case-search-latency-benchmark-required",
            "case-db-and-run-search-result-parity-diff-required",
            "source-viewer-verification-required-for-report-items",
        ],
    }


def build_advanced_search_report_grade_validation_plan(
    *,
    keywords: Sequence[str],
    matches: Sequence[Mapping[str, object]],
    options: Mapping[str, object],
    limit: int,
    advanced_profile: Mapping[str, object],
    query_hit_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    query_validation = (
        advanced_profile.get("query_validation")
        if isinstance(advanced_profile.get("query_validation"), list)
        else []
    )
    source_summary = search_source_verification_summary(matches)
    mode = str(options.get("search_mode") or "")

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    manifest_hash = str(query_hit_manifest.get("manifest_hash") or "")
    hit_row_hash_count = int(query_hit_manifest.get("hit_row_hash_count") or 0)
    source_locator_count = int(query_hit_manifest.get("source_locator_count") or 0)
    validation_slots = [
        slot(
            "advanced-search-query-mode-options-recorded",
            ready=mode in {"exact", "fuzzy", "regex"},
            evidence=f"search_mode={mode} fuzzy_distance={int(options.get('fuzzy_distance') or 0)} proximity_window={int(options.get('proximity_window') or 0)}",
            blocker_id="advanced-search-query-options-required",
            operator_action="Record query mode, fuzzy distance, and proximity window with every result package.",
        ),
        slot(
            "advanced-search-query-validation-recorded",
            ready=bool(query_validation) and all(bool(row.get("valid")) for row in query_validation if isinstance(row, Mapping)),
            evidence=f"query_count={len(keywords)} invalid_query_count={sum(1 for row in query_validation if isinstance(row, Mapping) and not row.get('valid'))}",
            blocker_id="advanced-search-query-validation-required",
            operator_action="Preserve regex/fuzzy/stemming validation warnings with the result set.",
        ),
        slot(
            "advanced-search-query-hit-manifest-emitted",
            ready=bool(manifest_hash),
            evidence=f"advanced_search_query_hit_manifest_sha256={manifest_hash}",
            blocker_id="advanced-search-query-hit-manifest-required",
            operator_action="Attach a query-hit manifest before using advanced search results in review notes.",
        ),
        slot(
            "advanced-search-hit-row-hashes",
            ready=hit_row_hash_count >= max(0, min(len(matches), 1)),
            evidence=f"hit_row_hash_count={hit_row_hash_count} match_count={len(matches)}",
            blocker_id="advanced-search-hit-row-hashes-required",
            operator_action="Emit stable hit row hashes for returned search results.",
        ),
        slot(
            "advanced-search-source-viewer-locators",
            ready=source_locator_count >= max(0, min(len(matches), 1)),
            evidence=f"source_locator_count={source_locator_count}",
            blocker_id="advanced-search-source-viewer-locators-required",
            operator_action="Attach source-viewer locators for hit verification.",
        ),
        slot(
            "advanced-search-review-profile-and-warnings",
            ready=bool(advanced_profile.get("review_warnings")),
            evidence=f"profile_version={advanced_profile.get('profile_version', '')} warning_count={len(advanced_profile.get('review_warnings') or [])}",
            blocker_id="advanced-search-review-profile-required",
            operator_action="Expose fuzzy/regex/proximity review warnings to the analyst before report selection.",
        ),
        slot(
            "advanced-search-source-row-hash-verification",
            ready=int(source_summary.get("source_hash_count") or 0) >= len(matches) and bool(matches),
            evidence=f"source_hash_count={source_summary.get('source_hash_count', 0)} match_count={len(matches)}",
            blocker_id="source-row-hash-verification-required",
            operator_action="Open source rows and preserve source hashes for every report candidate.",
        ),
        slot(
            "advanced-search-multilingual-relevance-corpus",
            ready=False,
            evidence="multilingual_relevance_corpus=false",
            blocker_id="multilingual-relevance-corpus-required",
            operator_action="Validate advanced search relevance across Korean/English and domain-specific corpora.",
        ),
        slot(
            "advanced-search-regex-fuzzy-proximity-fp-corpus",
            ready=False,
            evidence="regex_fuzzy_proximity_false_positive_corpus=false",
            blocker_id="regex-fuzzy-proximity-false-positive-corpus-required",
            operator_action="Attach false-positive/false-negative measurements for regex, fuzzy, stemming, and proximity modes.",
        ),
        slot(
            "advanced-search-trusted-query-hit-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id="trusted-advanced-search-query-hit-diff-required",
            operator_action="Attach a trusted query-hit manifest diff before commercial completeness claims.",
        ),
        slot(
            "advanced-search-browser-query-builder-ux-validation",
            ready=False,
            evidence="browser_query_builder_ux_validation=false",
            blocker_id="browser-query-builder-ux-validation-required",
            operator_action="Run browser E2E validation for mode/fuzzy/proximity controls and result warnings.",
        ),
        slot(
            "advanced-search-large-case-performance-validation",
            ready=False,
            evidence=f"result_limit={limit} large_case_search_performance_validation=false",
            blocker_id="large-case-search-performance-validation-required",
            operator_action="Attach large-case latency/memory evidence for exact, regex, fuzzy, and proximity modes.",
        ),
    ]
    blockers = sorted(
        {
            str(slot_row["blocker_id"])
            for slot_row in validation_slots
            if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": ADVANCED_SEARCH_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 61,
        "gap_id": SEARCH_FEATURE_GAP_ID,
        "batch_id": "commercial-uplift-061-065",
        "selected_track": "advanced-search-query-gate",
        "search_mode": mode,
        "query_count": len(keywords),
        "match_count": len(matches),
        "result_limit": limit,
        "advanced_search_query_hit_manifest_sha256": manifest_hash,
        "source_verification_summary": source_summary,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete"),
        "blocking_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(ADVANCED_SEARCH_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case-db-or-output> --keyword <keyword> --search-mode fuzzy --fuzzy-distance 2 --output search-results.json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <trusted-query-hit-manifest> --backlog-item 61 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-061-070-known-answer.json --limit 61 --json",
        ],
        "report_guidance": {
            "allowed_use": "advanced-search-triage-pivot",
            "forbidden_claims": [
                "advanced search hit is source proof",
                "regex/fuzzy/proximity results are complete without FP/FN review",
                "query builder UX is validated",
                "advanced search is commercial-grade on large multilingual corpora",
            ],
            "required_disclaimer": (
                "Advanced search modes are analyst triage aids. Do not cite a hit until the source row is opened, "
                "hash/pointer evidence is preserved, query false positives are reviewed, and a trusted query-hit diff "
                "or relevance corpus supports the claim."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_search_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def search_commercial_uplift_evidence(
    *,
    matches: Sequence[Mapping[str, object]],
    options: Mapping[str, object],
    core_accuracy_gates: Sequence[Mapping[str, object]],
    report_grade: Mapping[str, object],
    limit: int,
    query_hit_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    passed = []
    for gate in core_accuracy_gates:
        if gate.get("gap_id") == SEARCH_FEATURE_GAP_ID:
            passed.extend(str(item) for item in gate.get("satisfied_checks") or [])
    return {
        "batch_id": "commercial-uplift-061-065",
        "item_numbers": [61],
        "implementation_track": "advanced-search-query-gate",
        "source_refs": [
            f"match_count:{len(matches)}",
            f"search_mode:{options.get('search_mode', '')}",
            f"proximity_window:{options.get('proximity_window', 0)}",
            f"advanced_search_manifest_hash:{query_hit_manifest.get('manifest_hash', '') if query_hit_manifest else ''}",
            f"advanced_search_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '') if validation_plan else ''}",
        ],
        "reportability_decision": search_reportability_decision(
            failed_validation_check_ids=[
                "multilingual-relevance-corpus",
                "query-builder-ux-validation",
                "tuned-false-positive-false-negative-metrics",
                SEARCH_TRUSTED_DIFF_BLOCKER_61,
            ],
            commercial_blockers=list(report_grade.get("blockers") or []),
            options=options,
            match_count=len(matches),
            validation_plan=validation_plan,
        ),
        "passed_validation_check_ids": sorted(set(passed)),
        "failed_validation_check_ids": [
            "multilingual-relevance-corpus",
            "query-builder-ux-validation",
            "tuned-false-positive-false-negative-metrics",
            SEARCH_TRUSTED_DIFF_BLOCKER_61,
        ],
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "large_data_controls": {
            "result_limit": limit,
            "match_count": len(matches),
            "search_mode": str(options.get("search_mode") or ""),
            "fuzzy_distance": int(options.get("fuzzy_distance") or 0),
            "proximity_window": int(options.get("proximity_window") or 0),
            "full_linguistic_stemming": False,
            "semantic_near_duplicate_search": False,
            "advanced_search_manifest_hash": str(query_hit_manifest.get("manifest_hash") or "") if query_hit_manifest else "",
            "hit_row_hash_count": int(query_hit_manifest.get("hit_row_hash_count") or 0) if query_hit_manifest else 0,
            "source_locator_count": int(query_hit_manifest.get("source_locator_count") or 0) if query_hit_manifest else 0,
            "advanced_search_report_grade_validation_plan_present": bool(validation_plan),
            "advanced_search_report_grade_validation_plan_hash": str(
                validation_plan.get("validation_plan_sha256") or ""
            )
            if validation_plan
            else "",
            "advanced_search_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0)
            if validation_plan
            else 0,
            "advanced_search_report_grade_blocking_slot_count": int(
                validation_plan.get("blocking_slot_count") or 0
            )
            if validation_plan
            else 0,
        },
        "reporting_status": "implemented-baseline-validation-required",
    }


def advanced_search_profile(
    *,
    keywords: Sequence[str],
    matches: Sequence[Mapping[str, object]],
    options: Mapping[str, object],
    include_ocr: bool,
    include_analysis: bool,
    limit: int,
    query_hit_manifest: Mapping[str, object] | None = None,
) -> dict[str, object]:
    mode = normalize_search_mode(str(options.get("search_mode") or "exact"))
    query_validation = validate_search_queries(keywords, search_mode=mode)
    mode_counts: dict[str, int] = {}
    proximity_matched_count = 0
    for match in matches:
        search_match = match.get("search_match") if isinstance(match.get("search_match"), Mapping) else {}
        match_mode = str(search_match.get("mode") or mode)
        mode_counts[match_mode] = mode_counts.get(match_mode, 0) + 1
        proximity = search_match.get("proximity") if isinstance(search_match.get("proximity"), Mapping) else {}
        if proximity.get("matched"):
            proximity_matched_count += 1
    return {
        "profile_version": "advanced-search-profile-v1",
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "active_mode": mode,
        "query_count": len(keywords),
        "query_validation": query_validation,
        "match_mode_counts": mode_counts,
        "proximity_matched_count": proximity_matched_count,
        "query_hit_manifest_hash": str(query_hit_manifest.get("manifest_hash") or "") if query_hit_manifest else "",
        "hit_row_hash_count": int(query_hit_manifest.get("hit_row_hash_count") or 0) if query_hit_manifest else 0,
        "source_locator_count": int(query_hit_manifest.get("source_locator_count") or 0) if query_hit_manifest else 0,
        "controls": {
            "exact_search": True,
            "regex_search": True,
            "fuzzy_levenshtein_search": True,
            "simple_suffix_stemming": True,
            "proximity_window_summary": True,
            "fuzzy_distance": int(options.get("fuzzy_distance") or 0),
            "proximity_window": int(options.get("proximity_window") or 0),
            "include_ocr": include_ocr,
            "include_analysis": include_analysis,
            "result_limit": limit,
        },
        "source_verification_required": True,
        "ready_for_court_report": False,
        "review_warnings": advanced_search_review_warnings(mode=mode, options=options),
        "report_use_warning": "Treat advanced search hits as triage until each opened source row, hash, parser limitation, and query false-positive review is recorded.",
    }


def validate_search_queries(keywords: Sequence[str], *, search_mode: str) -> list[dict[str, object]]:
    mode = normalize_search_mode(search_mode)
    output = []
    for keyword in keywords:
        record: dict[str, object] = {
            "query": keyword,
            "mode": mode,
            "valid": True,
            "warnings": [],
        }
        if mode == "regex":
            try:
                re.compile(normalize_nfc(keyword), flags=re.IGNORECASE | re.MULTILINE)
            except re.error as exc:
                record["valid"] = False
                record["error"] = str(exc)
                record["warnings"] = ["invalid-regex-pattern-will-match-nothing"]
        elif mode == "fuzzy" and not is_simple_word(keyword):
            record["warnings"] = ["fuzzy-search-is-word-token-based-for-this-query"]
        elif mode == "exact" and not is_simple_word(keyword):
            record["warnings"] = ["stemming-disabled-for-non-word-query"]
        output.append(record)
    return output


def advanced_search_review_warnings(*, mode: str, options: Mapping[str, object]) -> list[str]:
    warnings = ["open-source-viewer-and-verify-row-before-reporting"]
    if mode == "regex":
        warnings.append("regex-pattern-quality-and-false-positives-must-be-documented")
    if mode == "fuzzy":
        warnings.append("fuzzy-results-are-typo-tolerant-triage-not-exact-proof")
    if int(options.get("proximity_window") or 0) > 0:
        warnings.append("proximity-window-is-a-review-hint-not-causal-proof")
    warnings.append(SEARCH_TRUSTED_DIFF_BLOCKER_61)
    return warnings


def search_reportability_decision(
    *,
    failed_validation_check_ids: Sequence[str],
    commercial_blockers: Sequence[str],
    options: Mapping[str, object],
    match_count: int,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in commercial_blockers if str(item)}
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    blockers.update(str(item) for item in validation_plan.get("blockers", []) if str(item))
    return {
        "profile_version": "advanced-search-reportability-decision-v1",
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "decision": "do-not-report-advanced-search-hit-as-source-proof",
        "allowed_use": "advanced-search-triage-pivot",
        "blockers": sorted(blockers),
        "search_mode": str(options.get("search_mode") or ""),
        "match_count": match_count,
        "advanced_search_report_grade_validation_plan_present": bool(validation_plan),
        "advanced_search_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
        "advanced_search_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
        "advanced_search_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
        "ready_for_court_report": False,
        "required_before_report": [
            "open and hash-verify source rows for every report candidate",
            "document regex/fuzzy/proximity query rationale and false-positive review",
            "attach language/domain corpus validation before claiming search completeness",
        ],
    }


def search_report_grade_assessment(*, trusted_diff: Mapping[str, object] | None = None) -> dict[str, object]:
    blockers = list(SEARCH_REPORT_GRADE_BLOCKERS)
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(SEARCH_TRUSTED_DIFF_BLOCKER_61)
    return {
        "component": "fuzzy-regex-stemming-proximity-search",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "ready_for_court_report": False,
        "blockers": blockers,
        "recommended_validation": [
            "Record the exact query mode/options with any cited hit.",
            "Open the source viewer and verify the row, offset, hash, and parser limitations before report inclusion.",
        ],
        "trusted_diff": trusted_diff or {
            "status": "missing",
            "blocker": SEARCH_TRUSTED_DIFF_BLOCKER_61,
        },
    }


def search_core_accuracy_gates(
    *,
    matches: Sequence[Mapping[str, object]],
    options: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
    query_hit_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["query mode and options recorded", "source verification limitation warning"]
    mode = normalize_search_mode(str(options.get("search_mode") or "exact"))
    evidence_refs = [
        f"search_mode:{mode}",
        f"match_count:{len(matches)}",
        f"proximity_window:{int(options.get('proximity_window') or 0)}",
    ]
    if mode in {"exact", "fuzzy", "regex"} and SEARCH_NATIVE_CAPABILITIES["fuzzy_levenshtein_search"]:
        satisfied.append("fuzzy/stemming/regex matching available")
    if int(options.get("proximity_window") or 0) > 0:
        satisfied.append("proximity metadata preserved")
    if any(match.get("pointer") for match in matches):
        satisfied.append("matched hit source pointers")
    if query_hit_manifest and query_hit_manifest.get("manifest_hash"):
        satisfied.append("advanced search query-hit manifest")
        evidence_refs.append(f"advanced_search_manifest_hash:{query_hit_manifest.get('manifest_hash', '')}")
    if any(
        isinstance(match.get("advanced_search_hit_manifest"), Mapping)
        and match.get("advanced_search_hit_manifest", {}).get("hit_row_hash")
        for match in matches
    ):
        satisfied.append("search hit row hashes")
    if any(
        isinstance(match.get("advanced_search_hit_manifest"), Mapping)
        and isinstance(match.get("advanced_search_hit_manifest", {}).get("source_viewer_locator"), Mapping)
        for match in matches
    ):
        satisfied.append("advanced search source locators")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("advanced search report-grade validation plan")
        evidence_refs.append(
            f"advanced_search_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}"
        )
    if int(validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("advanced search report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted advanced-search query-hit diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            61,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]
