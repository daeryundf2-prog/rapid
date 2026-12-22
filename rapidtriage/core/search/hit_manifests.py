"""Hashed hit and query manifests, source verification and the trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from .matching import SEARCH_FEATURE_GAP_ID

SEARCH_TRUSTED_DIFF_BLOCKER_61 = "trusted-advanced-search-query-hit-diff-missing"


def stable_search_sha256(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()


def enrich_unified_search_matches(
    matches: Sequence[Mapping[str, object]],
    *,
    search_options: Mapping[str, object],
) -> list[dict[str, object]]:
    enriched: list[dict[str, object]] = []
    for index, match in enumerate(matches):
        item = dict(match)
        item["search_result_id"] = f"search-hit-{index + 1:06d}"
        item["source_verification_profile"] = search_match_source_verification_profile(item)
        hit_manifest = build_advanced_search_hit_manifest(item, search_options=search_options)
        item["advanced_search_hit_manifest"] = hit_manifest
        item["advanced_search_hit_manifest_hash"] = hit_manifest["manifest_hash"]
        enriched.append(item)
    return enriched


def build_advanced_search_hit_manifest(
    match: Mapping[str, object],
    *,
    search_options: Mapping[str, object],
) -> dict[str, object]:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    source_hashes = metadata.get("source_hashes") if isinstance(metadata.get("source_hashes"), Mapping) else {}
    source_sha256 = str(source_hashes.get("sha256") or metadata.get("sha256") or metadata.get("hash_sha256") or "")
    search_match = match.get("search_match") if isinstance(match.get("search_match"), Mapping) else {}
    proximity = search_match.get("proximity") if isinstance(search_match.get("proximity"), Mapping) else {}
    manifest_core: dict[str, object] = {
        "manifest_version": "advanced-search-hit-manifest-v1",
        "item_number": 61,
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "search_result_id": str(match.get("search_result_id") or ""),
        "source": str(match.get("source") or ""),
        "kind": str(match.get("kind") or ""),
        "path": str(match.get("path") or ""),
        "title": str(match.get("title") or ""),
        "pointer": str(match.get("pointer") or ""),
        "matched_keywords": [str(item) for item in match.get("matched_keywords") or []],
        "matched_keyword_hashes": [
            stable_search_sha256({"keyword": str(item)}) for item in match.get("matched_keywords") or []
        ],
        "search_mode": str(search_options.get("search_mode") or ""),
        "fuzzy_distance": int(search_options.get("fuzzy_distance") or 0),
        "proximity_window": int(search_options.get("proximity_window") or 0),
        "matched_by": str(search_match.get("matched_by") or search_match.get("mode") or ""),
        "proximity_matched": bool(proximity.get("matched")) if proximity else False,
        "source_sha256": source_sha256,
        "source_viewer_locator": {
            "viewer": "advanced-search-hit-source",
            "open_action": "open-source-viewer",
            "source": str(match.get("source") or ""),
            "path": str(match.get("path") or ""),
            "pointer": str(match.get("pointer") or ""),
        },
        "report_use_boundary": "triage-hit-only-until-source-row-is-opened-and-reviewed",
        "blockers": advanced_search_hit_report_blockers(match, source_sha256=source_sha256),
        "commercial_claim_allowed": False,
    }
    row_hash = stable_search_sha256(
        {
            "search_result_id": manifest_core["search_result_id"],
            "source": manifest_core["source"],
            "path": manifest_core["path"],
            "pointer": manifest_core["pointer"],
            "matched_keywords": manifest_core["matched_keywords"],
            "search_mode": manifest_core["search_mode"],
            "matched_by": manifest_core["matched_by"],
        }
    )
    manifest_core["hit_row_hash"] = row_hash
    return {**manifest_core, "manifest_hash": stable_search_sha256(manifest_core)}


def advanced_search_hit_report_blockers(match: Mapping[str, object], *, source_sha256: str) -> list[str]:
    blockers = ["source-row-review-required", SEARCH_TRUSTED_DIFF_BLOCKER_61]
    if not str(match.get("pointer") or ""):
        blockers.append("source-pointer-required")
    if not source_sha256:
        blockers.append("source-hash-recommended-before-report")
    search_match = match.get("search_match") if isinstance(match.get("search_match"), Mapping) else {}
    mode = str(search_match.get("mode") or "")
    if mode == "regex":
        blockers.append("regex-false-positive-review-required")
    if mode == "fuzzy":
        blockers.append("fuzzy-hit-manual-confirmation-required")
    proximity = search_match.get("proximity") if isinstance(search_match.get("proximity"), Mapping) else {}
    if proximity.get("matched"):
        blockers.append("proximity-causal-interpretation-review-required")
    return sorted(set(blockers))


def build_advanced_search_query_hit_manifest(
    *,
    matches: Sequence[Mapping[str, object]],
    keywords: Sequence[str],
    options: Mapping[str, object],
    limit: int,
) -> dict[str, object]:
    hit_rows = []
    for match in matches:
        hit_manifest = match.get("advanced_search_hit_manifest") if isinstance(match.get("advanced_search_hit_manifest"), Mapping) else {}
        source_locator = hit_manifest.get("source_viewer_locator") if isinstance(hit_manifest.get("source_viewer_locator"), Mapping) else {}
        search_match = match.get("search_match") if isinstance(match.get("search_match"), Mapping) else {}
        proximity = search_match.get("proximity") if isinstance(search_match.get("proximity"), Mapping) else {}
        hit_rows.append(
            {
                "search_result_id": str(match.get("search_result_id") or ""),
                "source": str(match.get("source") or ""),
                "kind": str(match.get("kind") or ""),
                "path": str(match.get("path") or ""),
                "pointer": str(match.get("pointer") or ""),
                "matched_keywords": [str(item) for item in match.get("matched_keywords") or []],
                "matched_by": str(search_match.get("matched_by") or search_match.get("mode") or ""),
                "proximity_matched": bool(proximity.get("matched")) if proximity else False,
                "hit_row_hash": str(hit_manifest.get("hit_row_hash") or ""),
                "hit_manifest_hash": str(hit_manifest.get("manifest_hash") or ""),
                "source_viewer_locator": dict(source_locator),
            }
        )
    manifest_core: dict[str, object] = {
        "manifest_version": "advanced-search-query-hit-manifest-v1",
        "item_number": 61,
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "query_hash": stable_search_sha256(
            {
                "keywords": list(keywords),
                "search_mode": str(options.get("search_mode") or ""),
                "fuzzy_distance": int(options.get("fuzzy_distance") or 0),
                "proximity_window": int(options.get("proximity_window") or 0),
            }
        ),
        "keywords": list(keywords),
        "search_mode": str(options.get("search_mode") or ""),
        "fuzzy_distance": int(options.get("fuzzy_distance") or 0),
        "proximity_window": int(options.get("proximity_window") or 0),
        "result_limit": limit,
        "match_count": len(matches),
        "hit_row_hash_count": sum(1 for row in hit_rows if row.get("hit_row_hash")),
        "source_locator_count": sum(1 for row in hit_rows if row.get("source_viewer_locator")),
        "proximity_matched_count": sum(1 for row in hit_rows if row.get("proximity_matched")),
        "hits": hit_rows,
        "query_result_head_hash": stable_search_sha256(hit_rows),
        "report_use_boundary": "advanced search output is a triage manifest; report candidates still require source viewer verification and trusted diff evidence",
        "blockers": [
            "multilingual-relevance-corpus",
            "query-builder-ux-validation",
            "tuned-false-positive-false-negative-metrics",
            SEARCH_TRUSTED_DIFF_BLOCKER_61,
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_search_sha256(manifest_core)}


def search_match_source_verification_profile(match: Mapping[str, object]) -> dict[str, object]:
    source = str(match.get("source") or "")
    path = str(match.get("path") or "")
    pointer = str(match.get("pointer") or "")
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    source_hashes = metadata.get("source_hashes") if isinstance(metadata.get("source_hashes"), Mapping) else {}
    source_sha256 = str(source_hashes.get("sha256") or metadata.get("sha256") or metadata.get("hash_sha256") or "")
    viewer_supported = bool(path) and source in {"documents", "files", "web", "artifacts", "timeline", "indicators", "ocr"}
    hash_or_pointer = bool(source_sha256 or pointer)
    return {
        "profile_version": "unified-search-source-verification-v1",
        "source": source,
        "path": path,
        "pointer": pointer,
        "source_sha256": source_sha256,
        "viewer_supported": viewer_supported,
        "current_file_search_supported": bool(path) and source in {"documents", "files", "ocr"},
        "source_pointer_available": bool(pointer),
        "source_hash_available": bool(source_sha256),
        "ready_for_report_selection": viewer_supported and hash_or_pointer,
        "required_before_report": [
            "open source viewer",
            "verify pointer/offset/table row against original source",
            "record review decision and limitation text",
            "capture source hash when available",
        ],
        "blockers": search_match_source_verification_blockers(
            viewer_supported=viewer_supported,
            pointer=pointer,
            source_sha256=source_sha256,
        ),
    }


def search_match_source_verification_blockers(*, viewer_supported: bool, pointer: str, source_sha256: str) -> list[str]:
    blockers: list[str] = []
    if not viewer_supported:
        blockers.append("source-viewer-route-required")
    if not pointer:
        blockers.append("source-pointer-required")
    if not source_sha256:
        blockers.append("source-hash-recommended-before-report")
    return blockers


def search_source_verification_summary(matches: Sequence[Mapping[str, object]]) -> dict[str, object]:
    ready = 0
    viewer_supported = 0
    with_pointer = 0
    with_hash = 0
    blockers: dict[str, int] = {}
    for match in matches:
        profile = match.get("source_verification_profile") if isinstance(match.get("source_verification_profile"), Mapping) else {}
        if profile.get("ready_for_report_selection"):
            ready += 1
        if profile.get("viewer_supported"):
            viewer_supported += 1
        if profile.get("source_pointer_available"):
            with_pointer += 1
        if profile.get("source_hash_available"):
            with_hash += 1
        for blocker in profile.get("blockers") or []:
            blockers[str(blocker)] = blockers.get(str(blocker), 0) + 1
    return {
        "profile_version": "unified-search-source-verification-summary-v1",
        "match_count": len(matches),
        "viewer_supported_count": viewer_supported,
        "source_pointer_count": with_pointer,
        "source_hash_count": with_hash,
        "ready_for_report_selection_count": ready,
        "blocker_counts": [
            {"value": key, "count": value}
            for key, value in sorted(blockers.items(), key=lambda item: (-item[1], item[0]))
        ],
        "commercial_grade_ready": False,
    }


def build_advanced_search_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "query-hit-manifest",
) -> dict[str, object]:
    rapid_index = {advanced_search_diff_key(row): advanced_search_diff_value(row) for row in rapid_rows}
    trusted_index = {advanced_search_diff_key(row): advanced_search_diff_value(row) for row in trusted_rows}
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"key": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if trusted_rows and not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": "advanced-search-trusted-query-hit-diff-v1",
        "item_number": 61,
        "trusted_tool": trusted_tool,
        "status": status,
        "rapid_count": len(rapid_index),
        "trusted_count": len(trusted_index),
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def advanced_search_diff_key(row: Mapping[str, object]) -> str:
    return "|".join(
        [
            str(row.get("source") or ""),
            str(row.get("path") or row.get("title") or ""),
            str(row.get("pointer") or row.get("offset") or ""),
            ",".join(str(item) for item in row.get("matched_keywords") or row.get("keywords") or []),
        ]
    )


def advanced_search_diff_value(row: Mapping[str, object]) -> dict[str, object]:
    search_match = row.get("search_match")
    search_match_map = search_match if isinstance(search_match, Mapping) else {}
    proximity = search_match_map.get("proximity")
    return {
        "mode": str(search_match_map.get("mode") or row.get("mode") or ""),
        "matched_by": str(search_match_map.get("matched_by") or row.get("matched_by") or ""),
        "proximity_matched": bool(proximity.get("matched")) if isinstance(proximity, Mapping) else bool(row.get("proximity_matched")),
        "preview": str(row.get("preview") or "")[:160],
    }
