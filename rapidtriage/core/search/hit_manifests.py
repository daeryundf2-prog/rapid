"""Hashed hit and query manifests, source verification and the trusted diff."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..evidence_text import json_sha256
from ..search_index.textutil import normalize_hash
from .matching import SEARCH_FEATURE_GAP_ID

SEARCH_TRUSTED_DIFF_BLOCKER_61 = "trusted-advanced-search-query-hit-diff-missing"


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


def _source_sha256(match: Mapping[str, object]) -> str:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    candidates = [metadata.get("sha256"), metadata.get("hash_sha256")]
    if match.get("source") == "files" and isinstance(hashes := metadata.get("hashes"), Mapping):
        candidates.append(hashes.get("sha256"))
    for row in (metadata, metadata.get("details")):
        if not isinstance(row, Mapping):
            continue
        if (row is not metadata or row.get("source_path")) and (not match.get("path") or row.get("source_path") != match["path"]):
            continue
        if isinstance(source := row.get("source_hashes"), Mapping):
            candidates.append(source.get("sha256"))
        candidates.append(row.get("source_sha256"))
    digests = {
        digest[1]: value.strip() for value in candidates
        if isinstance(value, str) and (digest := normalize_hash(value)) and digest[0] == "sha256"
    }
    return next(iter(digests.values())) if len(digests) == 1 else ""


def build_advanced_search_hit_manifest(
    match: Mapping[str, object],
    *,
    search_options: Mapping[str, object],
) -> dict[str, object]:
    source_sha256 = _source_sha256(match)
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
            json_sha256({"keyword": str(item)}) for item in match.get("matched_keywords") or []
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
    row_hash = json_sha256(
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
    return {**manifest_core, "manifest_hash": json_sha256(manifest_core)}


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
        "query_hash": json_sha256(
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
        "query_result_head_hash": json_sha256(hit_rows),
        "report_use_boundary": "advanced search output is a triage manifest; report candidates still require source viewer verification and trusted diff evidence",
        "blockers": [
            "multilingual-relevance-corpus",
            "query-builder-ux-validation",
            "tuned-false-positive-false-negative-metrics",
            SEARCH_TRUSTED_DIFF_BLOCKER_61,
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": json_sha256(manifest_core)}


def search_match_source_verification_profile(match: Mapping[str, object]) -> dict[str, object]:
    source = str(match.get("source") or "")
    path = str(match.get("path") or "")
    pointer = str(match.get("pointer") or "")
    source_sha256 = _source_sha256(match)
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
