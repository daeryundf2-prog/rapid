"""Bounded result clusters with their review queue, citations and validation plan."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, component_report_grade_assessment

MAX_CLUSTER_REPRESENTATIVES = 8
CLUSTER_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-cluster-report-grade-validation-plan-v1"
CLUSTER_REPORT_GRADE_BLOCKERS = [
    "persistent-cluster-review-state-required",
    "near-duplicate-text-media-clustering-required",
    "cluster-review-trusted-diff-required",
    "cluster-false-positive-corpus-required",
    "large-case-cluster-performance-validation-required",
    "cluster-independent-review-required",
]


def build_result_clusters(
    matches: Sequence[Mapping[str, object]],
    *,
    max_clusters: int,
) -> dict[str, object]:
    buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, match in enumerate(matches):
        for key in cluster_keys(match):
            buckets[key].append(index)

    clusters: list[dict[str, object]] = []
    for (family, value), indices in sorted(buckets.items(), key=lambda item: (-len(item[1]), item[0])):
        if len(indices) < 2 and family not in {"source", "keyword"}:
            continue
        sample_matches = [matches[index] for index in indices[:MAX_CLUSTER_REPRESENTATIVES]]
        clusters.append(
            {
                "cluster_id": stable_id("cluster", family, value),
                "family": family,
                "label": cluster_label(family, value),
                "value": value,
                "match_count": len(indices),
                "match_indices": indices[:MAX_CLUSTER_REPRESENTATIVES],
                "truncated_match_indices": len(indices) > MAX_CLUSTER_REPRESENTATIVES,
                "sources": sorted({str(item.get("source") or "unknown") for item in sample_matches}),
                "keywords": sorted(
                    {
                        str(keyword)
                        for item in sample_matches
                        for keyword in item.get("matched_keywords", [])
                    }
                ),
                "representative_titles": [str(item.get("title") or item.get("path") or "") for item in sample_matches[:5]],
                "top_paths": most_common_paths(sample_matches),
                "review_hint": cluster_review_hint(family, value, len(indices)),
            }
        )
        if len(clusters) >= max_clusters:
            break
    review_profile = build_cluster_review_profile(clusters, candidate_bucket_count=len(buckets), max_clusters=max_clusters)
    citation_manifest = build_cluster_citation_manifest(clusters, matches)
    validation_plan = build_cluster_report_grade_validation_plan(
        clusters=clusters,
        matches=matches,
        cluster_review_profile=review_profile,
        cluster_citation_manifest=citation_manifest,
    )
    return {
        "summary": {
            "cluster_count": len(clusters),
            "candidate_bucket_count": len(buckets),
            "max_clusters": max_clusters,
            "truncated": len(clusters) >= max_clusters and len(buckets) > max_clusters,
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "high_volume_cluster_count": int(review_profile.get("high_volume_cluster_count") or 0),
            "cluster_citation_entry_count": int(citation_manifest.get("cluster_entry_count") or 0),
            "representative_citation_count": int(citation_manifest.get("representative_citation_count") or 0),
            "commercial_gap_ids": ["#46"],
            "commercial_grade_ready": False,
        },
        "cluster_review_profile": review_profile,
        "cluster_citation_manifest": citation_manifest,
        "cluster_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "cluster_report_grade_validation_plan": validation_plan,
        "cluster_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "clusters": clusters,
        "report_grade_assessment": component_report_grade_assessment("#46", "large-result-clustering"),
    }


def build_cluster_review_profile(
    clusters: Sequence[Mapping[str, object]],
    *,
    candidate_bucket_count: int,
    max_clusters: int,
) -> dict[str, object]:
    family_counts = Counter(str(cluster.get("family") or "unknown") for cluster in clusters)
    review_queue: list[dict[str, object]] = []
    high_volume_count = 0
    for cluster in clusters:
        match_count = int(cluster.get("match_count") or 0)
        if match_count >= 3:
            high_volume_count += 1
        family = str(cluster.get("family") or "unknown")
        review_priority = "high" if match_count >= 3 or family in {"keyword", "folder"} else "normal"
        review_queue.append(
            {
                "cluster_id": str(cluster.get("cluster_id") or ""),
                "family": family,
                "value": str(cluster.get("value") or ""),
                "label": str(cluster.get("label") or ""),
                "match_count": match_count,
                "representative_match_indices": list(cluster.get("match_indices") or [])[:MAX_CLUSTER_REPRESENTATIVES],
                "top_paths": list(cluster.get("top_paths") or [])[:5],
                "review_priority": review_priority,
                "review_status": "unreviewed",
                "review_decision": "pending",
                "report_candidate": False,
                "noise_candidate": family in {"source", "extension"} and match_count >= 5,
                "review_hint": str(cluster.get("review_hint") or ""),
            }
        )
    review_queue.sort(
        key=lambda item: (
            item["review_priority"] != "high",
            -int(item["match_count"]),
            str(item["family"]),
            str(item["value"]),
        )
    )
    return {
        "profile_version": "large-result-cluster-review-v1",
        "selected_track": "bounded-representative-first-cluster-review",
        "cluster_count": len(clusters),
        "candidate_bucket_count": candidate_bucket_count,
        "max_clusters": max_clusters,
        "family_counts": dict(sorted(family_counts.items())),
        "high_volume_cluster_count": high_volume_count,
        "review_queue": review_queue,
        "review_queue_count": len(review_queue),
        "persistent_review_state": False,
        "near_duplicate_text_media_clustering": False,
        "representative_first_review": True,
        "commercial_release_blocked": True,
        "reporting_status": "cluster-review-validation-required",
        "required_before_report": [
            "persist analyst review decisions before suppressing, promoting, or reporting cluster output",
            "validate high-volume clusters against hand-labeled review sets for false positive/noise rates",
            "add near-duplicate text/media clustering validation before claiming semantic clustering coverage",
        ],
    }


def build_cluster_citation_manifest(
    clusters: Sequence[Mapping[str, object]],
    matches: Sequence[Mapping[str, object]],
    *,
    cluster_limit: int = 200,
    representative_limit: int = MAX_CLUSTER_REPRESENTATIVES,
) -> dict[str, object]:
    entries: list[dict[str, object]] = []
    representative_citation_count = 0
    for index, cluster in enumerate(clusters[:cluster_limit], start=1):
        representative_indices = [
            int(item)
            for item in list(cluster.get("match_indices") or [])[:representative_limit]
            if isinstance(item, int) and 0 <= item < len(matches)
        ]
        representative_citations = []
        for match_index in representative_indices:
            match = matches[match_index]
            source = str(match.get("source") or "unknown")
            path = str(match.get("path") or "")
            title = str(match.get("title") or path or f"match-{match_index}")
            representative_citations.append(
                {
                    "match_index": match_index,
                    "source": source,
                    "path": path,
                    "title": title,
                    "kind": str(match.get("kind") or ""),
                    "keyword_refs": [str(item) for item in list(match.get("matched_keywords") or [])[:10]],
                    "source_viewer_locator": {
                        "viewer": "search-result-source",
                        "match_index": match_index,
                        "source": source,
                        "path": path,
                    },
                    "match_sha256": stable_analysis_sha256(
                        {
                            "match_index": match_index,
                            "source": source,
                            "path": path,
                            "title": title,
                            "kind": str(match.get("kind") or ""),
                        }
                    ),
                }
            )
        representative_citation_count += len(representative_citations)
        entry_payload = {
            "entry_index": index,
            "cluster_id": str(cluster.get("cluster_id") or ""),
            "family": str(cluster.get("family") or ""),
            "value": str(cluster.get("value") or ""),
            "label": str(cluster.get("label") or ""),
            "match_count": int(cluster.get("match_count") or 0),
            "representative_citation_count": len(representative_citations),
            "review_hint": str(cluster.get("review_hint") or ""),
        }
        entries.append(
            {
                **entry_payload,
                "entry_hash": stable_analysis_sha256(entry_payload),
                "representative_citations": representative_citations,
                "representative_citations_truncated": bool(cluster.get("truncated_match_indices")),
                "source_viewer_locator": {
                    "viewer": "search-cluster-review",
                    "cluster_id": entry_payload["cluster_id"],
                    "family": entry_payload["family"],
                    "value": entry_payload["value"],
                    "open_representative_first": True,
                },
                "validation_status": "candidate-cluster-citation",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-cluster-citation-manifest-v1",
        "item_number": 46,
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-cluster-representative-source-citations",
        "cluster_entry_count": len(entries),
        "cluster_entry_cap": cluster_limit,
        "cluster_entries_truncated": len(clusters) > cluster_limit,
        "representative_citation_count": representative_citation_count,
        "representative_citation_cap_per_cluster": representative_limit,
        "cluster_entries": entries,
        "persistent_review_state": False,
        "near_duplicate_text_media_clustering": False,
        "passed_validation_check_ids": [
            "search-cluster-citation-manifest-emitted",
            "cluster-source-viewer-locators-built",
            "representative-source-citations-built",
        ],
        "failed_validation_check_ids": [
            "persistent-cluster-review-state",
            "near-duplicate-text-media-clustering",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[46],
        ],
        "commercial_blockers": [
            "persistent-cluster-review-state",
            "near-duplicate-text-media-clustering",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[46],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_cluster_report_grade_validation_plan(
    *,
    clusters: Sequence[Mapping[str, object]],
    matches: Sequence[Mapping[str, object]],
    cluster_review_profile: Mapping[str, object],
    cluster_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    review_profile_hash = stable_analysis_sha256(cluster_review_profile)
    citation_manifest_hash = str(cluster_citation_manifest.get("manifest_sha256") or "")
    representative_citation_count = int(cluster_citation_manifest.get("representative_citation_count") or 0)
    cluster_entry_count = int(cluster_citation_manifest.get("cluster_entry_count") or 0)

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

    validation_slots = [
        slot(
            "search-cluster-bounded-generation",
            ready=bool(clusters),
            evidence=f"cluster_count={len(clusters)} match_count={len(matches)}",
            blocker_id="search-cluster-generation-required",
            operator_action="Run search analysis on the result set so bounded clusters are emitted.",
        ),
        slot(
            "search-cluster-review-profile-emitted",
            ready=cluster_review_profile.get("profile_version") == "large-result-cluster-review-v1",
            evidence=f"cluster_review_profile_sha256={review_profile_hash}",
            blocker_id="search-cluster-review-profile-required",
            operator_action="Regenerate analysis so the cluster review profile is available to the reviewer.",
        ),
        slot(
            "search-cluster-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"cluster_citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="search-cluster-citation-manifest-required",
            operator_action="Generate the citation manifest before using cluster output in a report.",
        ),
        slot(
            "search-cluster-representative-source-viewer-locators",
            ready=representative_citation_count > 0,
            evidence=f"representative_citation_count={representative_citation_count}",
            blocker_id="search-cluster-source-viewer-locators-required",
            operator_action="Attach representative source viewer locators for every report candidate cluster.",
        ),
        slot(
            "search-cluster-truncation-controls",
            ready="max_clusters" in cluster_review_profile and "review_queue_count" in cluster_review_profile,
            evidence=(
                f"max_clusters={cluster_review_profile.get('max_clusters', '')} "
                f"review_queue_count={cluster_review_profile.get('review_queue_count', '')}"
            ),
            blocker_id="search-cluster-truncation-controls-required",
            operator_action="Record max-cluster and review-queue caps before large-case use.",
        ),
        slot(
            "search-cluster-representative-first-review",
            ready=bool(cluster_review_profile.get("representative_first_review")),
            evidence=f"representative_first_review={bool(cluster_review_profile.get('representative_first_review'))}",
            blocker_id="search-cluster-representative-first-review-required",
            operator_action="Enable representative-first review before using clusters as a triage queue.",
        ),
        slot(
            "search-cluster-persistent-review-state",
            ready=False,
            evidence="persistent_review_state=false",
            blocker_id="persistent-cluster-review-state-required",
            operator_action="Persist analyst cluster review decisions, promoted/noise state, notes, and timestamps.",
        ),
        slot(
            "search-cluster-near-duplicate-text-media",
            ready=False,
            evidence="near_duplicate_text_media_clustering=false",
            blocker_id="near-duplicate-text-media-clustering-required",
            operator_action="Validate near-duplicate text/media clustering before semantic clustering claims.",
        ),
        slot(
            "search-cluster-trusted-review-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[46],
            operator_action="Attach a passing hand-labeled cluster review diff.",
        ),
        slot(
            "search-cluster-false-positive-corpus",
            ready=False,
            evidence="false_positive_noise_corpus_attached=false",
            blocker_id="cluster-false-positive-corpus-required",
            operator_action="Measure high-volume/noise cluster false-positive rates with a known-answer corpus.",
        ),
        slot(
            "search-cluster-large-case-performance-validation",
            ready=False,
            evidence="large_case_cluster_performance_validation=false",
            blocker_id="large-case-cluster-performance-validation-required",
            operator_action="Validate cluster generation latency and memory on large result sets.",
        ),
        slot(
            "search-cluster-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="cluster-independent-review-required",
            operator_action="Attach independent reviewer signoff before reviewed-cluster wording.",
        ),
    ]
    blockers = sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": CLUSTER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 46,
        "gap_id": "#46",
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-representative-first-cluster-report-validation",
        "match_count": len(matches),
        "cluster_count": len(clusters),
        "cluster_entry_count": cluster_entry_count,
        "representative_citation_count": representative_citation_count,
        "cluster_review_profile_sha256": review_profile_hash,
        "cluster_citation_manifest_sha256": citation_manifest_hash,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(CLUSTER_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case-db-or-output> --keyword <keyword> --output search-results.json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <hand-labeled-cluster-review> --backlog-item 46 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 46 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-large-result-cluster-review-pivot",
            "forbidden_claims": [
                "cluster decisions are analyst-reviewed",
                "near-duplicate text/media clustering is validated",
                "high-volume clusters have measured false-positive rates",
                "cluster output is commercial-grade for large cases",
            ],
            "required_disclaimer": (
                "Clusters are representative-first triage pivots. Do not report cluster conclusions until persistent "
                "review state, near-duplicate validation, trusted review diff, false-positive corpus, large-case "
                "performance evidence, and independent review are attached."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def cluster_keys(match: Mapping[str, object]) -> Iterable[tuple[str, str]]:
    source = str(match.get("source") or "unknown").strip().lower()
    if source:
        yield ("source", source)
    kind = str(match.get("kind") or "").strip().lower()
    if kind:
        yield ("kind", kind)
    path = str(match.get("path") or "")
    suffix = Path(path).suffix.lower()
    if suffix:
        yield ("extension", suffix)
    parent = str(Path(path).parent) if path else ""
    if parent and parent != ".":
        yield ("folder", parent)
    for keyword in match.get("matched_keywords", []):
        text = str(keyword).strip().lower()
        if text:
            yield ("keyword", text)


def cluster_label(family: str, value: str) -> str:
    labels = {
        "source": "Source",
        "kind": "Artifact kind",
        "extension": "Extension",
        "folder": "Folder",
        "keyword": "Keyword",
    }
    return f"{labels.get(family, family.title())}: {value}"


def cluster_review_hint(family: str, value: str, count: int) -> str:
    if family == "folder":
        return f"Review this folder as a set; {count} hits may share custody, owner, or app context."
    if family == "keyword":
        return "Use this keyword cluster to separate repeated hits from unique evidence before reporting."
    if family == "kind":
        return f"Open representative rows first, then verify parser limitations for {value}."
    return "Use representative hits to decide whether this cluster is report-worthy or noise."


def most_common_paths(matches: Sequence[Mapping[str, object]]) -> list[str]:
    counter = Counter(str(item.get("path") or "") for item in matches if item.get("path"))
    return [path for path, _count in counter.most_common(5)]
