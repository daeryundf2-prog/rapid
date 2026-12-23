"""Duplicate manifests, review plan and trusted-manifest comparison."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from ..independent_reference import not_validated
from ..validation_state import move_unrecorded_slots
from .duplicate_groups import DEDUPLICATE_CONTENT_GAP_ID

FUNCTIONAL_SCALE_BATCH_ID = "commercial-uplift-031-035"
DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77 = "trusted-duplicate-file-manifest-diff-missing"
DUPLICATE_CONTENT_TRUSTED_TOOLS = {"duplicate-file-manifest", "known-answer-duplicate-group-export", "content-hash-oracle"}
DUPLICATE_CONTENT_REPORT_GRADE_VALIDATION_PLAN_VERSION = "duplicate-content-report-grade-validation-plan-v1"
DUPLICATE_CONTENT_REPORT_GRADE_BLOCKERS = [
    DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
    "perceptual-media-similarity-required",
    "analyst-suppression-workflow-validation-required",
    "large-case-dedupe-performance-validation-required",
    "near-duplicate-text-known-answer-corpus-required",
    "cross-run-suppression-version-history-required",
]


def build_duplicate_content_manifest(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    fuzzy_profile: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    compact_groups = []
    for group in groups:
        compact_groups.append(
            {
                "group_id": group.get("group_id", ""),
                "sha256": group.get("sha256", ""),
                "group_fingerprint": group.get("group_fingerprint", ""),
                "file_count": int(group.get("file_count") or 0),
                "size": int(group.get("size") or 0),
                "representative_path": group.get("representative_path", ""),
                "representative_name": group.get("representative_name", ""),
                "path_count": len(group.get("paths") or []),
                "truncated_paths": bool(group.get("truncated_paths")),
                "report_suppression_status": group.get("report_suppression_status", "not-suppressed"),
                "analyst_review_required": bool(group.get("analyst_review_required", True)),
            }
        )
    compact_fuzzy_text_groups = []
    for group in fuzzy_text_groups:
        compact_fuzzy_text_groups.append(
            {
                "group_id": group.get("group_id", ""),
                "group_fingerprint": group.get("group_fingerprint", ""),
                "file_count": int(group.get("file_count") or 0),
                "representative_path": group.get("representative_path", ""),
                "representative_name": group.get("representative_name", ""),
                "path_count": len(group.get("paths") or []),
                "truncated_paths": bool(group.get("truncated_paths")),
                "min_similarity": float(group.get("min_similarity") or 0.0),
                "match_type": group.get("match_type", ""),
                "report_suppression_status": group.get("report_suppression_status", "not-suppressed"),
                "analyst_review_required": bool(group.get("analyst_review_required", True)),
            }
        )
    manifest_core = {
        "profile": "duplicate-content-manifest-v1",
        "profile_version": "duplicate-content-manifest-v1",
        "item_number": 77,
        "method": "same-size-bucket-sha256-confirmation-and-normalized-text-near-duplicate-candidates",
        "group_count": len(compact_groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in compact_groups),
        "fuzzy_text_group_count": len(compact_fuzzy_text_groups),
        "fuzzy_text_file_count": sum(int(group.get("file_count") or 0) for group in compact_fuzzy_text_groups),
        "group_head_hash": hashlib.sha256(json.dumps(compact_groups, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
        "fuzzy_text_group_head_hash": hashlib.sha256(
            json.dumps(compact_fuzzy_text_groups, sort_keys=True).encode("utf-8", "backslashreplace")
        ).hexdigest(),
        "exact_hash_grouping": True,
        "fuzzy_text_grouping": True,
        "perceptual_media_grouping": False,
        "fuzzy_text_policy": {
            "method": "normalized-token-jaccard-with-sequence-ratio-fallback",
            "auto_suppression_enabled": False,
            "analyst_review_required": True,
        },
        "suppression_policy": {
            "auto_suppression_enabled": False,
            "analyst_override_required": True,
            "report_suppression_default": "not-suppressed",
        },
        "groups": compact_groups,
        "fuzzy_text_groups": compact_fuzzy_text_groups,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "commercial_claim_allowed": False,
    }
    if fuzzy_profile is not None:
        # WHY: Equal comparison coverage must give the same manifest digest across engines.
        # The stage profile and run audit retain the engine provenance.
        coverage = {key: value for key, value in fuzzy_profile.items() if not key.startswith("engine")}
        selected = int(coverage["compared_text_file_count"])
        coverage["candidate_pair_count"] = selected * (selected - 1) // 2
        coverage["evaluated_pair_count"] = coverage["candidate_pair_count"] - int(coverage["budget_skipped_pair_count"])
        return bind_fuzzy_comparison_coverage(manifest_core, coverage)
    manifest_hash = hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def bind_fuzzy_comparison_coverage(manifest: Mapping[str, object], coverage: Mapping[str, object]) -> dict[str, object]:
    core = dict(manifest)
    core.pop("manifest_hash", None)
    core["fuzzy_text_comparison_coverage"] = dict(coverage)
    core["fuzzy_text_comparison_coverage_hash"] = hashlib.sha256(json.dumps(coverage, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {**core, "manifest_hash": hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()}


def duplicate_detection_assessment(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    duplicate_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    manifest = (
        dict(duplicate_manifest)
        if duplicate_manifest
        else build_duplicate_content_manifest(groups, fuzzy_text_groups=fuzzy_text_groups)
    )
    suppression_manifest = build_duplicate_suppression_manifest(
        groups,
        duplicate_content_manifest=manifest,
        fuzzy_text_groups=fuzzy_text_groups,
    )
    validation_plan = duplicate_content_report_grade_validation_plan(
        groups,
        fuzzy_text_groups=fuzzy_text_groups,
        duplicate_manifest=manifest,
        suppression_manifest=suppression_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "same-size candidate bucketing",
        "bounded SHA256 confirmation",
        "duplicate group counts",
        "fuzzy text duplicate candidate grouping",
        "representative paths listed",
        "duplicate-content manifest hash emitted",
        "duplicate-suppression manifest hash emitted",
        "duplicate review matrix hash emitted",
        "not-suppressed policy emitted",
        "suppression verification warning",
        "duplicate content report-grade validation plan emitted",
        "duplicate content report-grade ready slots emitted",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted duplicate file manifest diff pass")
    blockers = list(
        dict.fromkeys(
            [
                "near-duplicate-text-and-media-similarity-are-not-full-file-deduplication",
                "perceptual-media-similarity-not-implemented",
                "hashing-is-bounded-to-protect-large-case-responsiveness",
                "operator-must-verify-source-hashes-before-suppressing-duplicates-in-reports",
                *validation_plan["blockers"],
            ]
        )
    )
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers = list(dict.fromkeys([*blockers, DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77]))
    return {
        "component": "duplicate-file-content-detection",
        "status": "bounded-sha256-and-fuzzy-text-validation-plan-emitted",
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "functional_priority_profile": duplicate_suppression_functional_profile(
            groups,
            suppression_manifest=suppression_manifest,
        ),
        "duplicate_content_manifest": manifest,
        "duplicate_suppression_manifest": suppression_manifest,
        "duplicate_suppression_manifest_hash": suppression_manifest["manifest_hash"],
        "duplicate_content_report_grade_validation_plan": validation_plan,
        "duplicate_content_report_grade_validation_plan_hash": validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
        "duplicate_group_count": len(groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
        "fuzzy_text_duplicate_group_count": len(fuzzy_text_groups),
        "fuzzy_text_duplicate_file_count": sum(int(group.get("file_count") or 0) for group in fuzzy_text_groups),
        "ready_for_court_report": False,
        "trusted_duplicate_content_diff": dict(trusted_diff) if trusted_diff else missing_duplicate_content_trusted_diff(),
        "core_accuracy_gates": duplicate_content_core_accuracy_gates(
            groups,
            fuzzy_text_groups=fuzzy_text_groups,
            satisfied_checks=satisfied,
            duplicate_manifest=manifest,
            suppression_manifest=suppression_manifest,
            validation_plan=validation_plan,
            trusted_diff=trusted_diff,
        ),
        "supports": [
            "same-size-candidate-bucketing",
            "bounded-content-sha256-confirmation",
            "representative-path-lists",
            "duplicate-content-manifest",
            "normalized-text-near-duplicate-candidates",
            "duplicate-review-matrix",
            "not-suppressed-until-analyst-review",
        ],
        "blockers": blockers,
    }


def duplicate_content_report_grade_validation_plan(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    duplicate_manifest: Mapping[str, object],
    suppression_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    duplicate_manifest_hash = str(duplicate_manifest.get("manifest_hash") or "")
    suppression_manifest_hash = str(suppression_manifest.get("manifest_hash") or "")
    review_matrix_hash = str(suppression_manifest.get("review_matrix_hash") or "")
    exact_group_count = int(duplicate_manifest.get("group_count") or len(groups))
    fuzzy_group_count = int(duplicate_manifest.get("fuzzy_text_group_count") or len(fuzzy_text_groups))
    representative_policy = {
        "representative_selection": str(suppression_manifest.get("representative_selection") or ""),
        "report_suppression_default": str(suppression_manifest.get("report_suppression_default") or ""),
        "auto_suppression_enabled": bool(suppression_manifest.get("auto_suppression_enabled")),
        "analyst_override_required": bool(suppression_manifest.get("analyst_override_required")),
        "collapse_by_default_in_ui": bool(suppression_manifest.get("collapse_by_default_in_ui")),
    }
    representative_policy_hash = hashlib.sha256(
        json.dumps(representative_policy, sort_keys=True).encode("utf-8", "backslashreplace")
    ).hexdigest()
    duplicate_counts = {
        "exact_group_count": exact_group_count,
        "duplicate_file_count": int(duplicate_manifest.get("duplicate_file_count") or 0),
        "fuzzy_group_count": fuzzy_group_count,
        "fuzzy_text_file_count": int(duplicate_manifest.get("fuzzy_text_file_count") or 0),
    }
    duplicate_counts_hash = hashlib.sha256(json.dumps(duplicate_counts, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    coverage = duplicate_manifest.get("fuzzy_text_comparison_coverage")
    coverage_hash = duplicate_manifest.get("fuzzy_text_comparison_coverage_hash")
    scope = coverage.get("comparison_scope") if isinstance(coverage, Mapping) else None
    partial_scope = isinstance(scope, Mapping) and not scope.get("covers_current_candidates")
    partial_coverage = partial_scope or (isinstance(coverage, Mapping) and bool(coverage.get("truncated")))
    fuzzy_slot = {
        "slot_id": "fuzzy-text-candidate-grouping",
        "status": "ready",
        "evidence_ref": "fuzzy_text_group_head_hash",
        "evidence_hash": str(duplicate_manifest.get("fuzzy_text_group_head_hash") or ""),
        "description": "Normalized text near-duplicate candidates are grouped without automatic suppression.",
    }
    if coverage_hash:
        fuzzy_slot.update(evidence_ref="fuzzy_text_comparison_coverage_hash", evidence_hash=coverage_hash)
    if partial_coverage:
        fuzzy_slot.update(
            status="blocked",
            blocker="fuzzy-text-comparison-scope-limited" if partial_scope else "fuzzy-text-comparison-truncated",
            required_evidence="Complete the omitted text comparisons before reporting full candidate coverage.",
        )
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "duplicate-content-manifest",
            "status": "ready",
            "evidence_ref": "duplicate_content_manifest_hash",
            "evidence_hash": duplicate_manifest_hash,
            "description": "Exact and fuzzy duplicate summaries are archived in duplicate-content-manifest-v1.",
        },
        {
            "slot_id": "exact-hash-grouping",
            "status": "ready",
            "evidence_ref": "group_head_hash",
            "evidence_hash": str(duplicate_manifest.get("group_head_hash") or ""),
            "description": "Same-size candidate files are confirmed by bounded SHA-256 exact grouping.",
        },
        *([] if partial_coverage else [fuzzy_slot]),
        {
            "slot_id": "duplicate-suppression-review-matrix",
            "status": "ready",
            "evidence_ref": "review_matrix_hash",
            "evidence_hash": review_matrix_hash,
            "description": "Review matrix rows define the analyst decision required before report suppression.",
        },
        {
            "slot_id": "representative-selection-policy",
            "status": "ready",
            "evidence_ref": "representative_policy_hash",
            "evidence_hash": representative_policy_hash,
            "description": "Representative-first review remains deterministic and suppression-disabled by default.",
        },
        {
            "slot_id": "duplicate-count-profile",
            "status": "ready",
            "evidence_ref": "duplicate_counts_hash",
            "evidence_hash": duplicate_counts_hash,
            "description": "Exact and fuzzy duplicate group/file counts are hashed for report review.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        *([fuzzy_slot] if partial_coverage else []),
        {
            "slot_id": "trusted-duplicate-manifest",
            "status": "blocked",
            "blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
            "required_evidence": "independent trusted duplicate manifest diff for exact and fuzzy duplicate groups",
        },
        {
            "slot_id": "perceptual-media-similarity",
            "status": "blocked",
            "blocker": "perceptual-media-similarity-required",
            "required_evidence": "image/video perceptual hash corpus with expected similar-media group IDs",
        },
        {
            "slot_id": "analyst-suppression-workflow",
            "status": "blocked",
            "blocker": "analyst-suppression-workflow-validation-required",
            "required_evidence": "persisted analyst include/suppress decisions with audit trail and report replay proof",
        },
        {
            "slot_id": "large-case-dedupe-performance",
            "status": "blocked",
            "blocker": "large-case-dedupe-performance-validation-required",
            "required_evidence": "large evidence replay proving bounded hashing, grouping latency, and memory usage",
        },
        {
            "slot_id": "near-duplicate-text-known-answer-corpus",
            "status": "blocked",
            "blocker": "near-duplicate-text-known-answer-corpus-required",
            "required_evidence": "known-answer corpus for fuzzy text true/false positive thresholds",
        },
        {
            "slot_id": "cross-run-suppression-version-history",
            "status": "blocked",
            "blocker": "cross-run-suppression-version-history-required",
            "required_evidence": "case-level version history proving suppression decisions survive reruns without drift",
        },
    ]
    move_unrecorded_slots(ready_slots, blocking_slots)
    trusted_status = str((trusted_diff or {}).get("status") or "missing")
    plan_core = {
        "profile_version": DUPLICATE_CONTENT_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 77,
        "gap_id": DEDUPLICATE_CONTENT_GAP_ID,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "duplicate_content_manifest_hash": duplicate_manifest_hash,
        "duplicate_suppression_manifest_hash": suppression_manifest_hash,
        "review_matrix_hash": review_matrix_hash,
        "group_head_hash": str(duplicate_manifest.get("group_head_hash") or ""),
        "fuzzy_text_group_head_hash": str(duplicate_manifest.get("fuzzy_text_group_head_hash") or ""),
        "representative_policy_hash": representative_policy_hash,
        "duplicate_counts_hash": duplicate_counts_hash,
        "exact_group_count": exact_group_count,
        "fuzzy_text_group_count": fuzzy_group_count,
        "exact_hash_grouping": bool(duplicate_manifest.get("exact_hash_grouping")),
        "fuzzy_text_grouping": bool(duplicate_manifest.get("fuzzy_text_grouping")),
        "perceptual_media_grouping": bool(duplicate_manifest.get("perceptual_media_grouping")),
        "auto_suppression_enabled": bool(suppression_manifest.get("auto_suppression_enabled")),
        "analyst_override_required": bool(suppression_manifest.get("analyst_override_required")),
        "trusted_duplicate_manifest_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [
            *DUPLICATE_CONTENT_REPORT_GRADE_BLOCKERS,
            *([fuzzy_slot["blocker"]] if partial_coverage else []),
        ],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as exact-hash and fuzzy-text duplicate review evidence only; do not auto-suppress or claim perceptual media coverage until blocker slots are satisfied.",
    }
    if coverage is not None:
        plan_core["fuzzy_text_comparison_coverage"] = coverage
        plan_core["fuzzy_text_comparison_coverage_hash"] = coverage_hash
    validation_plan_hash = hashlib.sha256(json.dumps(plan_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    return {
        **plan_core,
        "validation_plan_hash": validation_plan_hash,
        "validation_plan_sha256": validation_plan_hash,
    }


def build_duplicate_suppression_manifest(
    groups: Sequence[Mapping[str, object]],
    *,
    duplicate_content_manifest: Mapping[str, object],
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    fuzzy_text_groups = fuzzy_text_groups or []
    review_matrix = [
        {
            "group_id": str(group.get("group_id") or ""),
            "group_kind": "exact-hash",
            "file_count": int(group.get("file_count") or 0),
            "representative_name": str(group.get("representative_name") or ""),
            "report_suppression_status": str(group.get("report_suppression_status") or "not-suppressed"),
            "analyst_review_required": bool(group.get("analyst_review_required", True)),
            "required_decision": "include-representative-or-keep-all-with-note",
        }
        for group in groups
    ]
    review_matrix.extend(
        {
            "group_id": str(group.get("group_id") or ""),
            "group_kind": "fuzzy-text",
            "file_count": int(group.get("file_count") or 0),
            "representative_name": str(group.get("representative_name") or ""),
            "report_suppression_status": str(group.get("report_suppression_status") or "not-suppressed"),
            "analyst_review_required": bool(group.get("analyst_review_required", True)),
            "required_decision": "review-near-duplicate-text-before-collapse-or-suppression",
        }
        for group in fuzzy_text_groups
    )
    review_matrix_hash = hashlib.sha256(json.dumps(review_matrix, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
    manifest_core = {
        "profile_version": "duplicate-suppression-manifest-v1",
        "item_number": 33,
        "gap_id": "#33",
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "duplicate_content_manifest_hash": str(duplicate_content_manifest.get("manifest_hash") or ""),
        "duplicate_group_count": len(groups),
        "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
        "fuzzy_text_duplicate_group_count": len(fuzzy_text_groups),
        "fuzzy_text_duplicate_file_count": sum(int(group.get("file_count") or 0) for group in fuzzy_text_groups),
        "representative_selection": "stable-path-order-first-candidate",
        "report_suppression_default": "not-suppressed",
        "auto_suppression_enabled": False,
        "analyst_override_required": True,
        "review_matrix": review_matrix,
        "review_matrix_hash": review_matrix_hash,
        "review_decision_required_for_each_group": True,
        "collapse_by_default_in_ui": False,
        "near_duplicate_text_supported": True,
        "perceptual_media_similarity_supported": False,
        "trusted_diff_blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
        "commercial_claim_allowed": False,
    }
    return {
        **manifest_core,
        "manifest_hash": hashlib.sha256(json.dumps(manifest_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest(),
    }


def duplicate_suppression_functional_profile(
    groups: Sequence[Mapping[str, object]],
    *,
    suppression_manifest: Mapping[str, object],
) -> dict[str, object]:
    return {
        "batch_id": FUNCTIONAL_SCALE_BATCH_ID,
        "item_number": 33,
        "gap_id": "#33",
        "component": "duplicate-suppression",
        "status": "implemented-hash-identical-grouping-validation-required",
        "implemented": True,
        "usable": True,
        **not_validated(),
        "ready_for_commercial_claim": False,
        "controls": {
            "duplicate_group_count": len(groups),
            "duplicate_file_count": sum(int(group.get("file_count") or 0) for group in groups),
            "fuzzy_text_duplicate_group_count": int(suppression_manifest.get("fuzzy_text_duplicate_group_count") or 0),
            "fuzzy_text_duplicate_file_count": int(suppression_manifest.get("fuzzy_text_duplicate_file_count") or 0),
            "same_size_candidate_bucketing": True,
            "bounded_sha256_confirmation": True,
            "normalized_text_near_duplicate_candidates": True,
            "representative_paths_listed": True,
            "suppression_manifest_hash": str(suppression_manifest.get("manifest_hash") or ""),
            "review_matrix_hash": str(suppression_manifest.get("review_matrix_hash") or ""),
            "duplicate_content_manifest_hash": str(suppression_manifest.get("duplicate_content_manifest_hash") or ""),
            "collapse_by_default_in_ui": False,
            "auto_suppression_enabled": False,
            "analyst_override_required_before_report_suppression": True,
        },
        "blockers": [
            DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
            "ui-collapse-and-suppression-state-not-yet-persisted",
            "perceptual-media-similarity-not-complete",
        ],
        "validation_evidence": [
            "files-output-emits-functional-duplicate-suppression-profile",
            "unit-test-asserts-duplicate-profile-contract",
        ],
    }


def duplicate_content_core_accuracy_gates(
    groups: Sequence[Mapping[str, object]],
    *,
    fuzzy_text_groups: Sequence[Mapping[str, object]] | None = None,
    satisfied_checks: Sequence[str] | None = None,
    duplicate_manifest: Mapping[str, object] | None = None,
    suppression_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    fuzzy_text_groups = fuzzy_text_groups or []
    manifest = duplicate_manifest or build_duplicate_content_manifest(groups, fuzzy_text_groups=fuzzy_text_groups)
    suppression = suppression_manifest or build_duplicate_suppression_manifest(
        groups,
        duplicate_content_manifest=manifest,
        fuzzy_text_groups=fuzzy_text_groups,
    )
    satisfied = list(
        satisfied_checks
        or (
            "same-size candidate bucketing",
            "bounded SHA256 confirmation",
            "duplicate group counts",
            "fuzzy text duplicate candidate grouping",
            "representative paths listed",
            "duplicate-content manifest hash emitted",
            "duplicate review matrix hash emitted",
            "not-suppressed policy emitted",
            "suppression verification warning",
        )
    )
    if trusted_diff and trusted_diff.get("status") == "pass" and "trusted duplicate file manifest diff pass" not in satisfied:
        satisfied.append("trusted duplicate file manifest diff pass")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return [
        build_accuracy_gate(
            77,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"duplicate_group_count:{len(groups)}",
                f"duplicate_file_count:{sum(int(group.get('file_count') or 0) for group in groups)}",
                f"fuzzy_text_duplicate_group_count:{len(fuzzy_text_groups)}",
                f"manifest_hash:{manifest.get('manifest_hash', '')}",
                f"suppression_manifest_hash:{suppression.get('manifest_hash', '')}",
                f"duplicate_content_report_grade_validation_plan_hash:{validation_plan.get('validation_plan_hash', '')}",
                f"duplicate_content_report_grade_ready_slots:{validation_plan.get('ready_slot_count', 0)}",
                f"duplicate_content_report_grade_blocking_slots:{validation_plan.get('blocking_slot_count', 0)}",
            ],
        )
    ]


def missing_duplicate_content_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "blocker": DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
        "required_trusted_tools": sorted(DUPLICATE_CONTENT_TRUSTED_TOOLS),
    }


def build_duplicate_content_trusted_diff(
    rapid_groups: Sequence[Mapping[str, object]],
    trusted_groups: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "duplicate-file-manifest",
) -> dict[str, object]:
    rapid_index = index_duplicate_groups(rapid_groups)
    trusted_index = index_duplicate_groups(trusted_groups)
    mismatches: list[dict[str, object]] = []
    for sha256, trusted_group in trusted_index.items():
        rapid_group = rapid_index.get(sha256)
        if rapid_group is None:
            mismatches.append({"sha256": sha256, "field": "group", "rapid": None, "trusted": "present"})
            continue
        for field in ("file_count", "size", "paths", "group_fingerprint", "report_suppression_status"):
            rapid_value = rapid_group.get(field)
            trusted_value = trusted_group.get(field)
            if field == "paths":
                rapid_value = sorted(str(path) for path in rapid_value or [])
                trusted_value = sorted(str(path) for path in trusted_value or [])
            if rapid_value != trusted_value:
                mismatches.append({"sha256": sha256, "field": field, "rapid": rapid_value, "trusted": trusted_value})
    for sha256 in sorted(set(rapid_index) - set(trusted_index)):
        mismatches.append({"sha256": sha256, "field": "group", "rapid": "present", "trusted": None})
    status = "pass" if trusted_groups and not mismatches and trusted_tool in DUPLICATE_CONTENT_TRUSTED_TOOLS else "fail"
    return {
        "status": status,
        "trusted_tool": trusted_tool,
        "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
        "rapid_group_count": len(rapid_index),
        "trusted_group_count": len(trusted_index),
        "mismatches": mismatches,
        "blocker": None if status == "pass" else DUPLICATE_CONTENT_TRUSTED_DIFF_BLOCKER_77,
    }


def index_duplicate_groups(groups: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    for group in groups:
        sha256 = str(group.get("sha256") or "")
        if not sha256:
            continue
        indexed[sha256] = group
    return indexed
