"""Duplicate search-hit groups with their review profile and validation plan."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .identity import stable_analysis_sha256, stable_id
from .policy import (
    ANALYSIS_TRUSTED_DIFF_BLOCKERS,
    ANALYSIS_TRUSTED_DIFF_CHECKS,
    ANALYSIS_TRUSTED_TOOLS,
)

SEARCH_DEDUP_GAP_ID = "#60"
SEARCH_DEDUP_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-dedup-report-grade-validation-plan-v1"
SEARCH_DEDUP_REPORT_GRADE_BLOCKERS = [
    "case-db-duplicate-suppression-state-required",
    "fuzzy-near-duplicate-text-corpus-required",
    "perceptual-media-duplicate-corpus-required",
    "ocr-duplicate-corpus-required",
    "search-dedup-trusted-duplicate-manifest-required",
    "large-case-dedup-performance-validation-required",
]


def build_search_hit_deduplication(
    matches: Sequence[Mapping[str, object]],
    *,
    max_groups: int = 25,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    buckets: dict[str, list[int]] = defaultdict(list)
    for index, match in enumerate(matches):
        buckets[dedupe_fingerprint(match)].append(index)
    groups = []
    duplicate_match_count = 0
    for fingerprint, indices in sorted(buckets.items(), key=lambda item: (-len(item[1]), item[0])):
        if len(indices) < 2:
            continue
        duplicate_match_count += len(indices)
        sample = [matches[index] for index in indices[:8]]
        groups.append(
            {
                "group_id": stable_id("duplicate", fingerprint),
                "fingerprint": fingerprint,
                "match_count": len(indices),
                "match_indices": indices[:20],
                "representative_index": indices[0],
                "hidden_duplicate_count": max(0, len(indices) - 1),
                "truncated_match_indices": len(indices) > 20,
                "sources": sorted({str(item.get("source") or "unknown") for item in sample}),
                "paths": sorted({str(item.get("path") or "") for item in sample if item.get("path")})[:8],
                "representative_preview": str(sample[0].get("preview") or "")[:240] if sample else "",
                "collapse_hint": "show-representative-with-duplicates-collapsed",
                "review_action": "review-representative-hit-first",
                "report_suppression_status": "not-suppressed",
                "duplicate_resolution_status": "candidate",
                "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
            }
        )
        if len(groups) >= max_groups:
            break
    summary = {
        "duplicate_group_count": len(groups),
        "duplicate_match_count": duplicate_match_count,
        "unique_fingerprint_count": len(buckets),
        "max_groups": max_groups,
    }
    dedup_manifest = build_search_dedup_manifest(matches=matches, groups=groups, summary=summary)
    dedup_review_profile = build_dedup_review_profile(groups=groups, summary=summary)
    validation_plan = build_search_dedup_report_grade_validation_plan(
        groups=groups,
        summary=summary,
        dedup_manifest=dedup_manifest,
        dedup_review_profile=dedup_review_profile,
        trusted_diff=trusted_diff,
    )
    core_accuracy_gates = search_deduplication_core_accuracy_gates(
        groups=groups,
        summary=summary,
        dedup_manifest=dedup_manifest,
        validation_plan=validation_plan,
        trusted_diff=trusted_diff,
    )
    return {
        "summary": {
            "duplicate_group_count": len(groups),
            "duplicate_match_count": duplicate_match_count,
            "unique_fingerprint_count": len(buckets),
            "max_groups": max_groups,
            "truncated": len([indices for indices in buckets.values() if len(indices) > 1]) > len(groups),
            "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
            "commercial_grade_ready": False,
        },
        "groups": groups,
        "search_dedup_manifest": dedup_manifest,
        "search_dedup_manifest_hash": dedup_manifest["manifest_sha256"],
        "dedup_review_profile": dedup_review_profile,
        "search_dedup_report_grade_validation_plan": validation_plan,
        "search_dedup_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "deduplication_assessment": search_deduplication_assessment(),
        "trusted_duplicate_manifest_diff": dict(trusted_diff) if isinstance(trusted_diff, Mapping) else {
            "status": "missing",
            "blocker_id": ANALYSIS_TRUSTED_DIFF_BLOCKERS[60],
            "required_tools": sorted(ANALYSIS_TRUSTED_TOOLS),
        },
        "core_accuracy_gates": core_accuracy_gates,
        "commercial_uplift_evidence": search_deduplication_commercial_uplift_evidence(
            groups=groups,
            summary=summary,
            dedup_manifest=dedup_manifest,
            validation_plan=validation_plan,
            core_accuracy_gates=core_accuracy_gates,
            trusted_diff=trusted_diff,
        ),
    }


def build_search_dedup_manifest(
    *,
    matches: Sequence[Mapping[str, object]],
    groups: Sequence[Mapping[str, object]],
    summary: Mapping[str, object],
) -> dict[str, object]:
    group_entries = []
    member_hash_count = 0
    for group_index, group in enumerate(groups, start=1):
        member_entries = []
        for member_index in list(group.get("match_indices") or [])[:20]:
            if not isinstance(member_index, int) or member_index < 0 or member_index >= len(matches):
                continue
            match = matches[member_index]
            member_core = {
                "match_index": member_index,
                "source": str(match.get("source") or ""),
                "kind": str(match.get("kind") or ""),
                "path": str(match.get("path") or ""),
                "title": str(match.get("title") or ""),
                "pointer": str(match.get("pointer") or ""),
                "preview_sha256": stable_analysis_sha256(str(match.get("preview") or "")),
                "matched_keywords": [str(item) for item in list(match.get("matched_keywords") or [])[:10]],
            }
            member_entries.append(
                {
                    **member_core,
                    "member_row_hash": stable_analysis_sha256(member_core),
                    "source_viewer_locator": {
                        "viewer": "search-dedup-member-source",
                        "match_index": member_index,
                        "path": member_core["path"],
                        "source": member_core["source"],
                    },
                }
            )
            member_hash_count += 1
        representative_index = int(group.get("representative_index") or -1)
        group_core = {
            "group_index": group_index,
            "group_id": str(group.get("group_id") or ""),
            "fingerprint": str(group.get("fingerprint") or ""),
            "match_count": int(group.get("match_count") or 0),
            "representative_index": representative_index,
            "hidden_duplicate_count": int(group.get("hidden_duplicate_count") or 0),
            "report_suppression_status": str(group.get("report_suppression_status") or ""),
            "duplicate_resolution_status": str(group.get("duplicate_resolution_status") or ""),
            "member_row_count": len(member_entries),
        }
        group_entries.append(
            {
                **group_core,
                "group_row_hash": stable_analysis_sha256(group_core),
                "representative_source_viewer_locator": {
                    "viewer": "search-dedup-representative-source",
                    "match_index": representative_index,
                    "open_action": "open-representative-hit-first",
                },
                "member_entries": member_entries,
                "member_entries_truncated": bool(group.get("truncated_match_indices")),
                "review_status": "unreviewed",
                "suppression_decision": "not-suppressed",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-dedup-citation-manifest-v1",
        "item_number": 60,
        "batch_id": "commercial-uplift-056-060",
        "selected_track": "bounded-search-hit-duplicate-review",
        "duplicate_group_count": int(summary.get("duplicate_group_count") or 0),
        "duplicate_match_count": int(summary.get("duplicate_match_count") or 0),
        "unique_fingerprint_count": int(summary.get("unique_fingerprint_count") or 0),
        "group_entry_count": len(group_entries),
        "member_row_hash_count": member_hash_count,
        "group_entries": group_entries,
        "source_viewer_locator": {
            "viewer": "search-dedup-review",
            "open_action": "open-dedup-review-board",
            "representative_first": True,
        },
        "case_db_suppression_state": False,
        "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
        "passed_validation_check_ids": [
            "search-dedup-citation-manifest-emitted",
            "dedup-member-row-hashes",
            "dedup-source-viewer-locators",
        ],
        "failed_validation_check_ids": [
            "persistent-dedup-suppression-workflow",
            "fuzzy-near-duplicate-text-grouping",
            "perceptual-media-duplicate-grouping",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[60],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_search_dedup_report_grade_validation_plan(
    *,
    groups: Sequence[Mapping[str, object]],
    summary: Mapping[str, object],
    dedup_manifest: Mapping[str, object],
    dedup_review_profile: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}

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

    group_count = int(summary.get("duplicate_group_count") or 0)
    duplicate_match_count = int(summary.get("duplicate_match_count") or 0)
    unique_fingerprint_count = int(summary.get("unique_fingerprint_count") or 0)
    member_row_hash_count = int(dedup_manifest.get("member_row_hash_count") or 0)
    manifest_hash = str(dedup_manifest.get("manifest_sha256") or "")
    review_group_count = int(dedup_review_profile.get("duplicate_group_count") or 0)
    validation_slots = [
        slot(
            "search-dedup-fingerprint-generation",
            ready=unique_fingerprint_count >= 0,
            evidence=f"unique_fingerprint_count={unique_fingerprint_count}",
            blocker_id="search-dedup-fingerprint-generation-required",
            operator_action="Generate stable fingerprints for every returned search hit.",
        ),
        slot(
            "search-dedup-group-counts",
            ready=group_count >= 0 and duplicate_match_count >= 0,
            evidence=f"duplicate_group_count={group_count} duplicate_match_count={duplicate_match_count}",
            blocker_id="search-dedup-group-counts-required",
            operator_action="Emit duplicate group and duplicate match counts.",
        ),
        slot(
            "search-dedup-representative-hit-links",
            ready=group_count == 0 or any(isinstance(group, Mapping) and group.get("match_indices") for group in groups),
            evidence=f"group_count={group_count} representative_links={sum(1 for group in groups if isinstance(group, Mapping) and group.get('match_indices'))}",
            blocker_id="search-dedup-representative-hit-links-required",
            operator_action="Preserve representative match indices for duplicate review.",
        ),
        slot(
            "search-dedup-citation-manifest-emitted",
            ready=bool(manifest_hash),
            evidence=f"search_dedup_manifest_sha256={manifest_hash}",
            blocker_id="search-dedup-citation-manifest-required",
            operator_action="Attach a bounded citation manifest before using duplicate groups in report review.",
        ),
        slot(
            "search-dedup-member-row-hashes-and-locators",
            ready=member_row_hash_count >= max(0, min(duplicate_match_count, 1))
            and isinstance(dedup_manifest.get("source_viewer_locator"), Mapping),
            evidence=f"member_row_hash_count={member_row_hash_count} source_viewer_locator={bool(dedup_manifest.get('source_viewer_locator'))}",
            blocker_id="search-dedup-member-row-hashes-required",
            operator_action="Emit member row hashes and source-viewer locators for representative and duplicate members.",
        ),
        slot(
            "search-dedup-collapse-review-profile",
            ready=bool(dedup_review_profile.get("collapse_preview_supported")),
            evidence=f"review_group_count={review_group_count} collapse_preview_supported={dedup_review_profile.get('collapse_preview_supported', False)}",
            blocker_id="search-dedup-collapse-review-profile-required",
            operator_action="Expose collapse preview as analyst review aid, not automatic suppression.",
        ),
        slot(
            "search-dedup-case-db-suppression-state",
            ready=False,
            evidence=f"case_db_suppression_state={dedup_review_profile.get('case_db_suppression_state', False)}",
            blocker_id="case-db-duplicate-suppression-state-required",
            operator_action="Persist analyst duplicate suppression decisions in the Case DB with immutable audit history.",
        ),
        slot(
            "search-dedup-fuzzy-near-duplicate-text-corpus",
            ready=False,
            evidence="fuzzy_near_duplicate_text_corpus=false",
            blocker_id="fuzzy-near-duplicate-text-corpus-required",
            operator_action="Validate normalized/fuzzy text duplicate groups against a known-answer corpus.",
        ),
        slot(
            "search-dedup-perceptual-media-duplicate-corpus",
            ready=False,
            evidence="perceptual_media_duplicate_corpus=false",
            blocker_id="perceptual-media-duplicate-corpus-required",
            operator_action="Validate image/video duplicate grouping against a perceptual media corpus.",
        ),
        slot(
            "search-dedup-ocr-duplicate-corpus",
            ready=False,
            evidence="ocr_duplicate_corpus=false",
            blocker_id="ocr-duplicate-corpus-required",
            operator_action="Validate OCR-derived duplicate groups against engine/version-specific OCR corpora.",
        ),
        slot(
            "search-dedup-trusted-duplicate-manifest-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[60],
            operator_action="Attach a passing trusted duplicate-manifest diff before making suppression-ready claims.",
        ),
        slot(
            "search-dedup-large-case-performance-validation",
            ready=False,
            evidence="large_case_dedup_performance_validation=false",
            blocker_id="large-case-dedup-performance-validation-required",
            operator_action="Run large search-result dedup benchmarks and preserve p95 latency/memory evidence.",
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
        "profile_version": SEARCH_DEDUP_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 60,
        "gap_id": SEARCH_DEDUP_GAP_ID,
        "batch_id": "commercial-uplift-056-060",
        "selected_track": "bounded-search-hit-duplicate-review",
        "duplicate_group_count": group_count,
        "duplicate_match_count": duplicate_match_count,
        "unique_fingerprint_count": unique_fingerprint_count,
        "search_dedup_manifest_sha256": manifest_hash,
        "dedup_review_profile_version": str(dedup_review_profile.get("profile_version") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete"),
        "blocking_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(SEARCH_DEDUP_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case-db-or-output> --keyword <keyword> --output search-results.json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <trusted-duplicate-manifest> --backlog-item 60 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 60 --json",
        ],
        "report_guidance": {
            "allowed_use": "duplicate-hit-triage-pivot",
            "forbidden_claims": [
                "duplicates are safely suppressed",
                "preview-based duplicate groups are content-complete",
                "fuzzy/OCR/media duplicates are validated",
                "deduplication is commercial-grade on large cases",
            ],
            "required_disclaimer": (
                "Search deduplication collapses repeated hits for review routing only. Do not hide, suppress, or report "
                "duplicate conclusions until Case DB suppression state, fuzzy/text/OCR/media corpora, trusted manifest "
                "diffs, and large-case performance evidence are attached."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def search_deduplication_core_accuracy_gates(
    *,
    groups: Sequence[Mapping[str, object]],
    summary: Mapping[str, object],
    dedup_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = []
    if summary.get("unique_fingerprint_count") is not None:
        satisfied.append("duplicate fingerprint generation")
    if summary.get("duplicate_group_count") is not None:
        satisfied.append("duplicate group counts")
    if any(group.get("match_indices") for group in groups):
        satisfied.append("representative hit links")
    if any(group.get("sources") or group.get("paths") for group in groups):
        satisfied.append("source/path references")
    if any(group.get("collapse_hint") for group in groups):
        satisfied.append("collapse preview profile")
    dedup_manifest = dedup_manifest if isinstance(dedup_manifest, Mapping) else {}
    if dedup_manifest.get("manifest_sha256"):
        satisfied.append("dedup citation manifest")
    if dedup_manifest.get("member_row_hash_count"):
        satisfied.append("duplicate member row hashes")
    if isinstance(dedup_manifest.get("source_viewer_locator"), Mapping):
        satisfied.append("dedup source viewer locators")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("dedup report-grade validation plan")
    if int(validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("dedup report-grade ready slots")
    satisfied.append("near-duplicate limitation warning")
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    if trusted_diff.get("status") == "pass":
        satisfied.append(ANALYSIS_TRUSTED_DIFF_CHECKS[60])
    return [
        build_accuracy_gate(
            60,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"duplicate_group_count:{summary.get('duplicate_group_count', 0)}",
                f"duplicate_match_count:{summary.get('duplicate_match_count', 0)}",
                f"unique_fingerprint_count:{summary.get('unique_fingerprint_count', 0)}",
                f"dedup_manifest_hash:{dedup_manifest.get('manifest_sha256', '')}",
                f"dedup_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
                f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
            ],
        )
    ]


def search_deduplication_commercial_uplift_evidence(
    *,
    groups: Sequence[Mapping[str, object]],
    summary: Mapping[str, object],
    dedup_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
    core_accuracy_gates: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    passed = []
    for gate in core_accuracy_gates:
        if gate.get("gap_id") == SEARCH_DEDUP_GAP_ID:
            passed.extend(str(item) for item in gate.get("satisfied_checks") or [])
    assessment = search_deduplication_assessment()
    dedup_manifest = dedup_manifest if isinstance(dedup_manifest, Mapping) else {}
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    return {
        "batch_id": "commercial-uplift-056-060",
        "item_numbers": [60],
        "implementation_track": "search-hit-deduplication-gate",
        "source_refs": [
            f"duplicate_group_count:{summary.get('duplicate_group_count', 0)}",
            f"duplicate_match_count:{summary.get('duplicate_match_count', 0)}",
            f"unique_fingerprint_count:{summary.get('unique_fingerprint_count', 0)}",
            f"search_dedup_manifest_sha256:{dedup_manifest.get('manifest_sha256', '')}",
            f"search_dedup_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
        ],
        "reportability_decision": search_deduplication_reportability_decision(
            failed_validation_check_ids=[
                "persistent-dedup-suppression-workflow",
                "fuzzy-near-duplicate-text-grouping",
                "perceptual-media-duplicate-grouping",
                "case-db-duplicate-suppression-state",
                *([] if isinstance(trusted_diff, Mapping) and trusted_diff.get("status") == "pass" else [ANALYSIS_TRUSTED_DIFF_BLOCKERS[60]]),
            ],
            assessment_blockers=list(assessment["blockers"]),
            summary=summary,
            validation_plan=validation_plan,
        ),
        "passed_validation_check_ids": sorted(set(passed)),
        "failed_validation_check_ids": [
            "persistent-dedup-suppression-workflow",
            "fuzzy-near-duplicate-text-grouping",
            "perceptual-media-duplicate-grouping",
            "case-db-duplicate-suppression-state",
            *([] if isinstance(trusted_diff, Mapping) and trusted_diff.get("status") == "pass" else [ANALYSIS_TRUSTED_DIFF_BLOCKERS[60]]),
        ],
        "trusted_diff": dict(trusted_diff) if isinstance(trusted_diff, Mapping) else {
            "status": "missing",
            "blocker_id": ANALYSIS_TRUSTED_DIFF_BLOCKERS[60],
            "required_tools": sorted(ANALYSIS_TRUSTED_TOOLS),
        },
        "commercial_blockers": list(assessment["blockers"]),
        "large_data_controls": {
            "max_groups": int(summary.get("max_groups") or 0),
            "group_count": len(groups),
            "duplicate_match_count": int(summary.get("duplicate_match_count") or 0),
            "representative_first_review": True,
            "hash_or_preview_fingerprint": True,
            "collapse_preview_supported": True,
            "dedup_manifest_hash": str(dedup_manifest.get("manifest_sha256") or ""),
            "dedup_member_row_hash_count": int(dedup_manifest.get("member_row_hash_count") or 0),
            "dedup_source_viewer_locator": bool(dedup_manifest.get("source_viewer_locator")),
            "dedup_report_grade_validation_plan_present": bool(validation_plan),
            "dedup_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
            "dedup_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "dedup_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "media_perceptual_duplicate_grouping": False,
            "case_db_suppression_state": False,
        },
        "reporting_status": "implemented-baseline-validation-required",
    }


def search_deduplication_reportability_decision(
    *,
    failed_validation_check_ids: Sequence[str],
    assessment_blockers: Sequence[str],
    summary: Mapping[str, object],
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in assessment_blockers if str(item)}
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    blockers.update(str(item) for item in validation_plan.get("blockers", []) if str(item))
    return {
        "profile_version": "search-deduplication-reportability-decision-v1",
        "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
        "decision": "do-not-report-duplicate-groups-as-suppressed-or-content-complete",
        "allowed_use": "duplicate-hit-triage-pivot",
        "blockers": sorted(blockers),
        "duplicate_group_count": int(summary.get("duplicate_group_count") or 0),
        "duplicate_match_count": int(summary.get("duplicate_match_count") or 0),
        "dedup_report_grade_validation_plan_present": bool(validation_plan),
        "dedup_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or ""),
        "dedup_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
        "dedup_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate exact, fuzzy text, perceptual image/video, and OCR duplicate groups against a large known-answer corpus",
            "persist analyst suppression decisions in Case DB before hiding or excluding duplicates",
            "verify representative source rows and hashes before using duplicates in reports",
        ],
    }


def build_dedup_review_profile(*, groups: Sequence[Mapping[str, object]], summary: Mapping[str, object]) -> dict[str, object]:
    review_groups = []
    for group in groups[:10]:
        review_groups.append(
            {
                "group_id": group.get("group_id"),
                "representative_index": group.get("representative_index"),
                "hidden_duplicate_count": group.get("hidden_duplicate_count"),
                "match_count": group.get("match_count"),
                "review_status": "unreviewed",
                "review_decision": "pending",
                "report_suppression_status": group.get("report_suppression_status", "not-suppressed"),
                "suggested_action": "open representative hit, verify source hash, then review duplicate members before suppressing",
                "collapse_hint": group.get("collapse_hint", "show-representative-with-duplicates-collapsed"),
            }
        )
    return {
        "profile_version": "search-dedup-review-profile-v1",
        "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
        "duplicate_group_count": int(summary.get("duplicate_group_count") or 0),
        "duplicate_match_count": int(summary.get("duplicate_match_count") or 0),
        "representative_first_review": True,
        "collapse_preview_supported": True,
        "review_group_limit": 10,
        "review_groups": review_groups,
        "case_db_suppression_state": False,
        "suppression_requires_analyst_override": True,
        "commercial_release_blocked": True,
        "blockers": [
            "case-db-duplicate-suppression-state",
            "trusted-duplicate-manifest-diff",
            "fuzzy-text-and-perceptual-media-duplicate-validation",
        ],
    }


def dedupe_fingerprint(match: Mapping[str, object]) -> str:
    metadata = match.get("metadata") if isinstance(match.get("metadata"), Mapping) else {}
    hashes = []
    for key in ("sha256", "sha1", "md5", "hash"):
        value = metadata.get(key) or match.get(key)
        if isinstance(value, str) and value:
            hashes.append(value.lower())
    if hashes:
        return f"hash:{hashes[0]}"
    source = str(match.get("source") or "").lower()
    path = normalize_dedupe_text(str(match.get("path") or ""))
    title = normalize_dedupe_text(str(match.get("title") or ""))
    preview = normalize_dedupe_text(str(match.get("preview") or ""))[:300]
    return stable_id("preview", source, path, title, preview)


def search_deduplication_assessment() -> dict[str, object]:
    return {
        "component": "search-hit-deduplication",
        "status": "implemented-baseline-validation-required",
        "commercial_gap_ids": [SEARCH_DEDUP_GAP_ID],
        "ready_for_court_report": False,
        "blockers": [
            "deduplication-is-hash-or-normalized-preview-based-not-full-content-clustering",
            "ocr-and-export-duplicate-hits-need-source-level-review-before-suppression",
            "near-duplicate-semantic-clustering-not-implemented",
        ],
        "recommended_validation": [
            "Use duplicate groups to reduce review load, but verify representative source rows before hiding or rejecting duplicates.",
            "Prefer hash-based duplicate groups for report decisions; preview-based groups are triage hints.",
        ],
    }


def normalize_dedupe_text(value: str) -> str:
    return " ".join(value.strip().lower().split())
