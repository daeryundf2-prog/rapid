"""Draft hypothesis workbook built from clusters, entities and timeline events."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from .identity import stable_analysis_sha256, stable_id
from .policy import ANALYSIS_TRUSTED_DIFF_BLOCKERS, component_report_grade_assessment

WORKBOOK_REPORT_GRADE_VALIDATION_PLAN_VERSION = "search-workbook-report-grade-validation-plan-v1"
WORKBOOK_REPORT_GRADE_BLOCKERS = [
    "editable-persistent-workbook-required",
    "source-row-evidence-attachment-workflow-required",
    "reviewer-assignment-workflow-required",
    "report-section-export-required",
    "workbook-version-history-required",
    "workbook-rubric-trusted-diff-required",
]


def build_hypothesis_workbook(
    matches: Sequence[Mapping[str, object]],
    *,
    keywords: Sequence[str],
    clusters: Sequence[Mapping[str, object]],
    entities: Sequence[Mapping[str, object]],
    timeline_events: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    source_counts = Counter(str(match.get("source") or "unknown") for match in matches)
    entity_type_counts = Counter(str(entity.get("type") or "entity") for entity in entities)
    hypotheses: list[dict[str, object]] = []
    add_hypothesis(
        hypotheses,
        key="credential-exposure",
        condition=keyword_seen(keywords, {"password", "credential", "token", "secret"}) or entity_type_counts.get("email", 0) >= 2,
        title="Credential or account exposure",
        rationale="Credential-like keywords or account entities appear in the result set.",
        evidence_cluster_ids=cluster_ids_for(clusters, {"keyword:password", "keyword:credential", "keyword:token"}),
    )
    add_hypothesis(
        hypotheses,
        key="web-ai-activity",
        condition=source_counts.get("web", 0) > 0 or any("ai" in str(match.get("preview", "")).lower() for match in matches),
        title="Browser or AI-service activity is relevant",
        rationale="Web/AI artifacts appear in search results and may explain user intent or research steps.",
        evidence_cluster_ids=cluster_ids_for(clusters, {"source:web", "kind:browser"}),
    )
    add_hypothesis(
        hypotheses,
        key="execution-or-persistence",
        condition=any(
            token in str(match.get("kind", "")).lower() or token in str(match.get("preview", "")).lower()
            for match in matches
            for token in ("prefetch", "powershell", "task", "service", "execution", "evtx")
        ),
        title="Execution, persistence, or log activity needs review",
        rationale="Execution/log artifacts appear in the result set; verify event IDs, parser confidence, and source hashes.",
        evidence_cluster_ids=cluster_ids_for(clusters, {"kind:windows-execution", "kind:eventlog", "source:timeline"}),
    )
    add_hypothesis(
        hypotheses,
        key="network-or-cloud",
        condition=entity_type_counts.get("domain", 0) > 0 or entity_type_counts.get("url", 0) > 0 or source_counts.get("indicators", 0) > 0,
        title="Network, cloud, or external-service pivot",
        rationale="URL/domain/IP entities or indicator rows are available for enrichment and timeline correlation.",
        evidence_cluster_ids=cluster_ids_for(clusters, {"source:indicators", "kind:cloud"}),
    )
    if not hypotheses:
        add_hypothesis(
            hypotheses,
            key="general-review",
            condition=True,
            title="General evidence review",
            rationale="No strong automated hypothesis was identified; start with largest clusters and earliest/latest timeline events.",
            evidence_cluster_ids=[str(cluster.get("cluster_id")) for cluster in clusters[:3]],
        )

    review_profile = build_workbook_review_profile(
        hypotheses=hypotheses,
        review_questions=[
            "Which cluster contains unique report-worthy evidence rather than repeated noise?",
            "Which entities connect multiple sources, users, or time ranges?",
            "Do timeline events support the analyst hypothesis in chronological order?",
            "Have source hashes and parser limitations been verified before report inclusion?",
        ],
    )
    citation_manifest = build_workbook_citation_manifest(hypotheses=hypotheses, clusters=clusters)
    validation_plan = build_workbook_report_grade_validation_plan(
        hypotheses=hypotheses,
        workbook_review_profile=review_profile,
        workbook_citation_manifest=citation_manifest,
    )
    return {
        "summary": {
            "hypothesis_count": len(hypotheses),
            "keyword_count": len([keyword for keyword in keywords if str(keyword).strip()]),
            "source_counts": dict(sorted(source_counts.items())),
            "review_queue_count": int(review_profile.get("review_queue_count") or 0),
            "evidence_attachment_count": int(review_profile.get("evidence_attachment_count") or 0),
            "hypothesis_citation_count": int(citation_manifest.get("hypothesis_citation_count") or 0),
            "evidence_cluster_ref_count": int(citation_manifest.get("evidence_cluster_ref_count") or 0),
            "workbook_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0),
            "workbook_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0),
            "commercial_gap_ids": ["#50"],
            "commercial_grade_ready": False,
        },
        "hypotheses": hypotheses,
        "workbook_review_profile": review_profile,
        "workbook_citation_manifest": citation_manifest,
        "workbook_citation_manifest_hash": citation_manifest["manifest_sha256"],
        "workbook_report_grade_validation_plan": validation_plan,
        "workbook_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
        "report_grade_assessment": component_report_grade_assessment("#50", "hypothesis-workbook"),
        "review_questions": list(review_profile["review_questions"]),
        "next_actions": [
            "Open representative hits from the top clusters.",
            "Bookmark only verified source rows and mark review status.",
            "Use the entity list to pivot across files, web artifacts, logs, and cloud/mobile rows.",
            "Export report candidates only after source preview/hash verification.",
        ],
        "timeline_anchor_indices": [int(event["match_index"]) for event in timeline_events[:10] if isinstance(event.get("match_index"), int)],
    }


def build_workbook_review_profile(
    *,
    hypotheses: Sequence[Mapping[str, object]],
    review_questions: Sequence[str],
) -> dict[str, object]:
    review_queue = []
    evidence_attachment_count = 0
    for index, hypothesis in enumerate(hypotheses):
        evidence_ids = list(hypothesis.get("evidence_cluster_ids") or [])
        evidence_attachment_count += len(evidence_ids)
        review_queue.append(
            {
                "hypothesis_id": str(hypothesis.get("hypothesis_id") or ""),
                "key": str(hypothesis.get("key") or ""),
                "title": str(hypothesis.get("title") or ""),
                "queue_position": index + 1,
                "review_status": str(hypothesis.get("status") or "draft"),
                "report_decision": "pending",
                "ready_for_report": bool(hypothesis.get("ready_for_report")),
                "evidence_cluster_ids": evidence_ids[:8],
                "evidence_count": len(evidence_ids),
                "required_actions": list(hypothesis.get("tasks") or [])[:8],
            }
        )
    return {
        "profile_version": "hypothesis-workbook-review-v1",
        "selected_track": "bounded-draft-hypothesis-review",
        "review_queue": review_queue,
        "review_queue_count": len(review_queue),
        "review_questions": list(review_questions),
        "review_question_count": len(review_questions),
        "evidence_attachment_count": evidence_attachment_count,
        "editable_workbook_supported": False,
        "persistent_workbook_supported": False,
        "version_history_supported": False,
        "report_section_export_supported": False,
        "commercial_release_blocked": True,
        "reporting_status": "workbook-validation-required",
        "required_before_report": [
            "persist analyst edits, notes, and hypothesis status in the Case DB",
            "attach verified source-row citations instead of only cluster IDs before report export",
            "preserve workbook version history and reviewer decisions for reproducibility",
        ],
    }


def build_workbook_citation_manifest(
    *,
    hypotheses: Sequence[Mapping[str, object]],
    clusters: Sequence[Mapping[str, object]],
    hypothesis_limit: int = 100,
) -> dict[str, object]:
    cluster_index = {str(cluster.get("cluster_id") or ""): cluster for cluster in clusters}
    hypothesis_entries: list[dict[str, object]] = []
    evidence_cluster_ref_count = 0
    for index, hypothesis in enumerate(hypotheses[:hypothesis_limit], start=1):
        cluster_refs = []
        for cluster_id in list(hypothesis.get("evidence_cluster_ids") or [])[:8]:
            cluster = cluster_index.get(str(cluster_id), {})
            cluster_refs.append(
                {
                    "cluster_id": str(cluster_id),
                    "family": str(cluster.get("family") or ""),
                    "value": str(cluster.get("value") or ""),
                    "match_count": int(cluster.get("match_count") or 0),
                    "source_viewer_locator": {
                        "viewer": "search-workbook-cluster-evidence",
                        "hypothesis_id": str(hypothesis.get("hypothesis_id") or ""),
                        "cluster_id": str(cluster_id),
                    },
                }
            )
        evidence_cluster_ref_count += len(cluster_refs)
        entry_payload = {
            "entry_index": index,
            "hypothesis_id": str(hypothesis.get("hypothesis_id") or ""),
            "key": str(hypothesis.get("key") or ""),
            "title": str(hypothesis.get("title") or ""),
            "status": str(hypothesis.get("status") or "draft"),
            "ready_for_report": bool(hypothesis.get("ready_for_report")),
            "evidence_cluster_ref_count": len(cluster_refs),
        }
        hypothesis_entries.append(
            {
                **entry_payload,
                "entry_hash": stable_analysis_sha256(entry_payload),
                "evidence_cluster_refs": cluster_refs,
                "source_viewer_locator": {
                    "viewer": "search-workbook-hypothesis-review",
                    "hypothesis_id": entry_payload["hypothesis_id"],
                    "open_requires_source_verification": True,
                },
                "required_report_actions": list(hypothesis.get("tasks") or [])[:8],
                "validation_status": "draft-hypothesis-validation-required",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "search-workbook-citation-manifest-v1",
        "item_number": 50,
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-hypothesis-evidence-citations",
        "hypothesis_citation_count": len(hypothesis_entries),
        "hypothesis_citation_cap": hypothesis_limit,
        "hypothesis_citations_truncated": len(hypotheses) > hypothesis_limit,
        "evidence_cluster_ref_count": evidence_cluster_ref_count,
        "hypothesis_entries": hypothesis_entries,
        "editable_workbook_supported": False,
        "persistent_workbook_supported": False,
        "version_history_supported": False,
        "report_section_export_supported": False,
        "passed_validation_check_ids": [
            "search-workbook-citation-manifest-emitted",
            "hypothesis-source-viewer-locators-built",
            "hypothesis-evidence-cluster-refs-built",
        ],
        "failed_validation_check_ids": [
            "editable-persistent-workbook",
            "evidence-attachment-workflow",
            "workbook-version-history",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[50],
        ],
        "commercial_blockers": [
            "editable-persistent-workbook",
            "evidence-attachment-workflow",
            "workbook-version-history",
            ANALYSIS_TRUSTED_DIFF_BLOCKERS[50],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_analysis_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_workbook_report_grade_validation_plan(
    *,
    hypotheses: Sequence[Mapping[str, object]],
    workbook_review_profile: Mapping[str, object],
    workbook_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    review_profile_hash = stable_analysis_sha256(workbook_review_profile)
    citation_manifest_hash = str(workbook_citation_manifest.get("manifest_sha256") or "")
    hypothesis_citation_count = int(workbook_citation_manifest.get("hypothesis_citation_count") or 0)
    evidence_cluster_ref_count = int(workbook_citation_manifest.get("evidence_cluster_ref_count") or 0)
    review_queue_count = int(workbook_review_profile.get("review_queue_count") or 0)
    review_question_count = int(workbook_review_profile.get("review_question_count") or 0)
    evidence_attachment_count = int(workbook_review_profile.get("evidence_attachment_count") or 0)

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
            "search-workbook-draft-hypotheses-generated",
            ready=bool(hypotheses),
            evidence=f"hypothesis_count={len(hypotheses)}",
            blocker_id="search-workbook-draft-hypotheses-required",
            operator_action="Run search analysis so draft hypotheses are generated from search pivots.",
        ),
        slot(
            "search-workbook-review-profile-emitted",
            ready=workbook_review_profile.get("profile_version") == "hypothesis-workbook-review-v1",
            evidence=f"workbook_review_profile_sha256={review_profile_hash}",
            blocker_id="search-workbook-review-profile-required",
            operator_action="Regenerate analysis so review queue and required actions are available.",
        ),
        slot(
            "search-workbook-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"workbook_citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="search-workbook-citation-manifest-required",
            operator_action="Generate the workbook citation manifest before using workbook output in a report.",
        ),
        slot(
            "search-workbook-hypothesis-source-viewer-locators",
            ready=hypothesis_citation_count > 0,
            evidence=f"hypothesis_citation_count={hypothesis_citation_count}",
            blocker_id="search-workbook-hypothesis-source-viewer-locators-required",
            operator_action="Attach source viewer locators for workbook hypothesis review.",
        ),
        slot(
            "search-workbook-evidence-cluster-refs",
            ready=evidence_cluster_ref_count > 0,
            evidence=f"evidence_cluster_ref_count={evidence_cluster_ref_count}",
            blocker_id="search-workbook-evidence-cluster-refs-required",
            operator_action="Attach evidence cluster references to draft hypotheses.",
        ),
        slot(
            "search-workbook-review-queue-and-questions",
            ready=review_queue_count > 0 and review_question_count > 0,
            evidence=(
                f"review_queue_count={review_queue_count} review_question_count={review_question_count} "
                f"evidence_attachment_count={evidence_attachment_count}"
            ),
            blocker_id="search-workbook-review-queue-required",
            operator_action="Emit review queue, analyst questions, and evidence counts for each hypothesis.",
        ),
        slot(
            "search-workbook-editable-persistent-workbook",
            ready=False,
            evidence="editable_workbook_supported=false persistent_workbook_supported=false",
            blocker_id="editable-persistent-workbook-required",
            operator_action="Persist analyst edits, status, notes, and workbook state in the Case DB.",
        ),
        slot(
            "search-workbook-source-row-evidence-attachment",
            ready=False,
            evidence="source_row_evidence_attachment_workflow=false",
            blocker_id="source-row-evidence-attachment-workflow-required",
            operator_action="Attach verified source-row citations instead of cluster references before report export.",
        ),
        slot(
            "search-workbook-reviewer-assignment-workflow",
            ready=False,
            evidence="reviewer_assignment_workflow=false",
            blocker_id="reviewer-assignment-workflow-required",
            operator_action="Persist reviewer assignments, decision state, and conflict-aware handoffs.",
        ),
        slot(
            "search-workbook-report-section-export",
            ready=False,
            evidence="report_section_export_supported=false",
            blocker_id="report-section-export-required",
            operator_action="Export reviewed workbook sections with source citations and limitation wording.",
        ),
        slot(
            "search-workbook-version-history",
            ready=False,
            evidence="version_history_supported=false",
            blocker_id="workbook-version-history-required",
            operator_action="Record version history and immutable reviewer decision changes.",
        ),
        slot(
            "search-workbook-trusted-rubric-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=ANALYSIS_TRUSTED_DIFF_BLOCKERS[50],
            operator_action="Attach a passing trusted workbook rubric diff before report use.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan: dict[str, object] = {
        "profile_version": WORKBOOK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 50,
        "gap_id": "#50",
        "batch_id": "commercial-uplift-046-050",
        "selected_track": "bounded-draft-hypothesis-workbook-report-validation",
        "hypothesis_count": len(hypotheses),
        "review_queue_count": review_queue_count,
        "review_question_count": review_question_count,
        "evidence_attachment_count": evidence_attachment_count,
        "hypothesis_citation_count": hypothesis_citation_count,
        "evidence_cluster_ref_count": evidence_cluster_ref_count,
        "workbook_review_profile_sha256": review_profile_hash,
        "workbook_citation_manifest_sha256": citation_manifest_hash,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(WORKBOOK_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage search <case> --query <keyword> --json",
            "rapidtriage cross-tool-validate --rapid-output search-results.json --reference-output <workbook-rubric-known-answer> --backlog-item 50 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 50 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-draft-hypothesis-review-workbook",
            "forbidden_claim": "analyst-reviewed finding or final report section",
            "required_disclaimer": (
                "Workbook hypotheses are draft review aids and require editable Case DB persistence, verified "
                "source-row evidence attachments, reviewer assignment state, report-section export, version "
                "history, and trusted rubric validation before report-grade finding claims."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_analysis_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan


def add_hypothesis(
    rows: list[dict[str, object]],
    *,
    key: str,
    condition: bool,
    title: str,
    rationale: str,
    evidence_cluster_ids: Sequence[str],
) -> None:
    if not condition:
        return
    rows.append(
        {
            "hypothesis_id": stable_id("hypothesis", key),
            "key": key,
            "title": title,
            "status": "draft",
            "rationale": rationale,
            "evidence_cluster_ids": list(evidence_cluster_ids)[:8],
            "tasks": [
                "Open representative source rows.",
                "Verify source hashes and parser warnings.",
                "Bookmark relevant rows with notes.",
                "Decide whether to include in the report.",
            ],
            "commercial_gap_ids": ["#50"],
            "ready_for_report": False,
        }
    )


def keyword_seen(keywords: Sequence[str], needles: set[str]) -> bool:
    return any(str(keyword).strip().lower() in needles for keyword in keywords)


def cluster_ids_for(clusters: Sequence[Mapping[str, object]], keys: set[str]) -> list[str]:
    rows = []
    for cluster in clusters:
        marker = f"{cluster.get('family')}:{cluster.get('value')}"
        if marker in keys:
            rows.append(str(cluster.get("cluster_id")))
    return rows
