"""The commercial-readiness report and its output files."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from pathlib import Path

from ..docs import write_result
from .blockers import (
    build_blocker_execution_package,
    build_blocker_separation_profile,
    build_commercial_blocker_matrix,
    build_platform_uplift_actionability,
)
from .claim_discipline import (
    build_claim_discipline_manifest,
    build_claim_discipline_profile,
)
from .constants import (
    ACQUISITION_QUALITY_PROGRESS_END,
    ACQUISITION_QUALITY_PROGRESS_START,
    COMMERCIAL_READINESS_JSON_NAME,
    COMMERCIAL_READINESS_MARKDOWN_NAME,
    COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE,
    COMMERCIAL_UPLIFT_DEFAULT_TARGET_COUNT,
    ENTERPRISE_GOVERNANCE_PROGRESS_END,
    ENTERPRISE_GOVERNANCE_PROGRESS_START,
    FINAL_DELIVERY_PROGRESS_END,
    FINAL_DELIVERY_PROGRESS_START,
    FORENSIC_INTEGRITY_PROGRESS_END,
    FORENSIC_INTEGRITY_PROGRESS_START,
    FUNCTIONAL_DEFENSIBILITY_PROGRESS_END,
    FUNCTIONAL_DEFENSIBILITY_PROGRESS_START,
    MATURITY_GATE_DEFINITIONS,
    OPERATIONS_CONTINUITY_PROGRESS_END,
    OPERATIONS_CONTINUITY_PROGRESS_START,
    RELEASE_OPERATIONS_PROGRESS_END,
    RELEASE_OPERATIONS_PROGRESS_START,
    REPO_ROOT,
    REPORT_QUALITY_PROGRESS_END,
    REPORT_QUALITY_PROGRESS_START,
    REVIEW_SCALE_PROGRESS_END,
    REVIEW_SCALE_PROGRESS_START,
    VALIDATION_SPINE_PROGRESS_END,
    VALIDATION_SPINE_PROGRESS_START,
    CommercialReadinessError,
)
from .mac_first import build_mac_first_evidence_summary
from .markdown import render_commercial_readiness_markdown
from .maturity import (
    build_maturity_gate_summary,
    build_priority_work_plan,
    calculate_readiness_score,
    parse_backlog,
)
from .progress import (
    build_acquisition_quality_progress,
    build_enterprise_governance_progress,
    build_final_delivery_progress,
    build_forensic_integrity_progress,
    build_functional_defensibility_progress,
    build_operations_continuity_progress,
    build_release_operations_progress,
    build_report_quality_progress,
    build_review_scale_resilience_progress,
    build_validation_spine_progress,
)
from .uplift import build_commercial_uplift_plan
from .validation_evidence import (
    attach_validation_evidence,
    load_validation_evidence_packages,
    resolve_validation_package_paths,
)


def default_backlog_path() -> Path:
    return REPO_ROOT / "docs" / "rapidtriage-commercial-parity-backlog.md"


def build_commercial_readiness_report(
    *,
    backlog_path: Path | None = None,
    output_dir: Path | None = None,
    validation_package_path: Path | None = None,
    validation_package_paths: Iterable[Path] | None = None,
    mac_first_evidence_paths: Iterable[Path] | None = None,
    uplift_targets: int = COMMERCIAL_UPLIFT_DEFAULT_TARGET_COUNT,
    uplift_batch_size: int = COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE,
) -> dict[str, object]:
    backlog_path = (backlog_path or default_backlog_path()).expanduser().resolve()
    if not backlog_path.is_file():
        raise CommercialReadinessError(f"commercial parity backlog not found: {backlog_path}")

    items = parse_backlog(backlog_path)
    if not items:
        raise CommercialReadinessError(f"no numbered backlog items found in: {backlog_path}")

    resolved_validation_package_paths = resolve_validation_package_paths(
        validation_package_path=validation_package_path,
        validation_package_paths=validation_package_paths,
    )
    validation_evidence_summary = attach_validation_evidence(
        items,
        load_validation_evidence_packages(resolved_validation_package_paths),
    )
    validation_evidence_summary["validation_package_count"] = len(resolved_validation_package_paths)
    validation_evidence_summary["validation_package_paths"] = [
        str(path) for path in resolved_validation_package_paths
    ]
    mac_first_evidence_summary = build_mac_first_evidence_summary(mac_first_evidence_paths)
    non_commercial = [item for item in items if not item["commercial_grade_ready"]]
    status_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for item in items:
        status = str(item["status"])
        severity = str(item["severity"])
        category = str(item["category"])
        status_counts[status] = status_counts.get(status, 0) + 1
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        category_counts[category] = category_counts.get(category, 0) + 1

    commercial_claim_allowed = not non_commercial
    readiness_score = calculate_readiness_score(items)
    maturity_gate_summary = build_maturity_gate_summary(items)
    commercial_blocker_matrix = build_commercial_blocker_matrix(items)
    blocker_separation_profile = build_blocker_separation_profile(commercial_blocker_matrix)
    blocker_execution_package = build_blocker_execution_package(
        commercial_blocker_matrix,
        blocker_separation_profile,
        validation_evidence_summary=validation_evidence_summary,
        mac_first_evidence_summary=mac_first_evidence_summary,
        batch_size=uplift_batch_size,
    )
    platform_uplift_actionability = build_platform_uplift_actionability(
        items,
        readiness_score=readiness_score,
        commercial_claim_allowed=commercial_claim_allowed,
    )
    commercial_uplift_plan = build_commercial_uplift_plan(
        items,
        readiness_score=readiness_score,
        target_count=uplift_targets,
        batch_size=uplift_batch_size,
    )
    functional_defensibility_progress = build_functional_defensibility_progress(
        items,
        start=FUNCTIONAL_DEFENSIBILITY_PROGRESS_START,
        end=FUNCTIONAL_DEFENSIBILITY_PROGRESS_END,
        batch_size=uplift_batch_size,
    )
    review_scale_resilience_progress = build_review_scale_resilience_progress(
        items,
        start=REVIEW_SCALE_PROGRESS_START,
        end=REVIEW_SCALE_PROGRESS_END,
    )
    validation_spine_progress = build_validation_spine_progress(
        items,
        start=VALIDATION_SPINE_PROGRESS_START,
        end=VALIDATION_SPINE_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    forensic_integrity_progress = build_forensic_integrity_progress(
        items,
        start=FORENSIC_INTEGRITY_PROGRESS_START,
        end=FORENSIC_INTEGRITY_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    report_quality_progress = build_report_quality_progress(
        items,
        start=REPORT_QUALITY_PROGRESS_START,
        end=REPORT_QUALITY_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    acquisition_quality_progress = build_acquisition_quality_progress(
        items,
        start=ACQUISITION_QUALITY_PROGRESS_START,
        end=ACQUISITION_QUALITY_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    release_operations_progress = build_release_operations_progress(
        items,
        start=RELEASE_OPERATIONS_PROGRESS_START,
        end=RELEASE_OPERATIONS_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    enterprise_governance_progress = build_enterprise_governance_progress(
        items,
        start=ENTERPRISE_GOVERNANCE_PROGRESS_START,
        end=ENTERPRISE_GOVERNANCE_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    operations_continuity_progress = build_operations_continuity_progress(
        items,
        start=OPERATIONS_CONTINUITY_PROGRESS_START,
        end=OPERATIONS_CONTINUITY_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    final_delivery_progress = build_final_delivery_progress(
        items,
        start=FINAL_DELIVERY_PROGRESS_START,
        end=FINAL_DELIVERY_PROGRESS_END,
        validation_evidence_summary=validation_evidence_summary,
    )
    claim_discipline_manifest = build_claim_discipline_manifest(
        commercial_claim_allowed=commercial_claim_allowed,
        non_commercial_count=len(non_commercial),
        readiness_score=readiness_score,
        validation_evidence_summary=validation_evidence_summary,
    )
    payload: dict[str, object] = {
        "command": "commercial-readiness",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "backlog_path": str(backlog_path),
        "status": "commercial-ready" if commercial_claim_allowed else "commercial-gaps-present",
        "commercial_claim_allowed": commercial_claim_allowed,
        "claim_discipline_profile": build_claim_discipline_profile(
            commercial_claim_allowed=commercial_claim_allowed,
            non_commercial_count=len(non_commercial),
            readiness_score=readiness_score,
            validation_evidence_summary=validation_evidence_summary,
            claim_discipline_manifest=claim_discipline_manifest,
        ),
        "claim_discipline_manifest": claim_discipline_manifest,
        "claim_discipline_manifest_hash": claim_discipline_manifest["manifest_hash"],
        "release_claim": (
            "commercial forensic suite parity may be claimed"
            if commercial_claim_allowed
            else "do not claim AXIOM/WISDOM-class commercial parity; disclose triage/validation limits"
        ),
        "readiness_score": readiness_score,
        "item_count": len(items),
        "commercial_ready_count": len(items) - len(non_commercial),
        "non_commercial_count": len(non_commercial),
        "status_counts": status_counts,
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "maturity_gate_definitions": dict(MATURITY_GATE_DEFINITIONS),
        "maturity_gate_summary": maturity_gate_summary,
        "commercial_blocker_matrix": commercial_blocker_matrix,
        "blocker_separation_profile": blocker_separation_profile,
        "blocker_execution_package": blocker_execution_package,
        "platform_uplift_actionability": platform_uplift_actionability,
        "commercial_uplift_plan": commercial_uplift_plan,
        "functional_defensibility_progress": functional_defensibility_progress,
        "review_scale_resilience_progress": review_scale_resilience_progress,
        "validation_spine_progress": validation_spine_progress,
        "forensic_integrity_progress": forensic_integrity_progress,
        "report_quality_progress": report_quality_progress,
        "acquisition_quality_progress": acquisition_quality_progress,
        "release_operations_progress": release_operations_progress,
        "enterprise_governance_progress": enterprise_governance_progress,
        "operations_continuity_progress": operations_continuity_progress,
        "final_delivery_progress": final_delivery_progress,
        "validation_evidence_summary": validation_evidence_summary,
        "mac_first_evidence_summary": mac_first_evidence_summary,
        "priority_work_plan": build_priority_work_plan(items),
        "all_items": items,
        "critical_non_commercial_items": [
            item for item in non_commercial if item["severity"] in {"critical", "high"}
        ],
        "non_commercial_items": non_commercial,
        "required_release_evidence": build_required_release_evidence(non_commercial),
        "operator_guidance": build_operator_guidance(non_commercial),
    }

    if output_dir is not None:
        output_dir = output_dir.expanduser().resolve()
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / COMMERCIAL_READINESS_JSON_NAME
        markdown_path = output_dir / COMMERCIAL_READINESS_MARKDOWN_NAME
        write_result(payload, json_path)
        markdown_path.write_text(render_commercial_readiness_markdown(payload), encoding="utf-8")
        payload["outputs"] = {
            "json": str(json_path),
            "markdown": str(markdown_path),
        }
    return payload


def build_required_release_evidence(non_commercial: list[dict[str, object]]) -> list[dict[str, object]]:
    categories = {str(item["category"]) for item in non_commercial}
    evidence: list[dict[str, object]] = []
    if "core-forensics" in categories:
        evidence.append(
            {
                "id": "core-parser-known-answer-corpus",
                "required_for": "EVTX/Registry/SAM/MFT/USN/SRUM/EDB/native Windows artifact claims",
                "evidence": "known-answer corpus, external parser comparison, source hashes, offset-level diffs, reviewer sign-off",
            }
        )
    if "mobile-cloud-apps" in categories:
        evidence.append(
            {
                "id": "mobile-cloud-schema-validation",
                "required_for": "mobile app, cloud export, mailbox, and messenger claims",
                "evidence": "authorized export samples, app/provider schema versions, deleted/encrypted-store limitations, validation matrix",
            }
        )
    if "performance-large-scale" in categories:
        evidence.append(
            {
                "id": "large-case-stress-results",
                "required_for": "1TB-10TB and million-record usability claims",
                "evidence": "hardware profile, run logs, peak memory, p95 latency, failure thresholds, reproducibility notes",
            }
        )
    if "validation-legal" in categories:
        evidence.append(
            {
                "id": "legal-validation-package",
                "required_for": "court/report-grade evidence handling claims",
                "evidence": "NIST-style known-answer results, chain-of-custody records, audit hash chain, independent validation report",
            }
        )
    if "deployment-operations" in categories:
        evidence.append(
            {
                "id": "commercial-release-operations",
                "required_for": "commercial distribution and support claims",
                "evidence": "signed installers, notarization, CI scans, support SLA, staffed escalation, admin deployment proof",
            }
        )
    return evidence


def build_operator_guidance(non_commercial: list[dict[str, object]]) -> list[str]:
    if not non_commercial:
        return ["Commercial parity gates are satisfied for every tracked backlog item."]
    return [
        "Use RapidTriage as a triage/review accelerator, not as a sole AXIOM/WISDOM replacement.",
        "Any item marked non-commercial must keep validation_required/reportability warnings in artifacts and reports.",
        "For testimony-grade conclusions, attach trusted-tool comparison output and known-answer validation evidence.",
        "Do not advertise signed installer, notarized package, multi-user server, or support SLA until external evidence exists.",
    ]
