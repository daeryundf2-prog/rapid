"""Adapter protocol and the evidence identification result."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Protocol

from ..e01 import (
    image_commercial_uplift_evidence,
    image_core_accuracy_gates,
    image_workflow_analyst_review_profile,
)


class EvidenceAdapter(Protocol):
    name: str
    supported_suffixes: tuple[str, ...]

    def identify(self, source: Path) -> EvidenceAdapterResult:
        ...


@dataclass(frozen=True)
class EvidenceAdapterResult:
    adapter: str
    source_path: str
    detected_format: str
    supported: bool
    can_mount: bool
    can_extract: bool
    required_tools: list[str]
    missing_tools: list[str]
    message: str
    support_level: str
    scan_strategy: str
    next_actions: list[str]
    warnings: list[str]
    external_validation_required: bool = True
    source_integrity: dict[str, object] | None = None
    tool_preflight: list[dict[str, object]] | None = None
    preflight_summary: dict[str, object] | None = None
    commercial_grade_ready: bool = False
    commercial_gap_ids: list[str] | None = None
    report_grade_assessment: dict[str, object] | None = None
    forensic_review: dict[str, object] | None = None
    native_capabilities: dict[str, object] | None = None
    limitations: list[str] | None = None
    fallback_guidance: list[str] | None = None
    safety_notes: list[str] | None = None
    core_accuracy_gates: list[dict[str, object]] | None = None
    commercial_uplift_evidence: dict[str, object] | None = None
    failure_guidance: dict[str, object] | None = None
    segment_set_profile: dict[str, object] | None = None
    split_set_profile: dict[str, object] | None = None
    virtual_disk_chain_profile: dict[str, object] | None = None
    container_export_profile: dict[str, object] | None = None
    verified_export_manifest_profile: dict[str, object] | None = None
    forensic_container_workflow_manifest: dict[str, object] | None = None
    forensic_container_validation_plan: dict[str, object] | None = None
    ingest_workflow: dict[str, object] | None = None
    image_analyst_review_profile: dict[str, object] | None = None
    e01_intake_profile: dict[str, object] | None = None
    e01_validation_plan: dict[str, object] | None = None
    raw_split_validation_plan: dict[str, object] | None = None
    virtual_disk_validation_plan: dict[str, object] | None = None
    recovery_unlock_profile: dict[str, object] | None = None
    image_stress_workflow_profile: dict[str, object] | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def evidence_forensic_review(
    *,
    gap_id: str,
    artifact_goal: str,
    primary_evidence: list[str],
    report_grade_assessment: dict[str, object],
    caveats: list[str],
) -> dict[str, object]:
    blockers = report_grade_assessment.get("blockers")
    return {
        "gap_id": gap_id,
        "artifact_goal": artifact_goal,
        "review_status": "triage-review",
        "report_grade_ready": bool(report_grade_assessment.get("ready_for_court_report")),
        "validation_required": True,
        "primary_evidence": [item for item in primary_evidence if item],
        "blockers": list(blockers) if isinstance(blockers, list) else [],
        "caveats": caveats,
    }


def image_review_records(number: int, details: dict[str, object]) -> dict[str, object]:
    """The ``EvidenceAdapterResult`` fields every image adapter derives from the same ``details``."""
    return {
        "core_accuracy_gates": image_core_accuracy_gates(number, details),
        "commercial_uplift_evidence": image_commercial_uplift_evidence(number, details),
        "image_analyst_review_profile": image_workflow_analyst_review_profile(number, details),
    }
