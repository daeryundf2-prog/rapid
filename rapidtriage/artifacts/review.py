from __future__ import annotations

from collections.abc import Mapping, Sequence


def build_forensic_review(
    *,
    gap_id: str,
    artifact_goal: str,
    primary_evidence: Sequence[str],
    validation_required: bool,
    report_grade_assessment: Mapping[str, object],
    commercial_grade_ready: bool,
    caveats: Sequence[str],
) -> dict[str, object]:
    """The compact review summary of a KakaoTalk row."""
    blockers = report_grade_assessment.get("blockers") or []
    return {
        "gap_id": gap_id,
        "artifact_goal": artifact_goal,
        "review_status": "commercial-ready" if commercial_grade_ready else "triage-review",
        "report_grade_ready": bool(report_grade_assessment.get("report_grade_ready")),
        "validation_required": validation_required,
        "primary_evidence": [str(item) for item in primary_evidence if str(item)],
        "blockers": sorted({str(item) for item in blockers if str(item)}),
        "caveats": [str(item) for item in caveats if str(item)],
        "next_validation_step": str(report_grade_assessment.get("next_validation_step") or ""),
    }
