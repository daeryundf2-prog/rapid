"""Warning display profiles shown next to each report item."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..helpers import stable_payload_sha256


def attach_report_warning_display_profile(item: Mapping[str, object]) -> dict[str, object]:
    enriched = dict(item)
    enriched["warning_display_profile"] = build_report_warning_display_profile(enriched)
    return enriched


def build_report_warning_display_profile(item: Mapping[str, object]) -> dict[str, object]:
    validation = item.get("validation_assessment") if isinstance(item.get("validation_assessment"), Mapping) else {}
    legal = item.get("legal_limitations_assessment") if isinstance(item.get("legal_limitations_assessment"), Mapping) else {}
    citation = item.get("report_citation_profile") if isinstance(item.get("report_citation_profile"), Mapping) else {}
    review = item.get("review") if isinstance(item.get("review"), Mapping) else {}
    validation_warnings = [str(warning) for warning in validation.get("warnings", []) if str(warning)]
    legal_blockers = [str(blocker) for blocker in legal.get("blockers", []) if str(blocker)]
    citation_blockers = [str(blocker) for blocker in citation.get("blockers", []) if str(blocker)]
    state_badges = ["triage-only"]
    if validation_warnings or legal_blockers or citation_blockers:
        state_badges.append("validation-required")
    if any("trusted-" in blocker or "external-" in blocker for blocker in [*legal_blockers, *citation_blockers]):
        state_badges.append("external-evidence-needed")
    if str(review.get("verification_status") or "") == "verified":
        state_badges.append("review-grade")
    if bool(review.get("include_in_report")) and citation.get("ready_for_report_export"):
        state_badges.append("report-grade-candidate")
    primary_state = "report-grade-candidate" if "report-grade-candidate" in state_badges else state_badges[-1]
    display_actions = []
    if "validation-required" in state_badges:
        display_actions.append("show validation warnings before report inclusion")
    if "external-evidence-needed" in state_badges:
        display_actions.append("attach trusted diff, signature, or independent review evidence")
    if "review-grade" not in state_badges:
        display_actions.append("open source viewer and set verification status")
    profile_core = {
        "profile_version": "report-warning-display-profile-v1",
        "item_number": 24,
        "gap_id": "#24",
        "primary_state": primary_state,
        "state_badges": sorted(set(state_badges)),
        "validation_warning_count": len(validation_warnings),
        "legal_blocker_count": len(legal_blockers),
        "citation_blocker_count": len(citation_blockers),
        "warning_details": validation.get("warning_details") if isinstance(validation.get("warning_details"), list) else [],
        "legal_limitation_details": legal.get("limitation_details") if isinstance(legal.get("limitation_details"), list) else [],
        "display_actions": display_actions,
        "gui_contract": {
            "badge_visible_in_table": True,
            "detail_panel_collapsible": True,
            "report_button_warns_before_export": True,
            "external_evidence_badge_required": "external-evidence-needed" in state_badges,
        },
        "ready_for_court_report": False,
    }
    return {**profile_core, "profile_hash": stable_payload_sha256(profile_core)}


def build_report_warning_display_summary(items: Sequence[Mapping[str, object]]) -> dict[str, object]:
    profiles = [
        item.get("warning_display_profile")
        for item in items
        if isinstance(item.get("warning_display_profile"), Mapping)
    ]
    state_counts: dict[str, int] = {}
    badge_counts: dict[str, int] = {}
    for profile in profiles:
        primary = str(profile.get("primary_state") or "triage-only")
        state_counts[primary] = state_counts.get(primary, 0) + 1
        for badge in profile.get("state_badges", []):
            key = str(badge)
            badge_counts[key] = badge_counts.get(key, 0) + 1
    return {
        "profile_version": "report-warning-display-summary-v1",
        "item_number": 24,
        "gap_id": "#24",
        "profile_count": len(profiles),
        "state_counts": dict(sorted(state_counts.items())),
        "badge_counts": dict(sorted(badge_counts.items())),
        "validation_required_count": badge_counts.get("validation-required", 0),
        "external_evidence_needed_count": badge_counts.get("external-evidence-needed", 0),
        "report_grade_candidate_count": badge_counts.get("report-grade-candidate", 0),
        "commercial_claim_allowed": False,
    }
