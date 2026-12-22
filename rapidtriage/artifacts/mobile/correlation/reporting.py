"""Report-grade assessment, forensic review, uplift evidence and reportability decision."""

from __future__ import annotations

from collections.abc import Mapping

from ...review import build_forensic_review
from ..constants import (
    MAX_CHAT_DB_SAMPLE_ROWS,
    MAX_ROWS_PER_SOURCE,
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
    MOBILE_CORRELATION_TRUSTED_TOOLS,
)


def mobile_correlation_report_grade_assessment() -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#43", "#44", "#45"],
        "ready_for_court_report": False,
        "blockers": [
            "media-message-links-are-candidate-matches-not-app-native-attachment-resolution",
            "contact-call-sms-view-is-export-scoped-not-device-wide-entity-resolution",
            "app-schema-version-registry-needs-known-answer-validation",
            *MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS.values(),
        ],
        "recommended_validation": [
            "Validate message/media links against app-native databases and attachment tables for each supported service.",
            "Validate contact/call/SMS identity resolution with known-answer mobile images before report-grade conclusions.",
        ],
    }


def mobile_correlation_forensic_review(
    *,
    message_count: int,
    media_count: int,
    contact_count: int,
    call_count: int,
    services: list[str],
    message_media_link_count: int,
    unified_actor_count: int,
    schema_version_count: int,
) -> dict[str, object]:
    report_grade = mobile_correlation_report_grade_assessment()
    return build_forensic_review(
        gap_id="#43",
        artifact_goal="Mobile message-media-contact-call correlation, unified actor view, and app schema version tracking",
        primary_evidence=[
            f"messages={message_count}",
            f"media={media_count}",
            f"contacts={contact_count}",
            f"calls={call_count}",
            f"services={','.join(services[:8])}",
            f"message_media_links={message_media_link_count}",
            f"unified_actors={unified_actor_count}",
            f"schema_versions={schema_version_count}",
        ],
        validation_required=True,
        report_grade_assessment=report_grade,
        blockers=report_grade["blockers"],
        caveats=[
            "Correlation is export-scoped and candidate-level, not a complete device-wide timeline.",
            "Known-answer validation is required for attachment resolution, contact identity merging, and schema-version semantics.",
        ],
    )


def mobile_correlation_commercial_uplift_evidence(
    *,
    message_count: int,
    media_count: int,
    contact_count: int,
    call_count: int,
    services: list[str],
    participant_count: int,
    message_media_link_count: int,
    unified_actor_count: int,
    schema_version_count: int,
    validation_checks: Mapping[str, object],
    timeline_profile: Mapping[str, object] | None = None,
    citation_manifest: Mapping[str, object] | None = None,
    timeline_validation_plan: Mapping[str, object] | None = None,
    actor_review_profile: Mapping[str, object] | None = None,
    actor_citation_manifest: Mapping[str, object] | None = None,
    actor_validation_plan: Mapping[str, object] | None = None,
    schema_compatibility_profile: Mapping[str, object] | None = None,
    schema_version_manifest: Mapping[str, object] | None = None,
    schema_validation_plan: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    report_grade = mobile_correlation_report_grade_assessment()
    timeline_profile = timeline_profile or {}
    citation_manifest = citation_manifest or {}
    timeline_validation_plan = timeline_validation_plan or {}
    actor_review_profile = actor_review_profile or {}
    actor_citation_manifest = actor_citation_manifest or {}
    actor_validation_plan = actor_validation_plan or {}
    schema_compatibility_profile = schema_compatibility_profile or {}
    schema_version_manifest = schema_version_manifest or {}
    schema_validation_plan = schema_validation_plan or {}
    trusted_diff = trusted_diff or {}
    passed_validation_check_ids = [
        str(check_id)
        for check_id, passed in validation_checks.items()
        if passed and not str(check_id).endswith("_known_answer_validated")
    ]
    failed_validation_check_ids = [
        str(check_id)
        for check_id, passed in validation_checks.items()
        if not passed and str(check_id).endswith("_known_answer_validated")
    ]
    if not validation_checks.get("correlation_validated_against_known_answer"):
        failed_validation_check_ids.append("correlation_validated_against_known_answer")
    if timeline_validation_plan:
        passed_validation_check_ids.append("mobile_timeline_report_grade_validation_plan_present")
        if int(timeline_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_validation_check_ids.append("mobile_timeline_report_grade_ready_slots")
    if actor_validation_plan:
        passed_validation_check_ids.append("mobile_actor_report_grade_validation_plan_present")
        if int(actor_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_validation_check_ids.append("mobile_actor_report_grade_ready_slots")
    if schema_validation_plan:
        passed_validation_check_ids.append("mobile_schema_report_grade_validation_plan_present")
        if int(schema_validation_plan.get("ready_slot_count") or 0) >= 6:
            passed_validation_check_ids.append("mobile_schema_report_grade_ready_slots")
    return {
        "batch_id": "commercial-uplift-041-045",
        "item_numbers": [43, 44, 45],
        "implementation_track": "mobile-correlation-schema-gate",
        "reportability_decision": mobile_correlation_reportability_decision(
            validation_checks=validation_checks,
            failed_validation_check_ids=sorted(set(failed_validation_check_ids)),
            report_grade=report_grade,
            message_count=message_count,
            media_count=media_count,
            unified_actor_count=unified_actor_count,
            schema_version_count=schema_version_count,
            trusted_diff=trusted_diff,
            timeline_validation_plan=timeline_validation_plan,
            actor_validation_plan=actor_validation_plan,
            schema_validation_plan=schema_validation_plan,
        ),
        "source_refs": [
            f"service:{service}" for service in services[:20]
        ] + [
            f"mobile_correlation_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}"
        ] + [
            "mobile_timeline_report_grade_validation_plan_sha256:"
            f"{timeline_validation_plan.get('validation_plan_sha256', '')}"
        ] + [
            f"mobile_actor_citation_manifest_sha256:{actor_citation_manifest.get('manifest_sha256', '')}"
        ] + [
            f"mobile_actor_report_grade_validation_plan_sha256:{actor_validation_plan.get('validation_plan_sha256', '')}"
        ] + [
            f"mobile_schema_version_manifest_sha256:{schema_version_manifest.get('manifest_sha256', '')}"
        ] + [
            "mobile_schema_report_grade_validation_plan_sha256:"
            f"{schema_validation_plan.get('validation_plan_sha256', '')}"
        ],
        "passed_validation_check_ids": sorted(set(passed_validation_check_ids)),
        "failed_validation_check_ids": sorted(set(failed_validation_check_ids)),
        "trusted_diff": dict(trusted_diff) if trusted_diff else {
            "status": "missing",
            "blocker_ids": [MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[number] for number in (43, 44, 45)],
            "required_tools": sorted(MOBILE_CORRELATION_TRUSTED_TOOLS),
        },
        "commercial_blockers": list(report_grade["blockers"]),
        "large_data_controls": {
            "max_rows_per_source": MAX_ROWS_PER_SOURCE,
            "max_chat_db_sample_rows": MAX_CHAT_DB_SAMPLE_ROWS,
            "message_count": message_count,
            "media_count": media_count,
            "contact_count": contact_count,
            "call_count": call_count,
            "participant_count": participant_count,
            "message_media_link_count": message_media_link_count,
            "unified_actor_count": unified_actor_count,
            "schema_version_count": schema_version_count,
            "timeline_event_count": int(timeline_profile.get("event_count") or 0),
            "timeline_event_truncated": bool(timeline_profile.get("event_truncated")),
            "timeline_profile_present": bool(timeline_profile),
            "citation_manifest_present": bool(citation_manifest),
            "citation_manifest_hash": str(citation_manifest.get("manifest_sha256") or ""),
            "timeline_report_grade_validation_plan_present": bool(timeline_validation_plan),
            "timeline_report_grade_validation_plan_hash": str(
                timeline_validation_plan.get("validation_plan_sha256") or ""
            ),
            "timeline_report_grade_ready_slot_count": int(
                timeline_validation_plan.get("ready_slot_count") or 0
            ),
            "timeline_report_grade_blocking_slot_count": int(
                timeline_validation_plan.get("blocking_slot_count") or 0
            ),
            "timeline_event_citation_count": int(citation_manifest.get("timeline_event_citation_count") or 0),
            "message_media_link_citation_count": int(
                citation_manifest.get("message_media_link_citation_count") or 0
            ),
            "timeline_missing_timestamp_count": int(timeline_profile.get("missing_timestamp_count") or 0),
            "unresolved_media_link_count": int(timeline_profile.get("unresolved_media_link_count") or 0),
            "actor_review_profile_present": bool(actor_review_profile),
            "actor_citation_manifest_present": bool(actor_citation_manifest),
            "actor_citation_manifest_hash": str(actor_citation_manifest.get("manifest_sha256") or ""),
            "actor_report_grade_validation_plan_present": bool(actor_validation_plan),
            "actor_report_grade_validation_plan_hash": str(actor_validation_plan.get("validation_plan_sha256") or ""),
            "actor_report_grade_ready_slot_count": int(actor_validation_plan.get("ready_slot_count") or 0),
            "actor_report_grade_blocking_slot_count": int(actor_validation_plan.get("blocking_slot_count") or 0),
            "actor_citation_entry_count": int(actor_citation_manifest.get("actor_entry_count") or 0),
            "raw_actor_values_serialized": bool(actor_citation_manifest.get("raw_actor_values_serialized")),
            "actor_review_queue_count": int(actor_review_profile.get("review_queue_count") or 0),
            "multi_identifier_actor_count": int(actor_review_profile.get("multi_identifier_actor_count") or 0),
            "device_wide_identity_resolution_ready": False,
            "schema_compatibility_profile_present": bool(schema_compatibility_profile),
            "schema_compatibility_entry_count": int(schema_compatibility_profile.get("entry_count") or 0),
            "schema_unvalidated_entry_count": int(schema_compatibility_profile.get("unvalidated_entry_count") or 0),
            "schema_release_gate_blocked": bool(schema_compatibility_profile.get("commercial_release_blocked")),
            "schema_version_manifest_present": bool(schema_version_manifest),
            "schema_version_manifest_hash": str(schema_version_manifest.get("manifest_sha256") or ""),
            "schema_version_manifest_entry_count": int(schema_version_manifest.get("schema_entry_count") or 0),
            "schema_version_manifest_release_gate_blocked": bool(schema_version_manifest.get("release_gate_blocked")),
            "schema_report_grade_validation_plan_present": bool(schema_validation_plan),
            "schema_report_grade_validation_plan_hash": str(
                schema_validation_plan.get("validation_plan_sha256") or ""
            ),
            "schema_report_grade_ready_slot_count": int(schema_validation_plan.get("ready_slot_count") or 0),
            "schema_report_grade_blocking_slot_count": int(schema_validation_plan.get("blocking_slot_count") or 0),
            "device_wide_timeline_ready": False,
            "known_answer_correlation_required": True,
        },
        "reporting_status": "candidate-correlation-validation-required",
    }


def mobile_correlation_reportability_decision(
    *,
    validation_checks: Mapping[str, object],
    failed_validation_check_ids: list[str],
    report_grade: Mapping[str, object],
    message_count: int,
    media_count: int,
    unified_actor_count: int,
    schema_version_count: int,
    trusted_diff: Mapping[str, object] | None = None,
    timeline_validation_plan: Mapping[str, object] | None = None,
    actor_validation_plan: Mapping[str, object] | None = None,
    schema_validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in report_grade["blockers"] if str(item)}
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    if not validation_checks.get("device_wide_timeline_validated"):
        blockers.add("device-wide-timeline-not-validated")
    if not validation_checks.get("schema_version_registry_known_answer_validated"):
        blockers.add("schema-version-registry-known-answer-not-attached")
    trusted_diff = trusted_diff or {}
    timeline_validation_plan = timeline_validation_plan or {}
    actor_validation_plan = actor_validation_plan or {}
    schema_validation_plan = schema_validation_plan or {}
    if trusted_diff.get("status") != "pass":
        blockers.update(MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS.values())
    return {
        "profile_version": "mobile-correlation-reportability-decision-v1",
        "commercial_gap_ids": ["#43", "#44", "#45"],
        "decision": "do-not-report-mobile-correlation-as-device-wide-or-identity-complete",
        "allowed_use": "mobile-correlation-and-schema-triage-pivot",
        "blockers": sorted(blockers),
        "failed_validation_check_ids": list(failed_validation_check_ids),
        "message_count": message_count,
        "media_count": media_count,
        "unified_actor_count": unified_actor_count,
        "schema_version_count": schema_version_count,
        "timeline_report_grade_validation_plan_present": bool(timeline_validation_plan),
        "timeline_report_grade_validation_plan_hash": str(
            timeline_validation_plan.get("validation_plan_sha256") or ""
        ),
        "timeline_report_grade_ready_slot_count": int(timeline_validation_plan.get("ready_slot_count") or 0),
        "timeline_report_grade_blocking_slot_count": int(timeline_validation_plan.get("blocking_slot_count") or 0),
        "actor_report_grade_validation_plan_present": bool(actor_validation_plan),
        "actor_report_grade_validation_plan_hash": str(actor_validation_plan.get("validation_plan_sha256") or ""),
        "actor_report_grade_ready_slot_count": int(actor_validation_plan.get("ready_slot_count") or 0),
        "actor_report_grade_blocking_slot_count": int(actor_validation_plan.get("blocking_slot_count") or 0),
        "schema_report_grade_validation_plan_present": bool(schema_validation_plan),
        "schema_report_grade_validation_plan_hash": str(schema_validation_plan.get("validation_plan_sha256") or ""),
        "schema_report_grade_ready_slot_count": int(schema_validation_plan.get("ready_slot_count") or 0),
        "schema_report_grade_blocking_slot_count": int(schema_validation_plan.get("blocking_slot_count") or 0),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate device-wide timeline joins, timezone assumptions, and attachment recovery",
            "attach analyst-reviewed identity merge/split decisions for contacts/calls/SMS actors",
            "gate each app parser with schema migration fixtures and release-reviewed compatibility matrices",
            "attach passing vendor/native known-answer diffs for mobile correlation, actor view, and schema registry claims",
        ],
    }
