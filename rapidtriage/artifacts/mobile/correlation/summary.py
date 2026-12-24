"""The correlation summary row of one mobile export."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import optional_text
from ..vendor import (
    build_mobile_schema_compatibility_profile,
    build_mobile_schema_report_grade_validation_plan,
    build_mobile_schema_version_manifest,
    build_schema_version_registry,
)
from .actors import (
    build_mobile_actor_citation_manifest,
    build_mobile_actor_report_grade_validation_plan,
    build_mobile_actor_review_profile,
    build_unified_contact_call_sms_view,
)
from .media_timeline import (
    MAX_MESSAGE_MEDIA_LINKS,
    build_message_media_links,
    build_mobile_correlation_citation_manifest,
    build_mobile_timeline_correlation_profile,
    build_mobile_timeline_report_grade_validation_plan,
)
from .reporting import (
    mobile_correlation_commercial_uplift_evidence,
    mobile_correlation_forensic_review,
    mobile_correlation_report_grade_assessment,
)

MAX_UNIFIED_ACTORS = 200


def build_mobile_correlation_summary(rows: list[Mapping[str, object]]) -> dict[str, object]:
    message_rows = [row for row in rows if row.get("artifact_type") == "mobile-message"]
    media_rows = [row for row in rows if row.get("artifact_type") == "mobile-media"]
    contact_rows = [row for row in rows if row.get("artifact_type") == "mobile-contact"]
    call_rows = [row for row in rows if row.get("artifact_type") == "mobile-call"]
    app_rows = [row for row in rows if row.get("artifact_type") == "mobile-app"]
    services = sorted({optional_text(row.get("service")) for row in rows if optional_text(row.get("service"))})
    participants = sorted(
        {
            participant
            for row in message_rows
            for participant in row.get("participants", [])
            if isinstance(participant, str) and participant
        }
    )
    schema_versions = sorted(
        {
            f"{optional_text(row.get('service') or 'unknown')}:{optional_text(row.get('schema_version'))}"
            for row in message_rows
            if optional_text(row.get("schema_version"))
        }
    )
    message_media_links = build_message_media_links(message_rows, media_rows, limit=MAX_MESSAGE_MEDIA_LINKS + 1)
    links_truncated = len(message_media_links) > MAX_MESSAGE_MEDIA_LINKS
    message_media_links = message_media_links[:MAX_MESSAGE_MEDIA_LINKS]
    unified_actor_view = build_unified_contact_call_sms_view(message_rows, contact_rows, call_rows)
    unified_actor_total = len(unified_actor_view)
    unified_actor_view = unified_actor_view[:MAX_UNIFIED_ACTORS]
    schema_version_registry = build_schema_version_registry([*message_rows, *app_rows])
    timeline_profile = build_mobile_timeline_correlation_profile(
        message_rows=message_rows,
        media_rows=media_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
        message_media_links=message_media_links,
        links_truncated=links_truncated,
    )
    correlation_citation_manifest = build_mobile_correlation_citation_manifest(
        message_rows=message_rows,
        media_rows=media_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
        message_media_links=message_media_links,
        timeline_profile=timeline_profile,
    )
    timeline_report_grade_validation_plan = build_mobile_timeline_report_grade_validation_plan(
        message_rows=message_rows,
        media_rows=media_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
        message_media_links=message_media_links,
        timeline_profile=timeline_profile,
        citation_manifest=correlation_citation_manifest,
    )
    actor_review_profile = build_mobile_actor_review_profile(unified_actor_view)
    actor_citation_manifest = build_mobile_actor_citation_manifest(
        actor_rows=unified_actor_view,
        message_rows=message_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
    )
    actor_report_grade_validation_plan = build_mobile_actor_report_grade_validation_plan(
        actor_rows=unified_actor_view,
        message_rows=message_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
        actor_review_profile=actor_review_profile,
        actor_citation_manifest=actor_citation_manifest,
    )
    schema_compatibility_profile = build_mobile_schema_compatibility_profile(schema_version_registry)
    schema_version_manifest = build_mobile_schema_version_manifest(
        registry=schema_version_registry,
        source_rows=[*message_rows, *app_rows],
    )
    schema_report_grade_validation_plan = build_mobile_schema_report_grade_validation_plan(
        registry=schema_version_registry,
        source_rows=[*message_rows, *app_rows],
        schema_compatibility_profile=schema_compatibility_profile,
        schema_version_manifest=schema_version_manifest,
    )
    validation_checks = {
        "message_media_correlation_available": bool(message_rows and media_rows),
        "media_message_links_built": bool(message_media_links),
        "contact_message_correlation_available": bool(contact_rows and message_rows),
        "call_message_correlation_available": bool(call_rows and message_rows),
        "unified_contact_call_sms_view_built": bool(unified_actor_view),
        "actor_review_profile_built": bool(actor_review_profile.get("actor_count")),
        "timeline_correlation_profile_built": bool(timeline_profile.get("event_count")),
        "app_specific_schema_versions_tracked": bool(schema_versions),
        "schema_version_registry_built": bool(schema_version_registry),
        "schema_compatibility_profile_built": bool(schema_compatibility_profile.get("entry_count")),
        "schema_version_manifest_built": bool(schema_version_manifest.get("schema_entry_count")),
        "schema_version_registry_known_answer_validated": False,
        "correlation_validated_against_known_answer": False,
    }
    return {
        "event_type": "mobile-correlation-summary",
        "timestamp": "",
        "message_count": len(message_rows),
        "media_count": len(media_rows),
        "contact_count": len(contact_rows),
        "call_count": len(call_rows),
        "service_count": len(services),
        "services": services,
        "participants": participants[:200],
        "participant_count": len(participants),
        "schema_versions": schema_versions,
        "schema_version_registry": schema_version_registry,
        "schema_version_registry_count": len(schema_version_registry),
        "mobile_schema_compatibility_profile": schema_compatibility_profile,
        "mobile_schema_version_manifest": schema_version_manifest,
        "mobile_schema_version_manifest_hash": schema_version_manifest["manifest_sha256"],
        "mobile_schema_report_grade_validation_plan": schema_report_grade_validation_plan,
        "mobile_schema_report_grade_validation_plan_hash": schema_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "message_media_links": message_media_links,
        "media_message_link_count": len(message_media_links),
        "media_message_links_truncated": links_truncated,
        "mobile_timeline_correlation_profile": timeline_profile,
        "mobile_correlation_citation_manifest": correlation_citation_manifest,
        "mobile_correlation_citation_manifest_hash": correlation_citation_manifest["manifest_sha256"],
        "mobile_timeline_report_grade_validation_plan": timeline_report_grade_validation_plan,
        "mobile_timeline_report_grade_validation_plan_hash": timeline_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "unified_contact_call_sms_view": unified_actor_view,
        "unified_contact_call_sms_view_count": len(unified_actor_view),
        "unified_contact_call_sms_view_total": unified_actor_total,
        "unified_contact_call_sms_view_truncated": unified_actor_total > len(unified_actor_view),
        "mobile_actor_review_profile": actor_review_profile,
        "mobile_actor_citation_manifest": actor_citation_manifest,
        "mobile_actor_citation_manifest_hash": actor_citation_manifest["manifest_sha256"],
        "mobile_actor_report_grade_validation_plan": actor_report_grade_validation_plan,
        "mobile_actor_report_grade_validation_plan_hash": actor_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "timeline_correlation_ready": bool(message_rows or media_rows or call_rows),
        "validation_checks": validation_checks,
        "commercial_gap_ids": ["#43", "#44", "#45"],
        "mobile_correlation_report_grade_assessment": mobile_correlation_report_grade_assessment(),
        "mobile_correlation_commercial_uplift_evidence": mobile_correlation_commercial_uplift_evidence(
            message_count=len(message_rows),
            media_count=len(media_rows),
            contact_count=len(contact_rows),
            call_count=len(call_rows),
            services=services,
            participant_count=len(participants),
            message_media_link_count=len(message_media_links),
            unified_actor_count=len(unified_actor_view),
            schema_version_count=len(schema_version_registry),
            validation_checks=validation_checks,
            timeline_profile=timeline_profile,
            citation_manifest=correlation_citation_manifest,
            timeline_validation_plan=timeline_report_grade_validation_plan,
            actor_review_profile=actor_review_profile,
            actor_citation_manifest=actor_citation_manifest,
            actor_validation_plan=actor_report_grade_validation_plan,
            schema_compatibility_profile=schema_compatibility_profile,
            schema_version_manifest=schema_version_manifest,
            schema_validation_plan=schema_report_grade_validation_plan,
        ),
        "forensic_review": mobile_correlation_forensic_review(
            message_count=len(message_rows),
            media_count=len(media_rows),
            contact_count=len(contact_rows),
            call_count=len(call_rows),
            services=services,
            message_media_link_count=len(message_media_links),
            unified_actor_count=len(unified_actor_view),
            schema_version_count=len(schema_version_registry),
        ),
        "commercial_grade_blockers": [
            "Correlation is source-export scoped and does not prove device-wide completeness.",
            "App-specific schema versions, timezone semantics, deleted rows, and media attachment recovery need known-answer validation.",
        ],
        "risk_flags": ["mobile-correlation-summary"],
        "reporting_guidance": "Use this summary to pivot between messages, contacts, calls, media, and app rows before building a report timeline.",
    }
