"""The correlation summary row of one mobile export."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import optional_text
from ..constants import EXPORT_NOT_EXAMINED
from ..vendor import build_schema_version_registry
from .actors import build_unified_contact_call_sms_view
from .media_timeline import (
    build_message_media_links,
    build_mobile_timeline_correlation_profile,
)

MAX_LISTED_ACTORS = 200
MAX_LISTED_LINKS = 100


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
    message_media_links = build_message_media_links(message_rows, media_rows, limit=MAX_LISTED_LINKS + 1)
    links_truncated = len(message_media_links) > MAX_LISTED_LINKS
    message_media_links = message_media_links[:MAX_LISTED_LINKS]
    unified_actor_view = build_unified_contact_call_sms_view(message_rows, contact_rows, call_rows, limit=None)
    schema_version_registry = build_schema_version_registry([*message_rows, *app_rows])
    timeline_profile = build_mobile_timeline_correlation_profile(
        message_rows=message_rows,
        media_rows=media_rows,
        contact_rows=contact_rows,
        call_rows=call_rows,
        message_media_links=message_media_links,
    )
    validation_checks = {
        "message_media_correlation_available": bool(message_rows and media_rows),
        "media_message_links_built": bool(message_media_links),
        "contact_message_correlation_available": bool(contact_rows and message_rows),
        "call_message_correlation_available": bool(call_rows and message_rows),
        "unified_contact_call_sms_view_built": bool(unified_actor_view),
        "timeline_correlation_profile_built": bool(timeline_profile.get("event_count")),
        "app_specific_schema_versions_tracked": bool(schema_versions),
        "schema_version_registry_built": bool(schema_version_registry),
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
        "message_media_links": message_media_links,
        "media_message_link_count": len(message_media_links),
        "media_message_links_truncated": links_truncated,
        "mobile_timeline_correlation_profile": timeline_profile,
        "unified_contact_call_sms_view": unified_actor_view[:MAX_LISTED_ACTORS],
        "unified_contact_call_sms_view_truncated": len(unified_actor_view) > MAX_LISTED_ACTORS,
        "unified_contact_call_sms_view_count": len(unified_actor_view),
        "timeline_correlation_ready": bool(message_rows or media_rows or call_rows),
        "validation_checks": validation_checks,
        "legal_limitations": [
            "The correlation covers the rows of this export only; it does not show that they are all the data of the device.",
            EXPORT_NOT_EXAMINED,
        ],
        "risk_flags": ["mobile-correlation-summary"],
        "reporting_guidance": "Use this summary to pivot between messages, contacts, calls, media, and app rows before building a report timeline.",
    }
