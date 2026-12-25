"""Message-to-media links, the ordered mobile timeline and its citations."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..._shared import optional_text
from ..constants import (
    MAX_MOBILE_CORRELATION_TIMELINE_ROWS,
)
from ..helpers import timestamp_order


def build_message_media_links(
    message_rows: list[Mapping[str, object]],
    media_rows: list[Mapping[str, object]],
    *,
    limit: int = 100,
) -> list[dict[str, object]]:
    links: list[dict[str, object]] = []
    for message in message_rows:
        reference = optional_text(message.get("media_reference") or message.get("attachment_name"))
        reference_hash = optional_text(message.get("media_reference_sha256"))
        if not reference and not reference_hash:
            continue
        reference_path = "/" + reference.replace("\\", "/").lower().strip("/")
        reference_name = reference_path.rsplit("/", 1)[-1]
        matched = False
        for media in media_rows:
            media_path = optional_text(media.get("media_path"))
            media_name = optional_text(media.get("file_name") or (Path(media_path).name if media_path else ""))
            media_hashes = {
                optional_text(media.get("md5")).lower(),
                optional_text(media.get("sha1")).lower(),
                optional_text(media.get("sha256")).lower(),
            }
            matched_by: list[str] = []
            paths = ["/" + value.replace("\\", "/").lower().strip("/") for value in (media_path, media_name) if value]
            if reference_name and any(value.endswith(reference_path) for value in paths):
                matched_by.append("path-reference")
            elif reference_name and any(value.endswith("/" + reference_name) for value in paths):
                matched_by.append("filename-reference")
            if reference_hash and reference_hash.lower() in media_hashes:
                matched_by.append("hash-reference")
            if not matched_by:
                continue
            matched = True
            links.append(
                {
                    "message_id": optional_text(message.get("message_id")),
                    "message_timestamp": optional_text(message.get("timestamp")),
                    "service": optional_text(message.get("service")),
                    "media_reference": reference,
                    "media_path": media_path,
                    "media_sha256": optional_text(media.get("sha256")),
                    "matched_by": matched_by,
                    "validation_status": "candidate",
                }
            )
            if len(links) >= limit:
                return links
        if not matched:
            links.append(
                {
                    "message_id": optional_text(message.get("message_id")),
                    "message_timestamp": optional_text(message.get("timestamp")),
                    "service": optional_text(message.get("service")),
                    "media_reference": reference,
                    "media_path": "",
                    "media_sha256": "",
                    "matched_by": ["unresolved-message-reference"],
                    "validation_status": "unresolved-candidate",
                }
            )
            if len(links) >= limit:
                return links
    return links


def build_mobile_timeline_correlation_profile(
    *,
    message_rows: list[Mapping[str, object]],
    media_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    message_media_links: list[Mapping[str, object]],
    limit: int = MAX_MOBILE_CORRELATION_TIMELINE_ROWS,
) -> dict[str, object]:
    media_link_by_message = {
        optional_text(link.get("message_id")): link
        for link in message_media_links
        if optional_text(link.get("message_id"))
    }
    events: list[dict[str, object]] = []
    missing_timestamp_count = 0

    def append_event(row: Mapping[str, object], event_type: str, actor: str, summary: str) -> None:
        nonlocal missing_timestamp_count
        timestamp = optional_text(row.get("timestamp"))
        if not timestamp:
            missing_timestamp_count += 1
        events.append(
            {
                "timestamp": timestamp,
                "event_type": event_type,
                "service": optional_text(row.get("service")),
                "actor": actor,
                "summary": summary[:240],
                "source_record_id": optional_text(row.get("source_record_id") or row.get("message_id")),
                "message_id": optional_text(row.get("message_id")),
                "media_reference": optional_text(row.get("media_reference") or row.get("attachment_name")),
                "media_link_status": mobile_media_link_status(row, media_link_by_message),
                "validation_status": "candidate",
            }
        )

    for message in message_rows:
        actor = optional_text(message.get("sender") or message.get("recipient") or "")
        append_event(message, "message", actor, optional_text(message.get("text") or message.get("message_text_sha256")))
    for media in media_rows:
        append_event(
            media,
            "media",
            optional_text(media.get("owner") or media.get("account") or ""),
            optional_text(media.get("media_path") or media.get("file_name") or media.get("sha256")),
        )
    for call in call_rows:
        append_event(
            call,
            "call",
            optional_text(call.get("phone_number") or call.get("contact_name") or ""),
            optional_text(call.get("call_type") or "call"),
        )

    def event_order(event: Mapping[str, object]) -> tuple[bool, float, str, str]:
        timestamp = str(event.get("timestamp"))
        order = timestamp_order(timestamp)
        return order is None, order or 0.0, timestamp, str(event.get("event_type"))

    events.sort(key=event_order)
    unresolved_link_count = sum(
        1 for link in message_media_links if link.get("validation_status") == "unresolved-candidate"
    )
    linked_count = sum(1 for link in message_media_links if link.get("validation_status") == "candidate")
    return {
        "profile_version": "mobile-timeline-correlation-v1",
        "selected_track": "source-export-bounded-message-media-call-timeline",
        "event_count": len(events),
        "events": events[:limit],
        "event_cap": limit,
        "event_truncated": len(events) > limit,
        "message_event_count": len(message_rows),
        "media_event_count": len(media_rows),
        "call_event_count": len(call_rows),
        "contact_record_count": len(contact_rows),
        "missing_timestamp_count": missing_timestamp_count,
        "message_media_link_count": len(message_media_links),
        "resolved_media_link_count": linked_count,
        "unresolved_media_link_count": unresolved_link_count,
        "device_wide_timeline_ready": False,
        "known_answer_correlation_required": True,
        "timezone_validation_required": True,
        "reporting_status": "candidate-timeline-correlation-validation-required",
    }


def mobile_media_link_status(
    message: Mapping[str, object],
    media_link_by_message: Mapping[str, Mapping[str, object]],
) -> str:
    message_id = optional_text(message.get("message_id"))
    if message_id and message_id in media_link_by_message:
        return optional_text(media_link_by_message[message_id].get("validation_status")) or "candidate"
    if optional_text(message.get("media_reference") or message.get("attachment_name")):
        return "unresolved-candidate"
    return "not-applicable"
