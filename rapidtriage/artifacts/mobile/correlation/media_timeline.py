"""Message-to-media links, the ordered mobile timeline and its citations."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.report_grade import validation_slot
from ..._shared import optional_text
from ..constants import (
    MAX_MOBILE_CORRELATION_TIMELINE_ROWS,
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
    MOBILE_TIMELINE_REPORT_GRADE_BLOCKERS,
    MOBILE_TIMELINE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import sha256_text, stable_mobile_sha256, timestamp_order
from ..validation_plans import seal_manifest, validation_slot_blockers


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
                    "conversation_id": optional_text(message.get("conversation_id")),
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
                    "conversation_id": optional_text(message.get("conversation_id")),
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
    links_truncated: bool = False,
    limit: int = MAX_MOBILE_CORRELATION_TIMELINE_ROWS,
) -> dict[str, object]:
    # WHY: a full Telegram Desktop export repeats message ids between conversations, so a link belongs to the
    # (conversation_id, message_id) pair of its evidence row, not to the bare id.
    media_link_by_message = {
        (optional_text(link.get("conversation_id")), optional_text(link.get("message_id"))): link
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
                "media_link_status": mobile_media_link_status(row, media_link_by_message, links_truncated=links_truncated),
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
        "required_before_report": [
            "validate message/media/call ordering against a known-answer device or trusted vendor timeline",
            "verify attachment bytes and hashes before treating media metadata as recovered media",
            "record timezone assumptions and device clock skew before report-grade chronology claims",
        ],
    }


def build_mobile_correlation_citation_manifest(
    *,
    message_rows: list[Mapping[str, object]],
    media_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    message_media_links: list[Mapping[str, object]],
    timeline_profile: Mapping[str, object],
    limit: int = MAX_MOBILE_CORRELATION_TIMELINE_ROWS,
) -> dict[str, object]:
    source_rows = [*message_rows, *media_rows, *contact_rows, *call_rows]
    row_citations: list[dict[str, object]] = []
    for index, row in enumerate(source_rows[:limit], start=1):
        row_type = optional_text(row.get("artifact_type") or row.get("event_type") or "mobile-row")
        citation_payload = {
            "citation_index": index,
            "row_type": row_type,
            "source_index": int(row.get("source_index") or 0),
            "source_record_id": optional_text(row.get("source_record_id") or row.get("message_id")),
            "timestamp": optional_text(row.get("timestamp")),
            "service": optional_text(row.get("service")),
            "message_id": optional_text(row.get("message_id")),
            "media_reference_sha256": optional_text(row.get("media_reference_sha256")),
            "media_sha256": optional_text(row.get("sha256")),
            "actor_hash": sha256_text(
                optional_text(
                    row.get("sender")
                    or row.get("recipient")
                    or row.get("phone_number")
                    or row.get("contact_name")
                    or row.get("account_identifier")
                )
            )
            if optional_text(
                row.get("sender")
                or row.get("recipient")
                or row.get("phone_number")
                or row.get("contact_name")
                or row.get("account_identifier")
            )
            else "",
        }
        row_citations.append(
            {
                **citation_payload,
                "row_hash": stable_mobile_sha256(citation_payload),
                "source_viewer_locator": {
                    "viewer": "mobile-export-row",
                    "source_index": citation_payload["source_index"],
                    "source_record_id": citation_payload["source_record_id"],
                    "row_type": row_type,
                    "open_requires_authority": False,
                },
            }
        )

    link_citations: list[dict[str, object]] = []
    for index, link in enumerate(message_media_links[:limit], start=1):
        link_payload = {
            "link_index": index,
            "message_id": optional_text(link.get("message_id")),
            "message_timestamp": optional_text(link.get("message_timestamp")),
            "service": optional_text(link.get("service")),
            "media_reference_sha256": sha256_text(optional_text(link.get("media_reference")))
            if optional_text(link.get("media_reference"))
            else "",
            "media_sha256": optional_text(link.get("media_sha256")),
            "validation_status": optional_text(link.get("validation_status")),
            "matched_by": list(link.get("matched_by") or []),
        }
        link_citations.append(
            {
                **link_payload,
                "link_hash": stable_mobile_sha256(link_payload),
                "source_viewer_locator": {
                    "viewer": "mobile-message-media-link",
                    "message_id": link_payload["message_id"],
                    "validation_status": link_payload["validation_status"],
                    "open_requires_attachment_validation": link_payload["validation_status"] != "candidate",
                },
            }
        )

    timeline_events = [
        event for event in timeline_profile.get("events", []) if isinstance(event, Mapping)
    ]
    timeline_citations: list[dict[str, object]] = []
    for index, event in enumerate(timeline_events[:limit], start=1):
        event_payload = {
            "event_index": index,
            "timestamp": optional_text(event.get("timestamp")),
            "event_type": optional_text(event.get("event_type")),
            "service": optional_text(event.get("service")),
            "source_record_id": optional_text(event.get("source_record_id")),
            "message_id": optional_text(event.get("message_id")),
            "media_link_status": optional_text(event.get("media_link_status")),
            "validation_status": optional_text(event.get("validation_status")),
        }
        timeline_citations.append(
            {
                **event_payload,
                "event_hash": stable_mobile_sha256(event_payload),
                "source_viewer_locator": {
                    "viewer": "mobile-correlation-timeline-event",
                    "event_index": index,
                    "source_record_id": event_payload["source_record_id"],
                    "message_id": event_payload["message_id"],
                },
            }
        )

    manifest: dict[str, object] = {
        "manifest_version": "mobile-correlation-citation-manifest-v1",
        "item_number": 43,
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "bounded-message-media-call-timeline-citations",
        "row_citation_count": len(row_citations),
        "row_citation_cap": limit,
        "row_citations_truncated": len(source_rows) > limit,
        "row_citations": row_citations,
        "message_media_link_citation_count": len(link_citations),
        "message_media_link_citations": link_citations,
        "timeline_event_citation_count": len(timeline_citations),
        "timeline_event_citations": timeline_citations,
        "event_count": int(timeline_profile.get("event_count") or 0),
        "event_cap": int(timeline_profile.get("event_cap") or limit),
        "timeline_event_truncated": bool(timeline_profile.get("event_truncated")),
        "resolved_media_link_count": int(timeline_profile.get("resolved_media_link_count") or 0),
        "unresolved_media_link_count": int(timeline_profile.get("unresolved_media_link_count") or 0),
        "device_wide_timeline_ready": False,
        "timezone_validation_required": True,
        "known_answer_correlation_required": True,
        "passed_validation_check_ids": [
            "mobile-correlation-citation-manifest-emitted",
            "mobile-source-row-citations-built",
            "mobile-timeline-event-citations-built",
        ],
        "failed_validation_check_ids": [
            "device-wide-timeline-not-validated",
            "timezone-clock-skew-not-validated",
            "attachment-byte-recovery-not-validated",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[43],
        ],
        "commercial_blockers": [
            "device-wide-timeline-not-validated",
            "timezone-clock-skew-not-validated",
            "attachment-byte-recovery-not-validated",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[43],
        ],
        "ready_for_court_report": False,
    }
    return seal_manifest(manifest)


def build_mobile_timeline_report_grade_validation_plan(
    *,
    message_rows: list[Mapping[str, object]],
    media_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    message_media_links: list[Mapping[str, object]],
    timeline_profile: Mapping[str, object],
    citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    timeline_profile_hash = stable_mobile_sha256(timeline_profile)
    citation_manifest_hash = optional_text(citation_manifest.get("manifest_sha256"))
    timeline_event_citation_count = int(citation_manifest.get("timeline_event_citation_count") or 0)
    message_media_link_citation_count = int(citation_manifest.get("message_media_link_citation_count") or 0)
    event_count = int(timeline_profile.get("event_count") or 0)
    event_cap = int(timeline_profile.get("event_cap") or MAX_MOBILE_CORRELATION_TIMELINE_ROWS)

    validation_slots = [
        {
            "slot_id": "mobile-timeline-source-row-counts-preserved",
            "status": "complete",
            "evidence": (
                f"messages={len(message_rows)} media={len(media_rows)} "
                f"contacts={len(contact_rows)} calls={len(call_rows)}"
            ),
        },
        validation_slot(
            "mobile-timeline-profile-emitted",
            ready=timeline_profile.get("profile_version") == "mobile-timeline-correlation-v1",
            evidence=f"timeline_profile_sha256={timeline_profile_hash}",
            blocker_id="mobile-timeline-profile-required",
            operator_action="Regenerate the mobile export so the bounded timeline correlation profile is emitted.",
        ),
        validation_slot(
            "mobile-correlation-citation-manifest-emitted",
            ready=bool(citation_manifest_hash),
            evidence=f"citation_manifest_sha256={citation_manifest_hash}",
            blocker_id="mobile-correlation-citation-manifest-required",
            operator_action="Regenerate the mobile export so row, link, and timeline citations are hashable.",
        ),
        validation_slot(
            "mobile-timeline-event-source-citations",
            ready=timeline_event_citation_count > 0,
            evidence=f"timeline_event_citation_count={timeline_event_citation_count}",
            blocker_id="mobile-timeline-event-source-citations-required",
            operator_action="Attach source row locators for every report-selected timeline event.",
        ),
        validation_slot(
            "mobile-message-media-link-citations",
            ready=message_media_link_citation_count > 0,
            evidence=f"message_media_link_citation_count={message_media_link_citation_count}",
            blocker_id="mobile-message-media-link-citations-required",
            operator_action="Attach source locators for message-to-media links before reporting attachment correlation.",
        ),
        validation_slot(
            "mobile-timeline-row-cap-and-truncation-disclosed",
            ready=event_cap > 0,
            evidence=(
                f"event_count={event_count} event_cap={event_cap} "
                f"event_truncated={bool(timeline_profile.get('event_truncated'))}"
            ),
            blocker_id="mobile-timeline-row-cap-disclosure-required",
            operator_action="Record row caps and truncation status before reviewing large mobile timelines.",
        ),
        validation_slot(
            "mobile-correlation-device-wide-timeline",
            ready=False,
            evidence="device_wide_timeline_ready=false",
            blocker_id="mobile-correlation-device-wide-timeline-required",
            operator_action="Join app export rows with filesystem, acquisition, and device metadata timelines.",
        ),
        validation_slot(
            "mobile-correlation-timezone-skew-validation",
            ready=False,
            evidence="timezone_and_clock_skew_validated=false",
            blocker_id="mobile-correlation-timezone-skew-validation-required",
            operator_action="Validate source timezone semantics and device clock skew against acquisition metadata.",
        ),
        validation_slot(
            "mobile-correlation-attachment-byte-recovery",
            ready=False,
            evidence=(
                f"resolved_media_link_count={int(timeline_profile.get('resolved_media_link_count') or 0)} "
                f"unresolved_media_link_count={int(timeline_profile.get('unresolved_media_link_count') or 0)}"
            ),
            blocker_id="mobile-correlation-attachment-byte-recovery-required",
            operator_action="Recover attachment bytes and hash them before claiming media was recovered.",
        ),
        validation_slot(
            "mobile-correlation-vendor-timeline-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[43],
            operator_action="Attach a passing Cellebrite/XRY/GrayKey/AXIOM/iLEAPP/native timeline diff.",
        ),
        validation_slot(
            "mobile-correlation-known-answer-corpus",
            ready=False,
            evidence="known_answer_corpus_attached=false",
            blocker_id="mobile-correlation-known-answer-corpus-required",
            operator_action="Validate message/media/call chronology against a known-answer mobile corpus.",
        ),
        validation_slot(
            "mobile-correlation-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="mobile-correlation-independent-review-required",
            operator_action="Attach independent reviewer signoff before device-wide timeline wording.",
        ),
    ]
    blockers = validation_slot_blockers(validation_slots)
    plan: dict[str, object] = {
        "profile_version": MOBILE_TIMELINE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 43,
        "gap_id": "#43",
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "bounded-message-media-call-timeline-report-validation",
        "message_count": len(message_rows),
        "media_count": len(media_rows),
        "contact_count": len(contact_rows),
        "call_count": len(call_rows),
        "message_media_link_count": len(message_media_links),
        "timeline_event_count": event_count,
        "timeline_event_cap": event_cap,
        "timeline_event_truncated": bool(timeline_profile.get("event_truncated")),
        "timeline_profile_sha256": timeline_profile_hash,
        "citation_manifest_sha256": citation_manifest_hash,
        "timeline_event_citation_count": timeline_event_citation_count,
        "message_media_link_citation_count": message_media_link_citation_count,
        "resolved_media_link_count": int(timeline_profile.get("resolved_media_link_count") or 0),
        "unresolved_media_link_count": int(timeline_profile.get("unresolved_media_link_count") or 0),
        "missing_timestamp_count": int(timeline_profile.get("missing_timestamp_count") or 0),
        "device_wide_timeline_ready": False,
        "timezone_validation_required": True,
        "known_answer_correlation_required": True,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(MOBILE_TIMELINE_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage artifacts <mobile-export-root> --kind mobile-export --output rapidtriage-mobile-export.json",
            "rapidtriage cross-tool-validate --rapid-output rapidtriage-mobile-export.json --reference-output <trusted-mobile-timeline> --backlog-item 43 --json",
        ],
        "report_guidance": {
            "allowed_use": "mobile-message-media-call-timeline-triage-pivot",
            "forbidden_claims": [
                "complete device-wide mobile timeline",
                "all attachments recovered",
                "timezone-normalized chronology is report-defensible",
                "deleted or hidden app events are fully recovered",
            ],
            "required_disclaimer": (
                "Mobile correlation is bounded to imported source rows. Treat it as a review pivot until "
                "device-wide joins, timezone/skew checks, attachment byte recovery, trusted diffs, known-answer "
                "fixtures, and independent review are attached."
            ),
        },
    }
    return seal_manifest(plan, "validation_plan_sha256")


def mobile_media_link_status(
    message: Mapping[str, object],
    media_link_by_message: Mapping[tuple[str, str], Mapping[str, object]],
    *,
    links_truncated: bool = False,
) -> str:
    message_id = optional_text(message.get("message_id"))
    key = (optional_text(message.get("conversation_id")), message_id)
    if message_id and key in media_link_by_message:
        return optional_text(media_link_by_message[key].get("validation_status")) or "candidate"
    if optional_text(message.get("media_reference") or message.get("attachment_name")):
        # WHY: every evaluated message with a media reference gets a link, so a missing one past the link cap was never
        # compared with the media artifacts; calling it unresolved would claim its file is absent from the evidence.
        return "not-evaluated-link-cap" if links_truncated else "unresolved-candidate"
    return "not-applicable"
