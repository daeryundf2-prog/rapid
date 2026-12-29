"""Contact, call and message actors joined into one view with citations."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.report_grade import validation_slot
from ..._shared import optional_text
from ..constants import (
    MOBILE_ACTOR_REPORT_GRADE_BLOCKERS,
    MOBILE_ACTOR_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
)
from ..helpers import (
    is_email_address,
    is_phone_number,
    sha256_text,
    stable_mobile_sha256,
    timestamp_order,
    unique_non_empty,
)
from ..validation_plans import seal_manifest, validation_slot_blockers


def _sender_actor(message: Mapping[str, object]) -> str:
    """``<service>:<account id>`` of the author, or "" when the export names only a display name."""
    sender_id = optional_text(message.get("sender_id"))
    return f"{message.get('service')}:{sender_id}" if sender_id else ""


def _message_actors(message: Mapping[str, object]) -> list[str]:
    account = _sender_actor(message)
    sender = optional_text(message.get("sender")) or optional_text(message.get("sender_id"))
    return unique_non_empty([
        account if account and participant == sender else participant
        for participant in message.get("participants", []) if isinstance(participant, str)
    ])


def _contact_identifiers(contact: Mapping[str, object]) -> list[str]:
    raw = contact.get("raw")
    # WHY: the Telegram Desktop export format writes 77 as "user_id" of a contact and "user77" as "from_id" of a message.
    user_id = optional_text(raw.get("userid")).removeprefix("user") if isinstance(raw, Mapping) else ""
    return unique_non_empty([
        optional_text(contact.get("phone_number")),
        optional_text(contact.get("email")),
        optional_text(contact.get("contact_name")),
        f"Telegram:user{user_id}" if user_id else "",
    ])


def build_unified_contact_call_sms_view(
    message_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    *,
    limit: int | None = 200,
) -> list[dict[str, object]]:
    actors: dict[str, dict[str, object]] = {}

    def actor_for(identifier: str) -> dict[str, object]:
        actor = actors.setdefault(
            identifier,
            {
                "actor": identifier,
                "contact_names": set(),
                "phones": set(),
                "emails": set(),
                "message_count": 0,
                "call_count": 0,
                "contact_record_count": 0,
                "services": set(),
                "first_seen_at": "",
                "last_seen_at": "",
            },
        )
        return actor

    def update_seen(actor: dict[str, object], timestamp: str) -> None:
        if timestamp_order(timestamp) is None:
            return
        first = optional_text(actor.get("first_seen_at"))
        last = optional_text(actor.get("last_seen_at"))
        actor["first_seen_at"] = min(first, timestamp, key=timestamp_order) if first else timestamp
        actor["last_seen_at"] = max(last, timestamp, key=timestamp_order) if last else timestamp

    accounts = {account for message in message_rows if (account := _sender_actor(message))}
    for contact in contact_rows:
        for identifier in _contact_identifiers(contact):
            if identifier.startswith("Telegram:user") and identifier not in accounts:
                continue
            actor = actor_for(identifier)
            actor["contact_record_count"] = int(actor["contact_record_count"]) + 1
            if contact.get("contact_name"):
                actor["contact_names"].add(optional_text(contact.get("contact_name")))
            if contact.get("phone_number"):
                actor["phones"].add(optional_text(contact.get("phone_number")))
            if contact.get("email"):
                actor["emails"].add(optional_text(contact.get("email")))
            update_seen(actor, optional_text(contact.get("timestamp")))

    for message in message_rows:
        account = _sender_actor(message)
        for participant in _message_actors(message):
            actor = actor_for(participant)
            actor["message_count"] = int(actor["message_count"]) + 1
            if participant == account and message.get("sender"):
                actor["contact_names"].add(optional_text(message.get("sender")))
            if is_email_address(participant):
                actor["emails"].add(participant)
            elif is_phone_number(participant):
                actor["phones"].add(participant)
            if message.get("service"):
                actor["services"].add(optional_text(message.get("service")))
            update_seen(actor, optional_text(message.get("timestamp")))

    for call in call_rows:
        identifier = optional_text(call.get("phone_number") or call.get("contact_name"))
        if not identifier:
            continue
        actor = actor_for(identifier)
        actor["call_count"] = int(actor["call_count"]) + 1
        if call.get("phone_number"):
            actor["phones"].add(identifier)
        if call.get("contact_name"):
            actor["contact_names"].add(optional_text(call.get("contact_name")))
        update_seen(actor, optional_text(call.get("timestamp")))

    normalized: list[dict[str, object]] = []
    for actor in actors.values():
        normalized.append(
            {
                "actor": optional_text(actor.get("actor")),
                "contact_names": sorted(actor["contact_names"])[:10],
                "phones": sorted(actor["phones"])[:10],
                "emails": sorted(actor["emails"])[:10],
                "message_count": int(actor["message_count"]),
                "call_count": int(actor["call_count"]),
                "contact_record_count": int(actor["contact_record_count"]),
                "services": sorted(actor["services"])[:10],
                "first_seen_at": optional_text(actor.get("first_seen_at")),
                "last_seen_at": optional_text(actor.get("last_seen_at")),
                "validation_status": "candidate",
            }
        )
    normalized.sort(key=lambda item: (-(int(item["message_count"]) + int(item["call_count"])), str(item["actor"])))
    return normalized[:limit]


def build_mobile_actor_review_profile(actor_rows: list[Mapping[str, object]], *, limit: int = 100) -> dict[str, object]:
    review_queue: list[dict[str, object]] = []
    multi_identifier_count = 0
    named_actor_count = 0
    for actor in actor_rows:
        phone_count = len(actor.get("phones") or [])
        email_count = len(actor.get("emails") or [])
        name_count = len(actor.get("contact_names") or [])
        if phone_count + email_count > 1 or name_count > 1:
            multi_identifier_count += 1
        if name_count:
            named_actor_count += 1
        score = int(actor.get("message_count") or 0) + int(actor.get("call_count") or 0) + int(actor.get("contact_record_count") or 0)
        review_queue.append(
            {
                "actor": optional_text(actor.get("actor")),
                "message_count": int(actor.get("message_count") or 0),
                "call_count": int(actor.get("call_count") or 0),
                "contact_record_count": int(actor.get("contact_record_count") or 0),
                "phone_count": phone_count,
                "email_count": email_count,
                "contact_name_count": name_count,
                "services": list(actor.get("services") or [])[:10],
                "first_seen_at": optional_text(actor.get("first_seen_at")),
                "last_seen_at": optional_text(actor.get("last_seen_at")),
                "review_priority": "high" if score >= 3 or phone_count + email_count > 1 else "normal",
                "merge_split_review_required": phone_count + email_count > 1 or name_count > 1,
                "validation_status": "candidate",
            }
        )
    review_queue.sort(
        key=lambda item: (
            item["review_priority"] != "high",
            -(int(item["message_count"]) + int(item["call_count"]) + int(item["contact_record_count"])),
            str(item["actor"]),
        )
    )
    return {
        "profile_version": "mobile-actor-review-v1",
        "selected_track": "source-export-contact-call-sms-actor-review",
        "actor_count": len(actor_rows),
        "named_actor_count": named_actor_count,
        "multi_identifier_actor_count": multi_identifier_count,
        "review_queue": review_queue[:limit],
        "review_queue_count": min(len(review_queue), limit),
        "review_queue_truncated": len(review_queue) > limit,
        "device_wide_identity_resolution_ready": False,
        "merge_split_review_required": bool(actor_rows),
        "known_answer_actor_diff_required": True,
        "reporting_status": "candidate-actor-view-validation-required",
        "required_before_report": [
            "review actor merge/split decisions for shared devices, recycled numbers, aliases, and group chats",
            "validate contact/call/SMS actor counts against a trusted vendor report or hand-labeled fixture",
            "preserve analyst review state before using actor groupings in a report narrative",
        ],
    }


def build_mobile_actor_citation_manifest(
    *,
    actor_rows: list[Mapping[str, object]],
    message_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    limit: int = 200,
) -> dict[str, object]:
    actor_entries: list[dict[str, object]] = []
    for index, actor in enumerate(actor_rows[:limit], start=1):
        actor_value = optional_text(actor.get("actor"))
        actor_hash = sha256_text(actor_value) if actor_value else ""
        linked_message_count = sum(
            1
            for row in message_rows
            if actor_value
            and actor_value in _message_actors(row)
        )
        linked_contact_count = sum(
            1
            for row in contact_rows
            if actor_value
            and actor_value in _contact_identifiers(row)
        )
        linked_call_count = sum(
            1
            for row in call_rows
            if actor_value
            and actor_value
            in {
                optional_text(row.get("phone_number")),
                optional_text(row.get("contact_name")),
            }
        )
        entry_payload = {
            "entry_index": index,
            "actor_sha256": actor_hash,
            "message_count": int(actor.get("message_count") or 0),
            "call_count": int(actor.get("call_count") or 0),
            "contact_record_count": int(actor.get("contact_record_count") or 0),
            "linked_message_count": linked_message_count,
            "linked_contact_count": linked_contact_count,
            "linked_call_count": linked_call_count,
            "first_seen_at": optional_text(actor.get("first_seen_at")),
            "last_seen_at": optional_text(actor.get("last_seen_at")),
            "service_count": len(actor.get("services") or []),
            "phone_count": len(actor.get("phones") or []),
            "email_count": len(actor.get("emails") or []),
            "contact_name_count": len(actor.get("contact_names") or []),
            "merge_split_review_required": len(actor.get("phones") or []) + len(actor.get("emails") or []) > 1
            or len(actor.get("contact_names") or []) > 1,
        }
        actor_entries.append(
            {
                **entry_payload,
                "entry_hash": stable_mobile_sha256(entry_payload),
                "source_viewer_locator": {
                    "viewer": "mobile-actor-review",
                    "actor_sha256": actor_hash,
                    "open_requires_merge_split_review": entry_payload["merge_split_review_required"],
                },
                "validation_status": "candidate-actor-citation",
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "mobile-actor-citation-manifest-v1",
        "item_number": 44,
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "bounded-contact-call-sms-actor-citations",
        "actor_entry_count": len(actor_entries),
        "actor_entry_cap": limit,
        "actor_entries_truncated": len(actor_rows) > limit,
        "actor_entries": actor_entries,
        "message_count": len(message_rows),
        "contact_count": len(contact_rows),
        "call_count": len(call_rows),
        "raw_actor_values_serialized": False,
        "device_wide_identity_resolution_ready": False,
        "merge_split_review_required": bool(actor_rows),
        "known_answer_actor_diff_required": True,
        "passed_validation_check_ids": [
            "mobile-actor-citation-manifest-emitted",
            "actor-source-viewer-locators-built",
            "actor-values-hashed-in-manifest",
        ],
        "failed_validation_check_ids": [
            "device-wide-identity-resolution-not-validated",
            "actor-merge-split-review-not-persisted",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[44],
        ],
        "commercial_blockers": [
            "device-wide-identity-resolution-not-validated",
            "actor-merge-split-review-not-persisted",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[44],
        ],
        "ready_for_court_report": False,
    }
    return seal_manifest(manifest)


def build_mobile_actor_report_grade_validation_plan(
    *,
    actor_rows: list[Mapping[str, object]],
    message_rows: list[Mapping[str, object]],
    contact_rows: list[Mapping[str, object]],
    call_rows: list[Mapping[str, object]],
    actor_review_profile: Mapping[str, object],
    actor_citation_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    actor_review_profile_hash = stable_mobile_sha256(actor_review_profile)
    actor_manifest_hash = optional_text(actor_citation_manifest.get("manifest_sha256"))
    actor_entries = actor_citation_manifest.get("actor_entries")
    if not isinstance(actor_entries, list):
        actor_entries = []
    locators_present = all(
        isinstance(entry, Mapping) and isinstance(entry.get("source_viewer_locator"), Mapping)
        for entry in actor_entries
    )

    validation_slots = [
        validation_slot(
            "mobile-actor-view-built",
            ready=bool(actor_rows),
            evidence=f"actor_count={len(actor_rows)}",
            blocker_id="mobile-actor-view-required",
            operator_action="Regenerate mobile correlation so contact/call/SMS/message actor pivots are present.",
        ),
        validation_slot(
            "mobile-actor-review-profile-emitted",
            ready=actor_review_profile.get("profile_version") == "mobile-actor-review-v1",
            evidence=f"actor_review_profile_sha256={actor_review_profile_hash}",
            blocker_id="mobile-actor-review-profile-required",
            operator_action="Regenerate mobile correlation so the actor review queue is emitted.",
        ),
        validation_slot(
            "mobile-actor-citation-manifest-emitted",
            ready=bool(actor_manifest_hash),
            evidence=f"actor_citation_manifest_sha256={actor_manifest_hash}",
            blocker_id="mobile-actor-citation-manifest-required",
            operator_action="Generate hashable actor citations before report review.",
        ),
        validation_slot(
            "mobile-actor-values-hashed",
            ready=actor_citation_manifest.get("raw_actor_values_serialized") is False,
            evidence=f"raw_actor_values_serialized={bool(actor_citation_manifest.get('raw_actor_values_serialized'))}",
            blocker_id="mobile-actor-raw-value-serialization-blocked",
            operator_action="Regenerate actor citations with hash-only actor values.",
        ),
        validation_slot(
            "mobile-actor-source-viewer-locators",
            ready=locators_present and bool(actor_entries),
            evidence=f"actor_entry_count={len(actor_entries)} locators_present={locators_present}",
            blocker_id="mobile-actor-source-viewer-locator-required",
            operator_action="Attach source viewer locators for every actor selected for review.",
        ),
        validation_slot(
            "mobile-actor-review-queue-cap-disclosed",
            ready=int(actor_review_profile.get("review_queue_count") or 0) >= 0,
            evidence=(
                f"review_queue_count={int(actor_review_profile.get('review_queue_count') or 0)} "
                f"review_queue_truncated={bool(actor_review_profile.get('review_queue_truncated'))}"
            ),
            blocker_id="mobile-actor-review-queue-cap-disclosure-required",
            operator_action="Record review queue caps and truncation before large-case actor review.",
        ),
        validation_slot(
            "mobile-actor-device-wide-identity-resolution",
            ready=False,
            evidence="device_wide_identity_resolution_ready=false",
            blocker_id="mobile-actor-device-wide-identity-resolution-required",
            operator_action="Merge actor pivots with device accounts, address books, SIM/account metadata, and app-native IDs.",
        ),
        validation_slot(
            "mobile-actor-merge-split-review-history",
            ready=False,
            evidence="merge_split_review_history_persisted=false",
            blocker_id="mobile-actor-merge-split-review-history-required",
            operator_action="Persist analyst merge/split decisions with reviewer identity, rationale, and source citations.",
        ),
        validation_slot(
            "mobile-actor-cross-app-dedupe",
            ready=False,
            evidence="cross_app_dedupe_validated=false",
            blocker_id="mobile-actor-cross-app-dedupe-required",
            operator_action="Validate cross-app entity deduplication before identity-complete claims.",
        ),
        validation_slot(
            "mobile-actor-vendor-identity-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[44],
            operator_action="Attach a passing vendor/native actor identity diff.",
        ),
        validation_slot(
            "mobile-actor-known-answer-corpus",
            ready=False,
            evidence="known_answer_actor_corpus_attached=false",
            blocker_id="mobile-actor-known-answer-corpus-required",
            operator_action="Validate shared devices, aliases, recycled numbers, group chats, and app IDs against known-answer data.",
        ),
        validation_slot(
            "mobile-actor-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="mobile-actor-independent-review-required",
            operator_action="Attach independent reviewer signoff before identity-complete actor wording.",
        ),
    ]
    blockers = validation_slot_blockers(validation_slots)
    plan: dict[str, object] = {
        "profile_version": MOBILE_ACTOR_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 44,
        "gap_id": "#44",
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "bounded-contact-call-sms-actor-report-validation",
        "actor_count": len(actor_rows),
        "message_count": len(message_rows),
        "contact_count": len(contact_rows),
        "call_count": len(call_rows),
        "actor_review_profile_sha256": actor_review_profile_hash,
        "actor_citation_manifest_sha256": actor_manifest_hash,
        "actor_entry_count": int(actor_citation_manifest.get("actor_entry_count") or 0),
        "review_queue_count": int(actor_review_profile.get("review_queue_count") or 0),
        "review_queue_truncated": bool(actor_review_profile.get("review_queue_truncated")),
        "multi_identifier_actor_count": int(actor_review_profile.get("multi_identifier_actor_count") or 0),
        "raw_actor_values_serialized": bool(actor_citation_manifest.get("raw_actor_values_serialized")),
        "device_wide_identity_resolution_ready": False,
        "merge_split_review_required": bool(actor_review_profile.get("merge_split_review_required")),
        "known_answer_actor_diff_required": True,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(MOBILE_ACTOR_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage artifacts <mobile-export-root> --kind mobile-export --output rapidtriage-mobile-export.json",
            "rapidtriage cross-tool-validate --rapid-output rapidtriage-mobile-export.json --reference-output <trusted-mobile-actor-report> --backlog-item 44 --json",
        ],
        "report_guidance": {
            "allowed_use": "mobile-contact-call-sms-actor-review-pivot",
            "forbidden_claims": [
                "device-wide identity resolution complete",
                "all accounts for this person are merged",
                "actor deduplication is report-defensible",
                "shared-device or recycled-number ambiguity has been eliminated",
            ],
            "required_disclaimer": (
                "Mobile actor views are source-export review pivots. Treat identity grouping as candidate-only until "
                "merge/split review history, cross-app dedupe validation, trusted diffs, known-answer fixtures, and "
                "independent review are attached."
            ),
        },
    }
    return seal_manifest(plan, "validation_plan_sha256")
