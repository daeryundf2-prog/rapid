"""Report-grade validation plan, accuracy gates and trusted diff of the email viewer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ....core.forensic_accuracy import build_accuracy_gate
from ..constants import (
    EMAIL_VIEWER_REPORT_GRADE_BLOCKERS,
    EMAIL_VIEWER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
    EMAIL_VIEWER_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..helpers import (
    _email_thread_diff_key,
    _email_thread_diff_values,
    stable_payload_sha256,
)
from ..viewer_core import build_viewer_trusted_diff_result


def build_email_viewer_report_grade_validation_plan(
    *,
    context: str,
    source_path: Path,
    messages: Sequence[Mapping[str, object]],
    conversation: Mapping[str, object],
    conversation_manifest: Mapping[str, object] | None = None,
    attachment_manifest: Mapping[str, object] | None = None,
    attachment_profile: Mapping[str, object] | None = None,
    parse_truncated: bool = False,
    content_status: str = "",
    copy_safe_citation_ready: bool = False,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    conversation_manifest = conversation_manifest if isinstance(conversation_manifest, Mapping) else {}
    attachment_manifest = attachment_manifest if isinstance(attachment_manifest, Mapping) else {}
    attachment_profile = attachment_profile if isinstance(attachment_profile, Mapping) else {}
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    threads = conversation.get("threads") if isinstance(conversation.get("threads"), list) else []

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    message_count = len(messages)
    thread_count = len(threads)
    attachment_count = int(attachment_profile.get("attachment_count") or 0)
    message_hash_count = int(conversation_manifest.get("message_hash_count") or 0)
    thread_hash_count = int(conversation_manifest.get("thread_hash_count") or 0)
    conversation_manifest_hash = str(conversation_manifest.get("manifest_hash") or "")
    attachment_manifest_hash = str(attachment_manifest.get("manifest_hash") or "")
    validation_slots = [
        slot(
            "email-bounded-message-parse",
            ready=message_count > 0,
            evidence=f"context={context} message_count={message_count} parse_truncated={parse_truncated}",
            blocker_id="email-bounded-message-parse-required",
            operator_action="Parse bounded message/header/body metadata before conversation review.",
        ),
        slot(
            "email-thread-or-attachment-context",
            ready=thread_count > 0 or bool(attachment_manifest_hash),
            evidence=f"thread_count={thread_count} attachment_manifest_hash={attachment_manifest_hash}",
            blocker_id="email-thread-or-attachment-context-required",
            operator_action="Emit thread context or an attachment-specific source package.",
        ),
        slot(
            "email-participant-header-preservation",
            ready=bool(messages)
            and all(message.get("from") is not None and message.get("subject") is not None for message in messages),
            evidence=f"message_count={message_count}",
            blocker_id="email-participant-header-preservation-required",
            operator_action="Preserve From/Subject and core headers for each bounded message.",
        ),
        slot(
            "email-attachment-inventory-or-proof",
            ready=attachment_count >= 0 and (bool(attachment_profile) or bool(attachment_manifest_hash)),
            evidence=f"attachment_count={attachment_count} attachment_proof={bool(attachment_manifest_hash)}",
            blocker_id="email-attachment-inventory-or-proof-required",
            operator_action="Emit attachment inventory, hashes, or a bounded attachment proof package.",
        ),
        slot(
            "email-conversation-or-attachment-manifest-hashes",
            ready=(
                bool(conversation_manifest_hash)
                and (message_hash_count > 0 or thread_hash_count > 0)
            )
            or bool(attachment_manifest_hash),
            evidence=(
                f"conversation_manifest_hash={conversation_manifest_hash} message_hash_count={message_hash_count} "
                f"thread_hash_count={thread_hash_count} attachment_manifest_hash={attachment_manifest_hash}"
            ),
            blocker_id="email-conversation-or-attachment-manifest-hashes-required",
            operator_action="Attach conversation or attachment manifest hashes and row hashes.",
        ),
        slot(
            "email-copy-safe-citation-or-package-endpoint",
            ready=copy_safe_citation_ready or bool(attachment_profile.get("endpoint")) or bool(attachment_manifest_hash),
            evidence=(
                f"copy_safe_citation_ready={copy_safe_citation_ready} endpoint={attachment_profile.get('endpoint', '')} "
                f"content_status={content_status}"
            ),
            blocker_id="email-copy-safe-citation-or-package-endpoint-required",
            operator_action="Expose a bounded package endpoint or copy-safe citation before report note handoff.",
        ),
        slot(
            "email-native-pst-ost-msg-conversation-view",
            ready=False,
            evidence="native_pst_ost_msg_conversation_view=false",
            blocker_id="native-pst-ost-msg-conversation-view-required",
            operator_action="Add native MAPI/PST/OST/MSG folder, flag, body, and thread decoding.",
        ),
        slot(
            "email-deleted-mailbox-item-recovery",
            ready=False,
            evidence="deleted_mailbox_item_recovery=false",
            blocker_id="deleted-mailbox-item-recovery-required",
            operator_action="Validate deleted item/folder recovery against mailbox known-answer corpora.",
        ),
        slot(
            "email-native-mailbox-attachment-extraction",
            ready=False,
            evidence="native_mailbox_attachment_extraction=false",
            blocker_id="native-mailbox-attachment-extraction-required",
            operator_action="Extract native mailbox attachments with source offsets/properties and byte hashes.",
        ),
        slot(
            "email-message-id-graph-validation",
            ready=False,
            evidence="message_id_graph_validation=false",
            blocker_id="message-id-graph-validation-required",
            operator_action="Validate Message-ID/In-Reply-To/References graph reconstruction against known-answer threads.",
        ),
        slot(
            "email-trusted-thread-export",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
            operator_action="Attach a passing trusted mail-client or vendor mailbox thread export diff.",
        ),
        slot(
            "email-mailbox-corpus-validation",
            ready=False,
            evidence="mailbox_corpus_validation=false",
            blocker_id="mailbox-corpus-validation-required",
            operator_action="Run corrupt/large/PST/OST/MBOX/MSG fixture corpus validation with expected thread and attachment counts.",
        ),
    ]
    blockers = sorted(
        str(slot_row.get("blocker_id"))
        for slot_row in validation_slots
        if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
    )
    ready_slot_count = sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete")
    plan_core: dict[str, object] = {
        "profile_version": EMAIL_VIEWER_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 55,
        "gap_id": VIEWER_WORKFLOW_GAP_IDS["email"],
        "batch_id": "commercial-uplift-051-055",
        "selected_track": "email-conversation-viewer-report-validation",
        "context": context,
        "path": str(source_path),
        "message_count": message_count,
        "thread_count": thread_count,
        "attachment_count": attachment_count,
        "parse_truncated": parse_truncated,
        "content_status": content_status,
        "conversation_manifest_hash": conversation_manifest_hash,
        "attachment_manifest_hash": attachment_manifest_hash,
        "message_hash_count": message_hash_count,
        "thread_hash_count": thread_hash_count,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": ready_slot_count,
        "blocking_slot_count": len(blockers),
        "validation_status": "report-validation-blocked",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(EMAIL_VIEWER_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage web -> source-preview for an EML/MBOX source",
            "GET /api/runs/<run_id>/source-email-attachment?path=<path>&message_index=<n>&attachment_index=<n>",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-051-060-known-answer.json --limit 55 --json",
        ],
        "report_guidance": {
            "allowed_use": "bounded-email-conversation-triage-pivot",
            "forbidden_claim": "native mailbox thread/deleted-item/attachment-complete analysis",
            "required_disclaimer": (
                "Email viewer output is bounded EML/MBOX-style conversation or attachment evidence until native "
                "PST/OST/MSG decoding, deleted-item recovery, native attachment extraction, Message-ID graph "
                "validation, trusted mailbox thread diffs, and mailbox corpus validation are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def email_viewer_core_accuracy_gates(
    *,
    source_path: Path,
    messages: Sequence[Mapping[str, object]],
    conversation: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
    conversation_manifest: Mapping[str, object] | None = None,
    attachment_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    threads = conversation.get("threads") if isinstance(conversation.get("threads"), list) else []
    satisfied = []
    if threads:
        satisfied.append("thread grouping")
    if any(isinstance(thread, Mapping) and thread.get("message_order") is not None for thread in threads):
        satisfied.append("message order")
    if messages and all(message.get("from") is not None and message.get("subject") is not None for message in messages):
        satisfied.append("participant/header preservation")
    if any(int(message.get("attachment_count") or 0) >= 0 for message in messages):
        satisfied.append("attachment inventory")
    conversation_manifest = conversation_manifest if isinstance(conversation_manifest, Mapping) else {}
    attachment_manifest = attachment_manifest if isinstance(attachment_manifest, Mapping) else {}
    if conversation_manifest.get("manifest_hash"):
        satisfied.append("email conversation source manifest")
    if int(conversation_manifest.get("message_hash_count") or 0) > 0:
        satisfied.append("email message hashes")
    if int(conversation_manifest.get("thread_hash_count") or 0) > 0:
        satisfied.append("email thread hashes")
    if attachment_manifest.get("manifest_hash"):
        satisfied.append("email attachment proof manifest")
    validation_plan = validation_plan if isinstance(validation_plan, Mapping) else {}
    if validation_plan.get("validation_plan_sha256"):
        satisfied.append("email viewer report-grade validation plan")
    if int(validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("email viewer report-grade ready slots")
    satisfied.append("mailbox threading limitation warning")
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted email thread/export diff pass")
    return [
        build_accuracy_gate(
            55,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"source_path:{source_path}",
                f"message_count:{len(messages)}",
                f"thread_count:{len(threads)}",
                f"email_conversation_manifest_hash:{conversation_manifest.get('manifest_hash', '')}",
                f"email_attachment_manifest_hash:{attachment_manifest.get('manifest_hash', '')}",
                f"email_viewer_report_grade_validation_plan_sha256:{validation_plan.get('validation_plan_sha256', '')}",
                f"email_viewer_report_grade_ready_slot_count:{validation_plan.get('ready_slot_count', 0)}",
                f"email_viewer_report_grade_blocking_slot_count:{validation_plan.get('blocking_slot_count', 0)}",
                f"trusted_diff_status:{trusted_diff.get('status', 'missing')}",
            ],
        )
    ]


def build_email_conversation_trusted_diff(
    rapid_threads: Sequence[Mapping[str, object]],
    trusted_threads: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str,
    comparison_id: str = "email-viewer-trusted-thread-export",
) -> dict[str, object]:
    rapid_index = {_email_thread_diff_key(row): _email_thread_diff_values(row) for row in rapid_threads}
    trusted_index = {_email_thread_diff_key(row): _email_thread_diff_values(row) for row in trusted_threads}
    return build_viewer_trusted_diff_result(
        profile_version="email-viewer-trusted-thread-export-v1",
        comparison_id=comparison_id,
        rapid_index=rapid_index,
        trusted_index=trusted_index,
        trusted_tool=trusted_tool,
        accepted_tools=EMAIL_VIEWER_TRUSTED_TOOLS,
        blocker_id=EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
        compare_fields=("subject", "message_count", "participants_sha256", "message_order_sha256", "attachment_count"),
    )
