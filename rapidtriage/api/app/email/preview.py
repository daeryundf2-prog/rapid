"""Email source preview."""

from __future__ import annotations

from pathlib import Path

from ..constants import (
    EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
    EMAIL_BODY_PREVIEW_CHARS,
    EMAIL_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MESSAGE_LIMIT,
    EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
    EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
    EMAIL_VIEWER_TRUSTED_TOOLS,
    VIEWER_WORKFLOW_GAP_IDS,
)
from ..viewer_core import (
    source_viewer_component_assessment,
    structured_viewer_metadata,
    viewer_workflow_commercial_uplift_evidence,
)
from .attachments import email_attachment_package_profile
from .conversation import (
    build_email_conversation_manifest,
    build_email_conversation_viewer,
    build_email_threads,
)
from .messages import read_email_messages_with_diagnostics, summarize_email_message
from .report_grade import (
    build_email_viewer_report_grade_validation_plan,
    email_viewer_core_accuracy_gates,
)


def build_email_preview(source_path: Path, suffix: str, *, run_id: str | None = None) -> dict[str, object]:
    try:
        sources, diagnostics = read_email_messages_with_diagnostics(source_path, suffix)
    except OSError as exc:
        return {
            "preview_type": "binary",
            "message": f"Email preview failed: {exc}",
            "viewer_metadata": structured_viewer_metadata("email", "bounded-email-parse", "parse-failed"),
            "email": {"error": str(exc)},
        }
    summaries = [
        summarize_email_message(source, index, source_path=source_path) for index, source in enumerate(sources, start=1)
    ]
    threads = build_email_threads(summaries)
    conversation = build_email_conversation_viewer(summaries, threads)
    attachment_profile = email_attachment_package_profile(
        run_id=run_id,
        source_path=source_path,
        messages=summaries,
    )
    conversation_manifest = build_email_conversation_manifest(
        source_path=source_path,
        messages=summaries,
        conversation=conversation,
        attachment_profile=attachment_profile,
    )
    text = "\n\n".join(item["body_preview"] for item in summaries if item.get("body_preview"))
    parse_truncated = bool(
        diagnostics.get("source_truncated")
        or diagnostics.get("message_limit_reached")
        or diagnostics.get("message_size_truncated_count")
    )
    validation_plan = build_email_viewer_report_grade_validation_plan(
        context="email-preview",
        source_path=source_path,
        messages=summaries,
        conversation=conversation,
        conversation_manifest=conversation_manifest,
        attachment_profile=attachment_profile,
        parse_truncated=parse_truncated,
    )
    core_accuracy_gates = email_viewer_core_accuracy_gates(
        source_path=source_path,
        messages=summaries,
        conversation=conversation,
        conversation_manifest=conversation_manifest,
        validation_plan=validation_plan,
    )
    return {
        "preview_type": "email",
        "message": (
            "Email structured preview is partial because bounded parsing limits were reached."
            if parse_truncated
            else "Email structured preview is available."
        ),
        "text": text[:20000],
        "truncated": parse_truncated or len(text) > 20000,
        "redacted": any(bool(item.get("body_redacted")) for item in summaries),
        "viewer_metadata": structured_viewer_metadata(
            "email",
            "bounded-email-parse",
            "partial" if parse_truncated else "available",
        ),
        "email": {
            "message_count": len(summaries),
            "message_limit": EMAIL_PREVIEW_MESSAGE_LIMIT,
            "parse_diagnostics": diagnostics,
            "max_input_bytes": EMAIL_PREVIEW_MAX_BYTES,
            "max_message_bytes": EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
            "messages": summaries,
            "attachment_package_profile": attachment_profile,
            "threads": threads,
            "conversation_view": conversation,
            "email_conversation_manifest": conversation_manifest,
            "email_conversation_manifest_hash": conversation_manifest["manifest_hash"],
            "email_viewer_report_grade_validation_plan": validation_plan,
            "email_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
            "thread_count": len(threads),
            "truncated": parse_truncated,
            "email_conversation_viewer_assessment": source_viewer_component_assessment(
                VIEWER_WORKFLOW_GAP_IDS["email"],
                "email-conversation-viewer",
                [
                    "pst-ost-native-folder-flag-deleted-item-threading-not-implemented-in-viewer",
                    "conversation-threading-is-header-based-and-needs-mailbox-known-answer-validation",
                    "attachment-body-rendering-is-bounded-and-inventory-oriented",
                ],
            ),
            "core_accuracy_gates": core_accuracy_gates,
            "trusted_email_conversation_diff": {
                "status": "missing",
                "blocker_id": EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
                "required_tools": sorted(EMAIL_VIEWER_TRUSTED_TOOLS),
            },
            "commercial_uplift_evidence": viewer_workflow_commercial_uplift_evidence(
                item_number=55,
                component="email-conversation-viewer",
                core_accuracy_gates=core_accuracy_gates,
                blockers=[
                    "native-pst-ost-msg-conversation-view-not-implemented",
                    "deleted-mailbox-item-recovery-not-implemented",
                    "attachment-content-export-is-bounded-and-needs-trusted-mailbox-validation",
                    *(
                        ["email-source-preview-is-partial-requires-resume-or-mailbox-export-validation"]
                        if parse_truncated
                        else []
                    ),
                    "message-id-graph-validation-required",
                    EMAIL_VIEWER_TRUSTED_DIFF_BLOCKER,
                ],
                source_refs=[
                    f"source_path:{source_path}",
                    f"message_count:{len(summaries)}",
                    f"thread_count:{len(threads)}",
                    f"email_viewer_report_grade_validation_plan_sha256:{validation_plan['validation_plan_sha256']}",
                ],
                controls={
                    "message_limit": EMAIL_PREVIEW_MESSAGE_LIMIT,
                    "body_preview_chars": EMAIL_BODY_PREVIEW_CHARS,
                    "thread_count": len(threads),
                    "header_threading": True,
                    "native_pst_ost_msg": False,
                    "attachment_inventory": True,
                    "attachment_package_endpoint": True,
                    "attachment_content_export_max_bytes": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
                    "email_parse_diagnostics": diagnostics,
                    "email_conversation_manifest_hash": conversation_manifest["manifest_hash"],
                    "email_viewer_report_grade_validation_plan_present": True,
                    "email_viewer_report_grade_validation_plan_hash": validation_plan["validation_plan_sha256"],
                    "email_viewer_report_grade_ready_slot_count": validation_plan["ready_slot_count"],
                    "email_viewer_report_grade_blocking_slot_count": validation_plan["blocking_slot_count"],
                    "email_thread_hash_count": conversation_manifest["thread_hash_count"],
                    "email_message_hash_count": conversation_manifest["message_hash_count"],
                },
            ),
        },
    }
