"""Email source viewer: bounded parsing, conversations, attachments and their evidence manifests."""

from __future__ import annotations

from ..constants import EMAIL_PREVIEW_MAX_BYTES, EMAIL_PREVIEW_MESSAGE_MAX_BYTES
from .attachments import (
    build_email_attachment_package,
    build_email_attachment_proof_manifest,
    email_attachment_package_profile,
)
from .conversation import (
    build_email_conversation_manifest,
    build_email_conversation_viewer,
    build_email_threads,
    email_thread_key,
    thread_sort_date,
)
from .messages import (
    MAX_SHARE_LINKS_PER_MESSAGE,
    body_share_links,
    first_email_attachment_count,
    parse_mbox_messages,
    parse_mbox_messages_with_diagnostics,
    read_bounded_email_bytes,
    read_email_messages,
    read_email_messages_with_diagnostics,
    summarize_email_message,
)
from .preview import build_email_preview
from .report_grade import (
    build_email_conversation_trusted_diff,
    build_email_viewer_report_grade_validation_plan,
    email_viewer_core_accuracy_gates,
)

__all__ = [
    "EMAIL_PREVIEW_MAX_BYTES",
    "EMAIL_PREVIEW_MESSAGE_MAX_BYTES",
    "MAX_SHARE_LINKS_PER_MESSAGE",
    "body_share_links",
    "build_email_attachment_package",
    "build_email_attachment_proof_manifest",
    "build_email_conversation_manifest",
    "build_email_conversation_trusted_diff",
    "build_email_conversation_viewer",
    "build_email_preview",
    "build_email_threads",
    "build_email_viewer_report_grade_validation_plan",
    "email_attachment_package_profile",
    "email_thread_key",
    "email_viewer_core_accuracy_gates",
    "first_email_attachment_count",
    "parse_mbox_messages",
    "parse_mbox_messages_with_diagnostics",
    "read_bounded_email_bytes",
    "read_email_messages",
    "read_email_messages_with_diagnostics",
    "summarize_email_message",
    "thread_sort_date",
]
