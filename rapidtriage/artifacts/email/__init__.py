"""Mail messages, mailboxes and Outlook containers: records, attachments and review evidence."""

from __future__ import annotations

from .._shared import read_prefix, sha256_text
from .constants import (
    EMAIL_FORMAT_PROFILES,
    EMAIL_REQUIRED_TOOLS_BY_FORMAT,
    EMAIL_TRUSTED_DIFF_TOOLS,
)
from .message_parts import (
    attachment_payloads,
    attachment_summaries,
    email_date_to_utc,
    message_body_parts,
    unknown_body_charsets,
)
from .provider import EmailArtifactsProvider
from .reportability import email_core_accuracy_gates
from .sources import collect_mbox, is_maildir_message, plausible_mbox_name
from .trusted_diff import build_email_trusted_diff

__all__ = [
    "EMAIL_FORMAT_PROFILES",
    "EMAIL_REQUIRED_TOOLS_BY_FORMAT",
    "EMAIL_TRUSTED_DIFF_TOOLS",
    "EmailArtifactsProvider",
    "attachment_payloads",
    "attachment_summaries",
    "build_email_trusted_diff",
    "collect_mbox",
    "email_core_accuracy_gates",
    "email_date_to_utc",
    "is_maildir_message",
    "message_body_parts",
    "plausible_mbox_name",
    "read_prefix",
    "sha256_text",
    "unknown_body_charsets",
]
