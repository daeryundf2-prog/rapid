"""Mail messages, mailboxes and Outlook containers: records, attachments and review evidence."""

from __future__ import annotations

from .constants import (
    EMAIL_FORMAT_PROFILES,
    EMAIL_REQUIRED_TOOLS_BY_FORMAT,
    EMAIL_TRUSTED_DIFF_TOOLS,
)
from .message_parts import (
    attachment_payloads,
    attachment_summaries,
    email_date_to_utc,
    incomplete_fields,
    message_body_parts,
    unknown_body_charsets,
)
from .provider import EmailArtifactsProvider
from .sources import collect_mbox, is_maildir_message, plausible_mbox_name

__all__ = [
    "EMAIL_FORMAT_PROFILES",
    "EMAIL_REQUIRED_TOOLS_BY_FORMAT",
    "EMAIL_TRUSTED_DIFF_TOOLS",
    "EmailArtifactsProvider",
    "attachment_payloads",
    "attachment_summaries",
    "collect_mbox",
    "email_date_to_utc",
    "incomplete_fields",
    "is_maildir_message",
    "message_body_parts",
    "plausible_mbox_name",
    "unknown_body_charsets",
]
