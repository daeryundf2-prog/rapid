"""Email source viewer: bounded parsing, conversations, attachments and their evidence manifests."""

from __future__ import annotations

from .attachments import build_email_attachment_package
from .conversation import build_email_conversation_viewer, build_email_threads
from .messages import MAX_SHARE_LINKS_PER_MESSAGE, body_share_links
from .preview import build_email_preview

__all__ = [
    "MAX_SHARE_LINKS_PER_MESSAGE",
    "body_share_links",
    "build_email_attachment_package",
    "build_email_conversation_viewer",
    "build_email_preview",
    "build_email_threads",
]
