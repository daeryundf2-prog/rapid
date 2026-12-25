"""Email source preview."""

from __future__ import annotations

from pathlib import Path

from ..constants import (
    EMAIL_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MESSAGE_LIMIT,
    EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
)
from ..viewer_core import structured_viewer_metadata
from .conversation import build_email_conversation_viewer, build_email_threads
from .messages import read_email_messages_with_diagnostics, summarize_email_message


def build_email_preview(source_path: Path, suffix: str) -> dict[str, object]:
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
    text = "\n\n".join(item["body_preview"] for item in summaries if item.get("body_preview"))
    parse_truncated = bool(
        diagnostics.get("source_truncated")
        or diagnostics.get("message_limit_reached")
        or diagnostics.get("message_size_truncated_count")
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
            "threads": threads,
            "conversation_view": conversation,
            "thread_count": len(threads),
            "truncated": parse_truncated,
        },
    }
