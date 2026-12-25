"""Citation package of one email attachment."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from pathlib import Path

from fastapi import HTTPException

from ....artifacts.email import attachment_payloads
from ..constants import EMAIL_ATTACHMENT_EXPORT_MAX_BYTES
from ..helpers import compute_hashes_for_bytes
from .messages import read_email_messages_with_diagnostics


def build_email_attachment_package(
    *,
    run_id: str,
    source_path: Path,
    suffix: str,
    message_index: int,
    attachment_index: int,
    include_content: bool,
    stored: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """``stored``: size and SHA-256 of an attachment ``source_path`` holds only as an empty part."""
    try:
        sources, diagnostics = read_email_messages_with_diagnostics(source_path, suffix)
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Email attachment package failed: {exc}") from exc
    if message_index > len(sources):
        detail = (
            "message_index not found within bounded email parse"
            if diagnostics.get("source_truncated") or diagnostics.get("message_limit_reached")
            else "message_index not found"
        )
        raise HTTPException(status_code=404, detail=detail)
    source = sources[message_index - 1]
    message = source.message
    attachments = attachment_payloads(message, raw=source.raw, raw_offset=source.raw_offset)
    if attachment_index > len(attachments):
        raise HTTPException(status_code=404, detail="attachment_index not found")
    part, payload, provenance = attachments[attachment_index - 1]
    hashes = compute_hashes_for_bytes(payload) if stored is None else {"sha256": str(stored["sha256"])}
    size = len(payload) if stored is None else int(str(stored["size"]))
    content_b64 = ""
    content_status = "not-requested"
    if include_content:
        if size > EMAIL_ATTACHMENT_EXPORT_MAX_BYTES:
            content_status = "too-large"
        else:
            content_b64 = base64.b64encode(payload).decode("ascii")
            content_status = "included-base64"
    citation_id = hashlib.sha256(
        f"{run_id}|{source_path}|{message_index}|{attachment_index}|{hashes['sha256']}".encode("utf-8", "surrogatepass")
    ).hexdigest()[:16]
    return {
        "command": "source-email-attachment",
        "profile_version": "email-attachment-package-v1",
        "citation_id": citation_id,
        "path": str(source_path),
        "name": source_path.name,
        "message_index": message_index,
        "attachment_index": attachment_index,
        "filename": part.get_filename() or "",
        "content_type": part.get_content_type(),
        "content_id": str(part.get("content-id") or ""),
        "size": size,
        "hashes": hashes,
        **provenance,
        "content_status": content_status,
        "content_base64": content_b64,
        "max_inline_content_bytes": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
        "email_parse_diagnostics": diagnostics,
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; message_index={message_index}; attachment_index={attachment_index}; "
                f"filename={part.get_filename() or ''}; size={size}; sha256={hashes['sha256']}; citation_id={citation_id}"
            ),
            "redacts_full_path": True,
        },
    }
