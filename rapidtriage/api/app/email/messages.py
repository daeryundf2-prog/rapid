"""Bounded EML / MBOX reading and per-message summaries."""

from __future__ import annotations

import email
import hashlib
import io
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import cached_property
from pathlib import Path
from urllib.parse import urlparse

from ....artifacts._mbox import MESSAGE_PARSE_ERRORS, MboxReader
from ....artifacts.email import (
    attachment_payloads,
    email_date_to_utc,
    incomplete_fields,
    message_body_parts,
    unknown_body_charsets,
)
from ....core.docs import redact_document_text
from ....core.mail_decoding import MAIL_POLICY, parse_mail_date, part_text
from ..constants import (
    EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
    EMAIL_BODY_PREVIEW_CHARS,
    EMAIL_PREVIEW_MAX_BYTES,
    EMAIL_PREVIEW_MESSAGE_LIMIT,
    EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
)
from .enclosed import enclosed_files, part_attachment


@dataclass(frozen=True)
class EmailSource:
    """Parse each mailbox entry independently, after assigning its original ordinal."""

    raw: bytes
    raw_offset: int
    truncated: bool = False

    @cached_property
    def message(self) -> email.message.EmailMessage:
        return email.message_from_bytes(self.raw, policy=MAIL_POLICY)

    def attachments(self) -> list[tuple[email.message.EmailMessage, bytes, dict[str, object]]]:
        return attachment_payloads(self.message, raw=self.raw, raw_offset=self.raw_offset, truncated=self.truncated)


def read_bounded_email_bytes(source_path: Path, *, max_bytes: int | None = None) -> tuple[bytes, dict[str, object]]:
    max_bytes = EMAIL_PREVIEW_MAX_BYTES if max_bytes is None else max_bytes
    stat = source_path.stat()
    with source_path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    source_truncated = len(raw) > max_bytes or stat.st_size > max_bytes
    if len(raw) > max_bytes:
        raw = raw[:max_bytes]
    diagnostics = {
        "source_size": stat.st_size,
        "max_input_bytes": max_bytes,
        "source_truncated": source_truncated,
        "bytes_read": len(raw),
    }
    return raw, diagnostics


def parse_mbox_messages_with_diagnostics(source_path: Path) -> tuple[list[EmailSource], dict[str, object]]:
    raw, diagnostics = read_bounded_email_bytes(source_path)
    messages: list[EmailSource] = []
    message_size_truncated_count = 0
    reader = MboxReader(io.BytesIO(raw), message_limit=EMAIL_PREVIEW_MESSAGE_LIMIT, max_bytes=EMAIL_PREVIEW_MESSAGE_MAX_BYTES)
    for record in reader:
        truncated = record.truncated or bool(diagnostics["source_truncated"] and record.offset + record.size == len(raw))
        if truncated:
            message_size_truncated_count += 1
        messages.append(EmailSource(record.raw, record.offset, truncated))
    diagnostics.update(
        {
            "parse_mode": "bounded-mbox",
            "message_limit": EMAIL_PREVIEW_MESSAGE_LIMIT,
            "message_limit_reached": reader.total > reader.read,
            "max_message_bytes": EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
            "message_size_truncated_count": message_size_truncated_count,
            "parsed_message_count": len(messages),
        }
    )
    return messages, diagnostics


def read_email_messages_with_diagnostics(source_path: Path, suffix: str) -> tuple[list[EmailSource], dict[str, object]]:
    if suffix == ".eml":
        raw, diagnostics = read_bounded_email_bytes(source_path)
        parse_raw = raw
        message_truncated = bool(diagnostics["source_truncated"])
        if len(parse_raw) > EMAIL_PREVIEW_MESSAGE_MAX_BYTES:
            parse_raw = parse_raw[:EMAIL_PREVIEW_MESSAGE_MAX_BYTES]
            message_truncated = True
        diagnostics.update(
            {
                "parse_mode": "bounded-eml",
                "message_limit": 1,
                "message_limit_reached": False,
                "max_message_bytes": EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
                "message_size_truncated_count": int(message_truncated),
                "parsed_message_count": 1,
            }
        )
        return [EmailSource(parse_raw, 0, message_truncated)], diagnostics
    return parse_mbox_messages_with_diagnostics(source_path)


# A URL in a mail body: RFC 3986 characters only, so prose glued to it (Korean particles such as
# "…입니다", quotes, brackets) stops the match. Percent-encoded IRIs stay whole.
_BODY_URL = re.compile(r"https?://[A-Za-z0-9\-._~:/?#@!$&*+,;=%]+", re.IGNORECASE)
#: Links listed per message; a body full of them is a lead, not a list to render in full.
MAX_SHARE_LINKS_PER_MESSAGE = 20


def body_share_links(body: str) -> list[dict[str, str]]:
    """Cloud-storage links in a mail body: ``[{url, host, label}]``, in the order they appear.

    "메일유출" asks when a drive link went out. The hosts are the catalogue's ``cloud`` class
    (``core/derived/url_classes.yaml``), so Drive · OneDrive · Dropbox · MEGA · WeTransfer · 네이버
    MYBOX stay in one list. A link is a lead, never a finding: the body is quoted beside it.
    """
    if not body:
        return []
    try:
        from ....core.derived.url_classes import load_url_classes

        classes = load_url_classes()
    except (OSError, ValueError, ModuleNotFoundError):
        # A missing or malformed catalogue must not take the whole mail preview down with it.
        return []
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    # Lines quoted from an earlier message ("> …") carry that message's links, not this sender's:
    # a link is attributed only to the message that contains it unquoted.
    own_text = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith(">"))
    for match in _BODY_URL.finditer(own_text):
        url = match.group(0).rstrip(".,;:!?")
        host = urlparse(url).hostname or ""
        if not host or classes.classify(host) != "cloud":
            continue
        if url in seen:
            continue
        seen.add(url)
        found.append({"url": url, "host": host.lower()})
        if len(found) >= MAX_SHARE_LINKS_PER_MESSAGE:
            break
    return found


def summarize_email_message(source: EmailSource, index: int, *, source_path: Path) -> dict[str, object]:
    """Attachments are numbered exactly like the collector row (``attachment_payloads``), so attachment
    ``index`` k here, in the collector row and in the source-email-attachment export are the same bytes.
    Subject and body are masked as the file's text is (:func:`~rapidtriage.core.docs.redact_document_text`),
    before the body preview is cut."""
    try:
        return _message_summary(source, index, source_path)
    except MESSAGE_PARSE_ERRORS as exc:
        return {
            "index": index,
            "message_incomplete": True,
            "message_incomplete_note_ko": f"{index}번째 메일을 해석하지 못했습니다({type(exc).__name__}). 원본을 확인하세요.",
            "source_offset": source.raw_offset,
            "attachments": [],
        }


def _message_summary(source: EmailSource, index: int, source_path: Path) -> dict[str, object]:
    message = source.message
    attachments = []
    for attachment_index, (part, payload, provenance) in enumerate(source.attachments(), start=1):
        enclosed = enclosed_files(
            part_attachment(part, payload),
            attachment_index,
            message_limit=EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
        )
        attachments.append(
            {
                **({"enclosed_attachments": enclosed} if enclosed else {}),
                "index": attachment_index,
                "filename": part.get_filename() or "",
                "content_type": part.get_content_type(),
                "content_id": str(part.get("content-id") or ""),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
                **provenance,
                "exportable": len(payload) <= EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
                "export_limit": EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
            }
        )
    body_parts = []
    for part in message_body_parts(message):
        try:
            body_parts.append(part_text(part))
        except (LookupError, UnicodeDecodeError):
            continue
    raw_body = "\n".join(str(part) for part in body_parts)
    raw_subject = str(message.get("subject") or "")
    body = redact_document_text(source_path, raw_body)
    subject = redact_document_text(source_path, raw_subject)
    return {
        "index": index,
        "subject": subject,
        "from": str(message.get("from") or ""),
        "to": str(message.get("to") or ""),
        "cc": str(message.get("cc") or ""),
        # A Bcc header survives in the sender's own copy: who else got it is the question a
        # leak case asks first, and the header was parsed away before the viewer saw it.
        "bcc": str(message.get("bcc") or ""),
        "date": str(message.get("date") or ""),
        # WHY: the console converts this UTC timestamp; without an offset the header names no time zone (RFC 5322 3.3).
        "date_iso": email_date_to_utc(str(message.get("date") or "")),
        "message_id": str(message.get("message-id") or ""),
        "in_reply_to": str(message.get("in-reply-to") or ""),
        "references": str(message.get("references") or ""),
        "attachments": attachments,
        "attachment_count": len(attachments),
        "body_preview": body[:EMAIL_BODY_PREVIEW_CHARS],
        "body_truncated": len(body) > EMAIL_BODY_PREVIEW_CHARS,
        **unknown_body_charsets(message),
        **incomplete_fields(message, attachments, source.raw),
        "body_redacted": body != raw_body or subject != raw_subject,
        # 드라이브 링크가 언제 나갔는지: cloud-storage URLs in the body, with the message's own
        # date right next to them. The host list is the catalogue's (core/derived/url_classes.yaml),
        # not a second list to keep in step.
        "share_links": body_share_links(body),
    }


def parsed_message_date(message: Mapping[str, object]) -> datetime | None:
    """The Date header as an aware datetime (a zone-less date is read as UTC), or None."""
    raw = str(message.get("date") or "").strip()
    if not raw:
        return None
    parsed = parse_mail_date(raw)
    if parsed is None:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
