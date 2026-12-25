"""Bounded EML / MBOX reading and per-message summaries."""

from __future__ import annotations

import email
import hashlib
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlparse

from ....artifacts.email import (
    attachment_payloads,
    email_date_to_utc,
    message_body_parts,
    unknown_body_charsets,
)
from ....artifacts.email.message_parts import attachment_parts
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

TRUNCATED_HASH_BASIS = "truncated-preview"


class EmailSource(NamedTuple):
    """A parsed message with the exact bytes it was parsed from and their offset in the source file.

    ``truncated``: ``raw`` stops before the end of the message (a read limit cut it)."""

    message: email.message.EmailMessage
    raw: bytes
    raw_offset: int
    truncated: bool = False


def cut_attachment_index(source: EmailSource) -> int:
    """The number of the attachment the read limit may have cut short; 0 when the message was read whole.

    WHY: only bytes at the end of ``raw`` are missing, and a top-down walk lists parts in their byte order
    (RFC 2046 5.1.1), so only the last attachment (an enclosed message holds its own parts) can be short."""
    return sum(1 for _ in attachment_parts(source.message)) if source.truncated else 0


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
    separators = list(re.finditer(rb"(?m)^From .*$", raw))
    starts = [0] + [match.end() for match in separators]
    ends = [match.start() for match in separators] + [len(raw)]
    messages: list[EmailSource] = []
    message_size_truncated_count = 0
    for start, end in zip(starts, ends):
        chunk = raw[start:end]
        if not chunk.strip():
            continue
        parse_chunk = chunk.lstrip(b"\r\n")
        chunk_offset = start + len(chunk) - len(parse_chunk)
        # WHY: read_bounded_email_bytes stops at EMAIL_PREVIEW_MAX_BYTES, so the last message of a longer file is cut.
        cut = bool(diagnostics["source_truncated"]) and end == len(raw)
        if len(parse_chunk) > EMAIL_PREVIEW_MESSAGE_MAX_BYTES:
            parse_chunk = parse_chunk[:EMAIL_PREVIEW_MESSAGE_MAX_BYTES]
            message_size_truncated_count += 1
            cut = True
        messages.append(EmailSource(email.message_from_bytes(parse_chunk, policy=MAIL_POLICY), parse_chunk, chunk_offset, cut))
        if len(messages) >= EMAIL_PREVIEW_MESSAGE_LIMIT:
            break
    diagnostics.update(
        {
            "parse_mode": "bounded-mbox",
            "message_limit": EMAIL_PREVIEW_MESSAGE_LIMIT,
            "message_limit_reached": len(messages) >= EMAIL_PREVIEW_MESSAGE_LIMIT,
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
        message_truncated = False
        if len(parse_raw) > EMAIL_PREVIEW_MESSAGE_MAX_BYTES:
            parse_raw = parse_raw[:EMAIL_PREVIEW_MESSAGE_MAX_BYTES]
            message_truncated = True
        diagnostics.update(
            {
                "parse_mode": "bounded-eml",
                "message_limit": 1,
                "message_limit_reached": False,
                "max_message_bytes": EMAIL_PREVIEW_MESSAGE_MAX_BYTES,
                "message_size_truncated_count": 1 if diagnostics.get("source_truncated") or message_truncated else 0,
                "parsed_message_count": 1,
            }
        )
        truncated = bool(diagnostics.get("source_truncated")) or message_truncated
        return [EmailSource(email.message_from_bytes(parse_raw, policy=MAIL_POLICY), parse_raw, 0, truncated)], diagnostics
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
    The attachment the read limit cut short (:func:`cut_attachment_index`) is ``truncated``: it has no size or
    hash here, as hash_basis ``truncated-preview`` says; the attachment export reads it whole.
    Subject and body are masked as the file's text is (:func:`~rapidtriage.core.docs.redact_document_text`),
    before the body preview is cut."""
    message = source.message
    attachments = []
    cut_index = cut_attachment_index(source)
    for attachment_index, (part, payload, provenance) in enumerate(
        attachment_payloads(message, raw=source.raw, raw_offset=source.raw_offset), start=1
    ):
        cut = attachment_index == cut_index
        enclosed = enclosed_files(
            part_attachment(part.get_filename() or "", part.get_content_type(), payload),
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
                "size": None if cut else len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload and not cut else "",
                **provenance,
                **({"hash_basis": TRUNCATED_HASH_BASIS, "truncated": True} if cut else {}),
                "exportable": not cut and len(payload) <= EMAIL_ATTACHMENT_EXPORT_MAX_BYTES,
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
        "attachments": attachments[:20],
        "attachment_count": len(attachments),
        "body_preview": body[:EMAIL_BODY_PREVIEW_CHARS],
        "body_truncated": len(body) > EMAIL_BODY_PREVIEW_CHARS,
        **unknown_body_charsets(message),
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
