"""MBOX reading and cloud mail row normalization."""

from __future__ import annotations

import email
import re
from collections.abc import Mapping

from ...core.mail_decoding import MAIL_POLICY, part_content
from .._shared import mapping_field, optional_text, sha256_text
from ..email.message_parts import message_body_parts
from ..email.values import strip_html
from .classification import service_from_path
from .constants import CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT
from .row_checks import cloud_blockers, cloud_text_risk_flags, cloud_validation_checks
from .values import first_value, normalize_timestamp


def extract_mbox_message_rows(data: bytes) -> list[Mapping[str, object]]:
    rows: list[Mapping[str, object]] = []
    chunks = re.split(rb"\n(?=From [^\n]+\n)", data)
    for chunk in chunks[:CLOUD_ARCHIVE_MBOX_MESSAGE_LIMIT]:
        if chunk.startswith(b"From "):
            chunk = chunk.split(b"\n", 1)[1] if b"\n" in chunk else b""
        if not chunk.strip():
            continue
        message = email.message_from_bytes(chunk, policy=MAIL_POLICY)
        rows.append(
            {
                "subject": optional_text(message.get("subject", "")),
                "from": optional_text(message.get("from", "")),
                "to": optional_text(message.get("to", "")),
                "date": optional_text(message.get("date", "")),
                "messageId": optional_text(message.get("message-id", "")),
                "inReplyTo": optional_text(message.get("in-reply-to", "")),
                "references": optional_text(message.get("references", "")),
                "gmailThreadProfile": gmail_thread_profile(message),
                "body": extract_email_text_body(message),
                "attachmentCount": count_email_attachments(message),
            }
        )
    return rows


def extract_email_text_body(message: email.message.Message) -> str:
    """The first text/plain part of the message's own body that has text, else its HTML part without markup."""
    if message.is_multipart():
        parts = list(message_body_parts(message))
    else:
        parts = [message] if message.get_content_type() in {"text/plain", "text/html"} else []
    for content_type in ("text/plain", "text/html"):
        for part in parts:
            if part.get_content_type() != content_type:
                continue
            try:
                text = optional_text(part_content(part))
            except (LookupError, UnicodeDecodeError, AttributeError):
                text = decode_email_payload(part.get_payload(decode=True))
            if content_type == "text/html":
                text = strip_html(text)
            if text.strip():
                return text
    return ""


def decode_email_payload(payload: object) -> str:
    if isinstance(payload, bytes):
        return payload.decode("utf-8", errors="replace")
    if isinstance(payload, str):
        return payload
    return ""


def count_email_attachments(message: email.message.Message) -> int:
    count = 0
    for part in message.walk():
        content_disposition = str(part.get("content-disposition", "")).lower()
        filename = part.get_filename()
        if "attachment" in content_disposition or filename:
            count += 1
    return count


def gmail_thread_profile(message: email.message.Message) -> dict[str, object]:
    message_id = optional_text(message.get("message-id", ""))
    in_reply_to = optional_text(message.get("in-reply-to", ""))
    references = parse_message_references(optional_text(message.get("references", "")))
    thread_root_id = references[0] if references else in_reply_to or message_id
    normalized_subject = normalize_mail_thread_subject(optional_text(message.get("subject", "")))
    return {
        "profile_version": "gmail-takeout-thread-profile-v1",
        "message_id": message_id,
        "thread_root_id": thread_root_id,
        "thread_parent_id": in_reply_to,
        "reference_count": len(references),
        "references": references[:10],
        "normalized_subject": normalized_subject,
        "thread_link_status": "reply-linked" if in_reply_to or references else "single-message-or-root",
        "thread_validation_status": "provider-export-or-known-answer-required",
        "required_before_report": [
            "compare thread_root_id and references against Gmail native export or provider API where available",
            "validate duplicate suppression and timezone semantics before reporting a complete conversation",
        ],
    }


def parse_message_references(value: str) -> list[str]:
    return re.findall(r"<[^>\s]+>", value or "")


def normalize_mail_thread_subject(subject: str) -> str:
    text = optional_text(subject)
    while True:
        next_text = re.sub(r"^\s*(?:re|fw|fwd)\s*:\s*", "", text, flags=re.IGNORECASE)
        if next_text == text:
            return next_text.strip()
        text = next_text


def normalize_cloud_mail(row: Mapping[str, object], *, source_path: str) -> dict[str, object]:
    subject = optional_text(first_value(row, ("subject", "Subject", "title")))
    body = optional_text(first_value(row, ("body", "snippet", "text", "plainText", "bodyPreview")))
    thread_profile = mapping_field(row, "gmailThreadProfile")
    archive_fields = {
        key: row[key]
        for key in (
            "source_format",
            "archive_entry_name",
            "archive_entry_index",
            "archive_entry_crc32",
            "archive_entry_size",
            "archive_entry_modified_at",
            "archive_message_index",
        )
        if key in row
    }
    validation_checks = cloud_validation_checks(row, required=("subject", "from", "date", "receivedDateTime"))
    if thread_profile:
        validation_checks.update(
            {
                "gmail_thread_profile_emitted": True,
                "gmail_thread_root_present": bool(thread_profile.get("thread_root_id")),
                "gmail_thread_subject_normalized": bool(thread_profile.get("normalized_subject")),
            }
        )
    if archive_fields:
        validation_checks.update(
            {
                "archive_embedded_row": True,
                "archive_entry_name_present": bool(archive_fields.get("archive_entry_name")),
                "archive_entry_crc32_present": bool(archive_fields.get("archive_entry_crc32")),
                "bounded_archive_entry_parse": True,
            }
        )
    return {
        "service": service_from_path(source_path, default="gmail-takeout" if "takeout" in source_path.lower() else "cloud-mail"),
        "event_type": "mail",
        "timestamp": normalize_timestamp(first_value(row, ("date", "time", "timestamp", "createdDateTime", "receivedDateTime", "sentDateTime"))),
        "subject": subject,
        "from": optional_text(first_value(row, ("from", "sender", "senderEmailAddress"))),
        "to": optional_text(first_value(row, ("to", "recipients", "toRecipients"))),
        "message_id": optional_text(first_value(row, ("messageId", "messageid", "id", "internetMessageId"))),
        "thread_root_id": optional_text(thread_profile.get("thread_root_id")),
        "thread_parent_id": optional_text(thread_profile.get("thread_parent_id")),
        "normalized_thread_subject": optional_text(thread_profile.get("normalized_subject")),
        "gmail_thread_profile": dict(thread_profile),
        "body_preview": body[:1000],
        "body_sha256": sha256_text(body) if body else "",
        "attachment_count": optional_text(first_value(row, ("attachmentCount", "attachments", "hasAttachments"))),
        "risk_flags": cloud_text_risk_flags(subject, body) + (["provider-archive-embedded-mail"] if archive_fields else []),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-mail"),
        **archive_fields,
        "raw": dict(row),
    }
