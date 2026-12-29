"""MBOX reading and cloud mail row normalization."""

from __future__ import annotations

import email
import re
from collections.abc import Mapping

from ...core.mail_decoding import MAIL_POLICY, missing_end, part_text
from .._shared import mapping_field, optional_text, sha256_text
from .._written_time import DayMonthOrder
from ..email.message_parts import (
    attachment_parts,
    message_body_parts,
    unknown_body_charsets,
)
from ..email.values import strip_html
from .classification import service_from_path
from .row_checks import cloud_blockers, cloud_text_risk_flags, cloud_validation_checks
from .values import cloud_columns, cloud_time_fields, first_value, flag_value

# WHY: format of a Microsoft Graph message: createdDateTime is when the mailbox item was made, which a migration sets anew.
MAIL_TIME_KINDS = {
    "sentDateTime": "sent", "date": "sent", "time": "recorded", "timestamp": "recorded",
    "receivedDateTime": "received", "createdDateTime": "mailbox-item-created",
}


def mbox_message_row(raw: bytes) -> dict[str, object]:
    message = email.message_from_bytes(raw, policy=MAIL_POLICY)
    return {
        "subject": optional_text(message.get("subject", "")),
        "from": optional_text(message.get("from", "")),
        "to": optional_text(message.get("to", "")),
        "cc": optional_text(message.get("cc", "")),
        "bcc": optional_text(message.get("bcc", "")),
        "date": optional_text(message.get("date", "")),
        "messageId": optional_text(message.get("message-id", "")),
        "inReplyTo": optional_text(message.get("in-reply-to", "")),
        "references": optional_text(message.get("references", "")),
        "replyTo": optional_text(message.get("reply-to", "")),
        "returnPath": optional_text(message.get("return-path", "")),
        "authenticationResults": optional_text(message.get("authentication-results", "")),
        "receivedHeaders": "\n".join(optional_text(value) for value in message.get_all("received") or [])[:4000],
        "gmailThreadProfile": gmail_thread_profile(message),
        "body": extract_email_text_body(message),
        **unknown_body_charsets(message),
        "attachmentCount": count_email_attachments(message),
        "endMissing": missing_end(message, raw)[0],
    }


def extract_email_text_body(message: email.message.Message) -> str:
    """Join body sections in MIME order, selecting one rendition of each alternative."""
    allowed = {id(part) for part in message_body_parts(message)}

    def render(part: email.message.Message) -> str:
        if id(part) in allowed:
            text = optional_text(part_text(part))
            return strip_html(text) if part.get_content_type() == "text/html" else text
        if not part.is_multipart() or part.get_content_maintype() == "message" or part.get_content_disposition() == "attachment":
            return ""
        children = part.get_payload()
        if part.get_content_type() == "multipart/alternative":
            for child in sorted(children, key=lambda child: child.get_content_type() != "text/plain"):
                if (text := render(child)).strip():
                    return text
            return ""
        return "\n".join(text for child in children if (text := render(child)).strip())

    return render(message)


def count_email_attachments(message: email.message.Message) -> int:
    return sum(1 for _part in attachment_parts(message))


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


def mail_party(value: object) -> str:
    """Address text of a sender or recipient list; Graph writes ``{"emailAddress": {"name": …, "address": …}}``."""
    if isinstance(value, (list, tuple)):
        return ", ".join(filter(None, map(mail_party, value)))
    if not isinstance(value, Mapping):
        return optional_text(value)
    party = mapping_field(value, "emailAddress") or value
    name = optional_text(first_value(party, ("name", "displayName")))
    address = optional_text(first_value(party, ("address", "email", "mail", "userPrincipalName")))
    return f"{name} <{address}>" if name and address and name != address else address or name


def html_or_text_body(value: object) -> str:
    """Text of a body cell; Graph writes ``{"contentType": "html" | "text", "content": …}``."""
    if not isinstance(value, Mapping):
        return optional_text(value)
    text = optional_text(value.get("content"))
    return strip_html(text) if optional_text(value.get("contentType")).lower() == "html" else text


def _mail_time_role(row: Mapping[str, object], key: str) -> dict[str, str]:
    # WHY: provenance: only a mailbox message (mbox) shows the Date header itself; a column of an export is the exporter's.
    return {"timestamp_source": "date_header" if key == "date" and row.get("gmailThreadProfile") else key, "timestamp_kind": MAIL_TIME_KINDS[key]}


def recorded_mail_time_role(raw: object, written: object) -> dict[str, str]:
    """What the time ``written`` of a saved row is, by the column of its source row ``raw`` that holds it."""
    row = cloud_columns(raw, "mail") if isinstance(raw, Mapping) else {}
    key = next((key for key in MAIL_TIME_KINDS if optional_text(first_value(row, (key,))) == written), "")
    return _mail_time_role(row, key) if key else {"timestamp_kind": "recorded"}


def mail_time_fields(row: Mapping[str, object], order: DayMonthOrder | None = None) -> dict[str, str]:
    unread = None
    for key in MAIL_TIME_KINDS:
        value = first_value(row, (key,))
        if value:
            fields = cloud_time_fields(value, order)
            if "timestamp_status" in fields and "timestamp_timezone" not in fields:
                role = _mail_time_role(row, key)
                unread = unread or {"timestamp_raw": optional_text(value), **fields, **role, **({"date": fields["timestamp"]} if role["timestamp_source"] == "date_header" else {})}
                continue
            fields.update(_mail_time_role(row, key))
            if fields["timestamp_source"] == "date_header" and fields["timestamp"]:
                fields["date"] = fields["timestamp"]
                if "timestamp_timezone" in fields:
                    fields["date_timezone"] = fields["timestamp_timezone"]
            received = cloud_time_fields(first_value(row, ("receivedDateTime",)), order)
            if received["timestamp"]:
                fields["delivery_time"] = received["timestamp"]
                if "timestamp_timezone" in received:
                    fields["delivery_time_timezone"] = received["timestamp_timezone"]
            # WHY: The timestamp in the message can differ from the time in the export column.
            stated = {"date": unread["date"]} if unread and "date" in unread and "date" not in fields else {}
            return {"timestamp_raw": optional_text(value), **fields, **stated}
    return unread or {"timestamp": ""}


def mail_attachment_fields(row: Mapping[str, object]) -> dict[str, object]:
    """The number of attachments when the row states it; a yes/no or names only say that there are some."""
    value = first_value(row, ("attachmentCount", "attachments"))
    if isinstance(value, (list, tuple)):
        return {"attachment_count": str(len(value))}
    text = optional_text(value).strip()
    if text.isdecimal():
        return {"attachment_count": text}
    stated = text or first_value(row, ("hasAttachments",))
    flag = flag_value(stated)
    if flag is None and not text:
        return {"attachment_count": ""}
    fields: dict[str, object] = {"attachment_count": "", "has_attachments": flag is not False}
    if flag is None:
        fields["attachment_names_text"] = text[:1000]
    return fields


def normalize_cloud_mail(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    source_row = row
    row = cloud_columns(row, "mail")
    subject = optional_text(first_value(row, ("subject", "Subject", "title")))
    body = ""
    for key in ("body", "snippet", "text", "plainText", "bodyPreview"):
        body = html_or_text_body(first_value(row, (key,)))
        if body.strip():
            break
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
        **mail_time_fields(row, order),
        "subject": subject,
        "from": mail_party(first_value(row, ("from", "sender", "senderEmailAddress"))),
        "to": mail_party(first_value(row, ("to", "recipients", "toRecipients"))),
        "cc": mail_party(first_value(row, ("cc", "ccRecipients"))),
        "bcc": mail_party(first_value(row, ("bcc", "bccRecipients"))),
        # WHY: row schema readpst writes; the email.* header rules read these fields. Only mail that carries the headers (mbox) states them.
        **{
            key: value
            for key, value in (
                ("reply_to", mail_party(first_value(row, ("replyTo",)))),
                ("return_path", optional_text(first_value(row, ("returnPath",)))),
                ("authentication_results", optional_text(first_value(row, ("authenticationResults",)))),
                ("received", optional_text(first_value(row, ("receivedHeaders",)))),
            )
            if value
        },
        "message_id": optional_text(first_value(row, ("internetMessageId", "messageId", "id"))),
        "thread_root_id": optional_text(thread_profile.get("thread_root_id")),
        "thread_parent_id": optional_text(thread_profile.get("thread_parent_id")),
        "normalized_thread_subject": optional_text(thread_profile.get("normalized_subject")),
        "gmail_thread_profile": dict(thread_profile),
        "body_preview": body[:1000],
        "body_sha256": sha256_text(body) if body else "",
        **({"body_unknown_charsets": row["body_unknown_charsets"]} if row.get("body_unknown_charsets") else {}),
        **mail_attachment_fields(row),
        "risk_flags": cloud_text_risk_flags(subject, body) + (["provider-archive-embedded-mail"] if archive_fields else []),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-mail"),
        **archive_fields,
        "raw": dict(source_row),
    }
