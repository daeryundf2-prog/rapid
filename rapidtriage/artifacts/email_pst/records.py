"""Artifact records of exported messages, attachments, appointments and contacts."""

from __future__ import annotations

import mimetypes
import re
from collections.abc import Mapping, Sequence
from email.message import EmailMessage
from pathlib import Path

from ...core.mail_times import mail_times
from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .._markup import strip_html_tags
from .._shared import open_zone_labels
from .constants import (
    ATTACHMENT_HASH_LIMIT,
    BODY_PREVIEW_CHARS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import first_value, parse_label_lines, sha256_text

# --- row builders ------------------------------------------------------------------------------


def base_details(
    *, source_path: Path, source_sha256: str, source_format: str, recovery_method: str, parser_version: str = PARSER_VERSION
) -> dict[str, object]:
    return {
        "source_path": str(source_path),
        "source_sha256": source_sha256,
        "source_format": source_format,
        "source_offset": None,
        "recovery_method": recovery_method,
        "parser_version": parser_version,
        "validation_required": True,
    }


def calendar_record(event: Mapping[str, object], *, base: Mapping[str, object], folder: str = "", item: str = "") -> ArtifactRecord:
    attendees = [str(item) for item in event.get("attendees") or [] if item]
    description = str(event.get("description") or "")
    details = {
        **base,
        "title": str(event.get("summary") or ""),
        "start": str(event.get("dtstart") or ""),
        "end": str(event.get("dtend") or ""),
        "all_day": bool(event.get("all_day")),
        "timezone": str(event.get("timezone") or ""),
        "timezone_status": str(event.get("timezone_status") or ""),
        "duration": str(event.get("duration") or ""),
        "location": str(event.get("location") or ""),
        "organizer": str(event.get("organizer") or ""),
        "attendees": attendees,
        "attendee_count": len(attendees),
        "uid": str(event.get("uid") or ""),
        "status": str(event.get("status") or ""),
        "recurrence_rule": str(event.get("rrule") or ""),
        "recurrence_exception_dates": [dict(item) for item in event.get("exdates") or []],
        "recurrence_id": dict(event.get("recurrence_id") or {}),
        "created": str(event.get("created") or ""),
        "last_modified": str(event.get("last_modified") or ""),
        "description_preview": " ".join(description.split())[:BODY_PREVIEW_CHARS],
        "description_sha256": sha256_text(description) if description else "",
        "attachment_names": [str(name) for name in event.get("attachments") or []][:20],
        "folder": folder,
        "export_item": item,
    }
    for key, name in (("dtstart", "start"), ("dtend", "end"), ("created", "created"), ("last_modified", "last_modified")):
        if event.get(f"{key}_timezone"):
            details[f"{name}_timezone"] = event[f"{key}_timezone"]
    if event.get("deleted_state"):
        details["deleted_state"] = event["deleted_state"]
    if "source_char_offset" in event:
        details["source_char_offset"] = event["source_char_offset"]
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="calendar-event",
        path=str(base["source_path"]),
        supported=True,
        details=details,
    )


def contact_record(card: Mapping[str, object], *, base: Mapping[str, object], folder: str = "", item: str = "") -> ArtifactRecord:
    emails = [str(value) for value in card.get("emails") or [] if value]
    phones = [str(value) for value in card.get("phones") or [] if value]
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="contact",
        path=str(base["source_path"]),
        supported=True,
        details={
            **base,
            "display_name": str(card.get("display_name") or ""),
            "email": emails[0] if emails else "",
            "emails": emails[:10],
            "phone": phones[0] if phones else "",
            "phones": phones[:10],
            "organization": str(card.get("organization") or ""),
            "title": str(card.get("title") or ""),
            **({"name_prefix": str(card["name_prefix"])} if card.get("name_prefix") else {}),
            "folder": folder,
            "export_item": item,
        },
    )


# WHY: only the built-in reader sees how an attachment is stored in the PST/OST or .msg format.
NATIVE_ATTACHMENT_KEYS = (
    "attach_method", "attachment_node_id", "attachment_storage", "content_id", "embedded_class", "hash_skipped_over_bytes",
    "not_stored", "ole_streams", "ole_stream_count", "read_error", "reference_path",
)  # fmt: skip


def attachment_record(attachment: Mapping[str, object], message: Mapping[str, object], *, base: Mapping[str, object]) -> ArtifactRecord:
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-attachment",
        path=str(base["source_path"]),
        supported=True,
        details={
            **base,
            "filename": attachment.get("filename", ""),
            "size": attachment.get("size"),
            "sha256": attachment.get("sha256", ""),
            "content_type": attachment.get("content_type", ""),
            **({"hash_basis": attachment["hash_basis"]} if attachment.get("hash_basis") else {}),
            **{key: attachment[key] for key in ("incomplete", "hash_scope", "incomplete_note_ko") if attachment.get(key)},
            "inline": bool(attachment.get("inline")),
            "message_id": message.get("message_id", ""),
            "message_subject": message.get("subject", ""),
            "message_date": message.get("date", ""),
            **open_zone_labels({"message_date": message.get("date")}, ("message_date",)),
            "from": message.get("from", ""),
            "to": message.get("to", ""),
            "folder": message.get("folder", ""),
            "deleted_state": message.get("deleted_state", ""),
            "export_item": message.get("export_item", ""),
            **{key: attachment[key] for key in NATIVE_ATTACHMENT_KEYS if attachment.get(key)},
            **{key: value for key, value in attachment.items() if key.startswith("enclosed_")},
        },
    )


def message_records(message: Mapping[str, object], *, base: Mapping[str, object]) -> list[ArtifactRecord]:
    details = {**base, "sent_at": message.get("date", ""), **message}
    details.update(open_zone_labels(details, ("date", "submit_time", "delivery_time", "sent_at")))
    details = dict(mail_times("email-message", details))
    records = [
        ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="email-message",
            path=str(base["source_path"]),
            supported=True,
            details=details,
        )
    ]
    records.extend(attachment_record(item, message, base=base) for item in message.get("attachments") or [])  # type: ignore[union-attr]
    return records


def body_fields(text: str, *, html: bool) -> dict[str, object]:
    clean = " ".join((strip_html_tags(text) if html else text).split())
    return {"body_preview": clean[:BODY_PREVIEW_CHARS], "body_sha256": sha256_text(text) if text else ""}


# Outlook names embedded (signature / pasted) images image001.png, image002.jpg, ...; pffexport has no
# Content-ID for them, so the name is the only hint (``inline_reason`` discloses it).
OUTLOOK_INLINE_IMAGE_RE = re.compile(r"^image\d{3}\.(?:png|jpe?g|gif|bmp)$", re.IGNORECASE)


def file_attachment(path: Path) -> dict[str, object]:
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    sha256 = str(compute_hashes(path).get("sha256", "")) if 0 < size <= ATTACHMENT_HASH_LIMIT else ""
    inline = OUTLOOK_INLINE_IMAGE_RE.match(path.name) is not None
    return {
        "filename": path.name,
        "size": size,
        "sha256": sha256,
        "content_type": mimetypes.guess_type(path.name)[0] or "",
        "inline": inline,
        **({"inline_reason": "outlook-inline-image-name"} if inline else {}),
    }


def attachment_counts(attachments: Sequence[Mapping[str, object]]) -> dict[str, int]:
    """``attachment_count`` excludes inline parts (signature images); they are counted separately."""
    inline = sum(1 for item in attachments if item.get("inline"))
    return {"attachment_count": len(attachments) - inline, "inline_attachment_count": inline}


# --- pffexport -------------------------------------------------------------------------------


def recipient_blocks(text: str) -> list[dict[str, str]]:
    """``Recipients.txt`` blocks: a ``Recipient: n`` header line or a repeated label starts a new one."""
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for label, value in parse_label_lines(text):
        header = label == "recipient" or re.fullmatch(r"recipient \d+", label) is not None
        if header or label in current:
            if current:
                blocks.append(current)
            current = {}
            if header:
                continue
        current[label] = value
    if current:
        blocks.append(current)
    return blocks


def recipient_lists(text: str) -> dict[str, list[str]]:
    """People of ``Recipients.txt`` by kind; ``originator`` is the sender, whom Outlook may also list there."""
    lists: dict[str, list[str]] = {"to": [], "cc": [], "bcc": [], "originator": []}
    for block in recipient_blocks(text):
        candidates = [block.get(label, "") for label in ("smtp address", "email address", "recipient email address", "recipient smtp address")]
        address = next((value for value in candidates if "@" in value), "") or next((value for value in candidates if value), "")
        name = first_value(block, "display name", "recipient display name")
        entry = f"{name} <{address}>" if name and address and name != address else (address or name)
        if not entry:
            continue
        kind = first_value(block, "recipient type", "type").lower()
        key = "cc" if kind in ("cc", "2") else "bcc" if kind in ("bcc", "3") else "originator" if kind in ("originator", "0") else "to"
        lists[key].append(entry)
    return lists


def read_flag_state(flags: str) -> str:
    if not flags:
        return ""
    match = re.search(r"0x([0-9a-fA-F]+)", flags)
    if match:
        return "읽음" if int(match.group(1), 16) & 0x1 else "읽지 않음"
    lowered = flags.lower()
    if "unread" in lowered:
        return "읽지 않음"
    return "읽음" if "read" in lowered else ""


def header_text(headers: EmailMessage, name: str) -> str:
    """Decoded header value; a malformed header reads as its raw text instead of raising."""
    try:
        value = headers.get(name)
    except (ValueError, LookupError, IndexError, AttributeError):
        return ""
    return str(value or "")
