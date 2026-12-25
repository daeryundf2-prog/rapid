"""Normalisation of a pffexport output folder."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from email.parser import HeaderParser
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.triage_rules.email import folder_is_deleted
from .constants import EXPORT_ITEM_LIMIT, ITEM_DIR_RE, MAX_ENCLOSED_ITEM_DEPTH
from .records import (
    attachment_counts,
    body_fields,
    calendar_record,
    contact_record,
    file_attachment,
    header_text,
    message_records,
    read_flag_state,
    recipient_lists,
)
from .values import (
    HEADER_POLICY,
    first_value,
    parse_label_lines,
    parse_tool_time,
    read_text_bounded,
    safe_folder,
    thread_index_fields,
)

MESSAGE_KINDS = ("message", "email", "item")
APPOINTMENT_KINDS = ("appointment", "meeting")
ENCLOSED_MESSAGE_FIELDS = (
    "message_id",
    "subject",
    "from",
    "to",
    "cc",
    "bcc",
    "date",
    "body_preview",
    "body_sha256",
    "attachment_count",
    "inline_attachment_count",
    "attachments",
)


def enclosed_item_attachment(attachment_dir: Path, *, depth: int) -> dict[str, object]:
    """Entry of an attached Outlook item, which pffexport writes as ``Attachment00001/Message00001`` instead of a
    file: no bytes to size or hash. Its text and attachments belong to this entry, not to the enclosing message."""
    entry: dict[str, object] = {"filename": attachment_dir.name, "size": None, "sha256": "", "content_type": "", "inline": False}
    try:
        item_dir = next((path for path in sorted(attachment_dir.iterdir()) if ITEM_DIR_RE.match(path.name) and path.is_dir()), None)
        if item_dir is None:
            return {**entry, "enclosed_item_status": "missing"}
        kind = ITEM_DIR_RE.match(item_dir.name).group("kind").lower()  # type: ignore[union-attr]
        entry["enclosed_item_kind"] = kind
        if depth >= MAX_ENCLOSED_ITEM_DEPTH:
            return {**entry, "enclosed_item_status": "depth-limited"}
        if kind in MESSAGE_KINDS:
            message = pffexport_message(item_dir, folder="", deleted="", depth=depth + 1)
            return {**entry, "enclosed_item_status": "read", "enclosed_message": {name: message[name] for name in ENCLOSED_MESSAGE_FIELDS}}
        if kind in APPOINTMENT_KINDS:
            return {**entry, "enclosed_item_status": "read", "enclosed_event": pffexport_appointment(item_dir)}
        if kind == "contact":
            return {**entry, "enclosed_item_status": "read", "enclosed_contact": pffexport_contact(item_dir)}
    except (OSError, ValueError, UnicodeError, LookupError) as exc:
        return {**entry, "enclosed_item_status": f"unreadable: {type(exc).__name__}"}
    return {**entry, "enclosed_item_status": "not-read"}


def conversation_text_fields(text: str) -> dict[str, str]:
    """``thread_id`` and ``conversation_index`` from a conversation index written as text."""
    flat = " ".join(text.split())
    # WHY: libpff export_handle.c writes ConversationIndex.txt decoded - a ``Header block:`` (timestamp and GUID that every
    # message of the conversation shares), then one ``Child block: N`` per reply - so the text before them is the thread.
    return {"thread_id": flat.partition(" Child block:")[0][:200], "conversation_index": flat[:4000]}


def pffexport_message(item_dir: Path, *, folder: str, deleted: str, depth: int = 0) -> dict[str, object]:
    fields = dict(parse_label_lines(read_text_bounded(item_dir / "OutlookHeaders.txt")))
    headers = HeaderParser(policy=HEADER_POLICY).parsestr(read_text_bounded(item_dir / "InternetHeaders.txt"))
    recipients = recipient_lists(read_text_bounded(item_dir / "Recipients.txt"))
    sender_name = first_value(fields, "sender name", "sent representing name")
    sender_address = first_value(fields, "sender email address", "sent representing email address")
    sender_smtp = first_value(fields, "sender smtp address", "sender smtp email address", "sent representing smtp address")
    address_type = first_value(fields, "sender address type", "sender email address type", "sent representing address type").upper()
    if not address_type:
        address_type = "EX" if sender_address.upper().startswith("/O=") else ("SMTP" if "@" in sender_address else "")
    # Exchange senders carry an X.500 DN (/O=EXCHANGELABS/...); prefer the SMTP sender property.
    best_address = sender_smtp if "@" in sender_smtp else sender_address
    header_from = header_text(headers, "From")
    sender = (
        header_from
        or (f"{sender_name} <{best_address}>" if sender_name and best_address else best_address or sender_name)
        or ", ".join(recipients["originator"])
    )
    body = ""
    html = False
    for name in ("Message.txt", "Message.html", "Message.rtf"):
        if (item_dir / name).is_file():
            body = read_text_bounded(item_dir / name)
            html = name == "Message.html"
            break
    attachments_dir = item_dir / "Attachments"
    attachments = (
        [
            enclosed_item_attachment(path, depth=depth) if path.is_dir() else file_attachment(path)
            for path in sorted(attachments_dir.iterdir(), key=lambda p: p.name.lower())
            if path.is_file() or path.is_dir()
        ][:200]
        if attachments_dir.is_dir()
        else []
    )
    submit = parse_tool_time(first_value(fields, "client submit time", "submit time"))
    delivery = parse_tool_time(first_value(fields, "delivery time", "message delivery time"))
    index_text = read_text_bounded(item_dir / "ConversationIndex.txt").strip()
    thread_header = header_text(headers, "Thread-Index")
    conversation = (
        conversation_text_fields(index_text) if index_text
        else thread_index_fields(thread_header) if thread_header
        else conversation_text_fields(first_value(fields, "conversation index"))
    )
    return {
        "from": str(sender or ""),
        "to": str(header_text(headers, "To") or ", ".join(recipients["to"]) or first_value(fields, "display to")),
        "cc": str(header_text(headers, "Cc") or ", ".join(recipients["cc"]) or first_value(fields, "display cc")),
        "bcc": str(header_text(headers, "Bcc") or ", ".join(recipients["bcc"]) or first_value(fields, "display bcc")),
        "subject": str(header_text(headers, "Subject") or first_value(fields, "subject", "conversation topic")),
        "date": submit or delivery or parse_tool_time(header_text(headers, "Date")),
        "submit_time": submit,
        "delivery_time": delivery,
        "folder": folder,
        "read_state": read_flag_state(first_value(fields, "flags", "message flags")),
        **conversation,
        "conversation_topic": first_value(fields, "conversation topic"),
        "message_id": str(header_text(headers, "Message-ID") or first_value(fields, "internet message identifier", "message identifier")),
        "in_reply_to": str(header_text(headers, "In-Reply-To") or ""),
        "reply_to": str(header_text(headers, "Reply-To") or ""),
        "return_path": str(header_text(headers, "Return-Path") or ""),
        "authentication_results": str(header_text(headers, "Authentication-Results") or ""),
        "received": "\n".join(str(value) for value in headers.get_all("Received") or [])[:4000],
        "address_type": "SMTP" if header_from and address_type != "EX" else address_type,
        "sender_smtp_address": sender_smtp if "@" in sender_smtp else (sender_address if "@" in sender_address else ""),
        "sender_x500_address": sender_address if sender_address.upper().startswith("/O=") else "",
        **attachment_counts(attachments),
        "attachments": attachments,
        "deleted_state": deleted,
        **body_fields(body, html=html),
    }


def pffexport_appointment(item_dir: Path) -> dict[str, object]:
    headers = dict(parse_label_lines(read_text_bounded(item_dir / "OutlookHeaders.txt")))
    fields = dict(parse_label_lines(read_text_bounded(item_dir / "Appointment.txt")))
    fields.update({key: value for key, value in parse_label_lines(read_text_bounded(item_dir / "Meeting.txt")) if key not in fields})
    recipients = recipient_lists(read_text_bounded(item_dir / "Recipients.txt"))
    body = read_text_bounded(item_dir / "Message.txt")
    return {
        "summary": first_value(fields, "subject") or first_value(headers, "subject", "conversation topic"),
        "dtstart": parse_tool_time(first_value(fields, "start time", "appointment start time", "start date")),
        "dtend": parse_tool_time(first_value(fields, "end time", "appointment end time", "end date")),
        "location": first_value(fields, "location", "appointment location"),
        "duration": first_value(fields, "duration"),
        "rrule": first_value(fields, "recurrence pattern", "recurrence"),
        "organizer": first_value(headers, "sender name", "sent representing name") or ", ".join(recipients["originator"]),
        "attendees": recipients["to"] + recipients["cc"] + recipients["bcc"],
        "description": body,
    }


def pffexport_contact(item_dir: Path) -> dict[str, object]:
    pairs = parse_label_lines(read_text_bounded(item_dir / "Contact.txt"))
    fields = dict(pairs)
    given, surname = first_value(fields, "given name"), first_value(fields, "surname")
    return {
        "display_name": first_value(fields, "display name", "file under") or " ".join(part for part in (surname, given) if part),
        "emails": [value for label, value in pairs if "email" in label and "@" in value],
        "phones": [value for label, value in pairs if ("phone" in label or "mobile" in label) and any(ch.isdigit() for ch in value)],
        "organization": first_value(fields, "company name", "company"),
        "title": first_value(fields, "job title"),
        "name_prefix": first_value(fields, "title"),
    }


def iter_item_dirs(root: Path, counts: dict[str, int] | None = None) -> Iterable[Path]:
    """Item folders (bounded by ``EXPORT_ITEM_LIMIT`` across calls sharing ``counts``; ``counts["truncated"]`` = 1 when cut)."""
    counts = {} if counts is None else counts
    for current, dirs, _files in os.walk(root):
        dirs.sort(key=str.lower)
        current_path = Path(current)
        if ITEM_DIR_RE.match(current_path.name):
            dirs[:] = [name for name in dirs if name.lower() != "attachments"]
            if counts.get("items", 0) >= EXPORT_ITEM_LIMIT:
                counts["truncated"] = 1
                return
            counts["items"] = counts.get("items", 0) + 1
            yield current_path


def export_tree_state(tree_name: str) -> str:
    lowered = tree_name.lower()
    if lowered.endswith(".recovered"):
        return "recovered"
    if lowered.endswith(".orphans"):
        return "orphan"
    return ""


def normalize_pffexport_tree(export_dir: Path, *, base: Mapping[str, object]) -> tuple[list[ArtifactRecord], dict[str, int]]:
    """Rows from a ``pffexport -f all`` output folder (``<target>.export`` / ``.recovered`` / ``.orphans``)."""
    records: list[ArtifactRecord] = []
    counts = {"messages": 0, "attachments": 0, "events": 0, "contacts": 0, "skipped": 0, "errors": 0, "items": 0, "truncated": 0}
    trees = sorted((path for path in export_dir.iterdir() if path.is_dir()), key=lambda p: p.name.lower()) if export_dir.is_dir() else []
    for tree in trees:
        if counts["truncated"]:
            break
        state = export_tree_state(tree.name)
        for item_dir in iter_item_dirs(tree, counts):
            relative = item_dir.relative_to(tree)
            folder = safe_folder(relative.parts[:-1])
            deleted = state or ("deleted-folder" if folder_is_deleted(folder) else "")
            kind = ITEM_DIR_RE.match(item_dir.name).group("kind").lower()  # type: ignore[union-attr]
            item = f"{tree.name}/{safe_folder(relative.parts)}"
            try:
                if kind in MESSAGE_KINDS:
                    message = pffexport_message(item_dir, folder=folder, deleted=deleted)
                    if not any(message.get(key) for key in ("from", "to", "subject", "date", "body_sha256", "attachments")):
                        counts["errors"] += 1  # unreadable item folder: nothing to report
                        continue
                    message["export_item"] = item
                    message["item_kind"] = kind
                    rows = message_records(message, base=base)
                    counts["messages"] += 1
                    counts["attachments"] += len(rows) - 1
                    records.extend(rows)
                elif kind in APPOINTMENT_KINDS:
                    records.append(calendar_record(pffexport_appointment(item_dir), base=base, folder=folder, item=item))
                    counts["events"] += 1
                elif kind == "contact":
                    records.append(contact_record(pffexport_contact(item_dir), base=base, folder=folder, item=item))
                    counts["contacts"] += 1
                else:
                    counts["skipped"] += 1
            except (OSError, ValueError, UnicodeError, LookupError):
                counts["errors"] += 1
    return records, counts
