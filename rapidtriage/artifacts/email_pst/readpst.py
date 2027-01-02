"""Normalisation of a readpst output folder."""

from __future__ import annotations

import email
import hashlib
import io
import os
import re
from collections.abc import Mapping
from email.message import EmailMessage
from pathlib import Path

from ...core.mail_decoding import (
    parse_mail_date,
    part_text,
)
from ...core.models import ArtifactRecord
from ...core.triage_rules.email import folder_is_deleted
from .._mbox import MESSAGE_PARSE_ERRORS, MboxReader
from .calendar import parse_ics_events, parse_vcards
from .constants import EXPORT_ITEM_LIMIT, ICS_MAX_BYTES, MBOX_MAX_BYTES
from .records import (
    attachment_counts,
    body_fields,
    calendar_record,
    contact_record,
    header_text,
    message_records,
)
from .values import HEADER_POLICY, iso, read_text_bounded, safe_folder

MESSAGE_ATTACHMENT_LIMIT = 200

# --- readpst -----------------------------------------------------------------------------------


def mime_attachments(message: EmailMessage, *, raw: bytes | None = None, truncated: bool = False) -> list[dict[str, object]]:
    """Attachments of ``message`` as the ``.eml`` rows list them; an image shown in the body is marked ``inline``.

    ``raw`` are the bytes ``message`` was parsed from; with them an enclosed message is hashed as stored in the source.
    """
    from ..email.message_parts import INCOMPLETE_ATTACHMENT, attachment_payloads

    attachments: list[dict[str, object]] = []
    for part, payload, provenance in attachment_payloads(message, raw=raw, limit=MESSAGE_ATTACHMENT_LIMIT, truncated=truncated):
        try:
            disposition = str(part.get_content_disposition() or "")
            filename = part.get_filename() or ""
        except (LookupError, ValueError, IndexError, AttributeError):
            disposition, filename = "", ""
        content_type = part.get_content_type()
        content_id = header_text(part, "Content-ID").strip()
        attachments.append(
            {
                "filename": filename,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
                **{key: provenance[key] for key in ("hash_basis", *INCOMPLETE_ATTACHMENT) if key in provenance},
                "content_type": content_type,
                "content_id": content_id,
                "content_disposition": disposition,
                "inline": content_type.startswith("image/") and (disposition == "inline" or bool(content_id)),
            }
        )
    return attachments


def _adds_words(markup: str, plain: str) -> bool:
    """Whether the visible HTML text has a word that ``plain`` lacks at that place; the plain copy can also spell out link targets."""
    words = re.finditer(r"\w+", plain)
    return not all(any(word[0] == found[0] for found in words) for word in re.finditer(r"\w+", markup))


def mbox_message(message: EmailMessage, *, folder: str, deleted: str, raw: bytes | None = None, truncated: bool = False) -> dict[str, object]:
    from ..email.message_parts import (
        INCOMPLETE_MESSAGE,
        attachment_limit_fields,
        incomplete_fields,
        message_body_parts,
        unknown_body_charsets,
    )
    from ..email.values import strip_html

    bodies = []
    for part in message_body_parts(message):
        try:
            text = part_text(part)
        except (LookupError, ValueError, AttributeError):
            continue
        if isinstance(text, str) and text.strip():
            bodies.append((text, part.get_content_type() == "text/html"))
    plain = [text for text, markup in bodies if not markup]
    if plain:
        # WHY: evidence: most mail holds the same text twice, as plain text and as HTML; only an HTML copy that says more is part of the body.
        bodies = [(text, markup) for text, markup in bodies if not markup or all(_adds_words(strip_html(text), copy) for copy in plain)]
    # WHY: Stripping HTML from a lone body would change its digest.
    if len(bodies) == 1:
        body, html = bodies[0]
    else:
        body = "\n".join(strip_html(text) if markup else text for text, markup in bodies)
        html = False
    attachments = mime_attachments(message, raw=raw, truncated=truncated)
    date_text = header_text(message, "Date")
    status = str(header_text(message, "Status") or "") + str(header_text(message, "X-Status") or "")
    parsed = parse_mail_date(date_text) if date_text else None
    sender = str(header_text(message, "From") or "")
    return {
        "from": sender,
        "address_type": "EX" if "/o=" in sender.lower() and "@" not in sender else ("SMTP" if "@" in sender else ""),
        "to": str(header_text(message, "To") or ""),
        "cc": str(header_text(message, "Cc") or ""),
        "bcc": str(header_text(message, "Bcc") or ""),
        "subject": str(header_text(message, "Subject") or ""),
        "date": iso(parsed) if parsed else "",
        "submit_time": iso(parsed) if parsed else "",
        "delivery_time": "",
        "folder": folder,
        "read_state": ("읽음" if "R" in status else "읽지 않음") if status else "",
        "thread_id": str(header_text(message, "Thread-Index") or ""),
        "message_id": str(header_text(message, "Message-ID") or ""),
        "in_reply_to": str(header_text(message, "In-Reply-To") or ""),
        "reply_to": str(header_text(message, "Reply-To") or ""),
        "return_path": str(header_text(message, "Return-Path") or ""),
        "authentication_results": str(header_text(message, "Authentication-Results") or ""),
        "received": "\n".join(str(value) for value in message.get_all("Received") or [])[:4000],
        **attachment_counts(attachments),
        "attachments": attachments,
        **attachment_limit_fields(message, attachments, limit=MESSAGE_ATTACHMENT_LIMIT),
        **incomplete_fields(message, attachments, raw),
        **(INCOMPLETE_MESSAGE if truncated else {}),
        "deleted_state": deleted,
        **body_fields(body, html=html),
        **unknown_body_charsets(message),
    }


def split_mbox(data: bytes) -> list[bytes]:
    return [message.raw for message in MboxReader(io.BytesIO(data), message_limit=None, max_bytes=len(data))]


def normalize_readpst_tree(export_dir: Path, *, base: Mapping[str, object]) -> tuple[list[ArtifactRecord], dict[str, int]]:
    """Rows from ``readpst -r`` output: per folder ``mbox`` (or numbered files), ``calendar`` (ICS), ``contacts`` (vCard)."""
    records: list[ArtifactRecord] = []
    counts = {"messages": 0, "attachments": 0, "events": 0, "contacts": 0, "skipped": 0, "errors": 0, "items": 0, "truncated": 0, "oversize": 0}
    for current, dirs, files in os.walk(export_dir):
        dirs.sort(key=str.lower)
        folder = safe_folder([part for part in Path(current).relative_to(export_dir).parts if part != "."])
        deleted = "deleted-folder" if folder_is_deleted(folder) else ""
        for name in sorted(files, key=str.lower):
            path = Path(current) / name
            lowered = name.lower()
            item = f"{folder}/{name}".lstrip("/")
            try:
                if lowered in ("calendar", "calendar.ics") or lowered.endswith(".ics"):
                    events, errors = parse_ics_events(read_text_bounded(path, ICS_MAX_BYTES))
                    counts["errors"] += errors
                    for event in events:
                        records.append(calendar_record(event, base=base, folder=folder, item=item))
                    counts["events"] += len(events)
                elif lowered in ("contacts", "contacts.vcf") or lowered.endswith(".vcf"):
                    cards = parse_vcards(read_text_bounded(path, ICS_MAX_BYTES))
                    for card in cards:
                        records.append(contact_record(card, base=base, folder=folder, item=item))
                    counts["contacts"] += len(cards)
                elif lowered in ("mbox", "mbox.mbox") or lowered.endswith((".mbox", ".eml")) or lowered.isdigit():
                    if path.stat().st_size > MBOX_MAX_BYTES:
                        counts["oversize"] += 1
                        continue
                    data = path.read_bytes()
                    chunks = [data] if lowered.endswith(".eml") or lowered.isdigit() and not data.startswith(b"From ") else split_mbox(data)
                    for index, chunk in enumerate(chunks):
                        if counts["messages"] >= EXPORT_ITEM_LIMIT:
                            counts["truncated"] = 1
                            break
                        try:
                            parsed = email.message_from_bytes(chunk, policy=HEADER_POLICY)
                            message = mbox_message(parsed, folder=folder, deleted=deleted, raw=chunk)  # type: ignore[arg-type]
                            message["export_item"] = f"{item}#{index + 1}"
                            rows = message_records(message, base=base)
                        except MESSAGE_PARSE_ERRORS:
                            counts["errors"] += 1
                            continue
                        counts["messages"] += 1
                        counts["attachments"] += len(rows) - 1
                        records.extend(rows)
                else:
                    counts["skipped"] += 1
            except (OSError, ValueError, UnicodeError, LookupError):
                counts["errors"] += 1
    return records, counts
