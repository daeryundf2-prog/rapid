"""Message body, enclosed messages, attachments and thread identity."""

from __future__ import annotations

import binascii
import email
import hashlib
import re
from collections.abc import Iterable, Mapping
from datetime import timezone
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import PurePath

from ...core.mail_decoding import (
    ATTACHMENT_INCOMPLETE_KO,
    MAIL_POLICY,
    MESSAGE_INCOMPLETE_KO,
    enclosed_mail_bytes,
    is_enclosed_message,
    iter_attachment_parts,
    missing_end,
    parse_mail_date,
    part_bytes,
    part_text,
    unknown_charset,
)
from ...core.pst.msg import MAX_ATTACHED_MSG_BYTES, MSG_SUFFIXES
from .._shared import sha256_text
from ..email_pst import enclosed_msg
from .constants import (
    EMAIL_ATTACHMENT_PREVIEW_BYTES,
    MAX_ENCLOSURE_DEPTH,
    MAX_MESSAGE_ATTACHMENTS,
)
from .values import header_value, strip_html


def own_message_parts(message: EmailMessage) -> Iterable[EmailMessage]:
    """Walk this message, counting an enclosed mail as one part even when it is the root."""
    yield message
    if message.is_multipart() and message.get_content_maintype() != "message":
        for child in message.iter_parts():
            yield from own_message_parts(child)


def _has_body_text(part: EmailMessage) -> bool:
    try:
        value = part_text(part)
    except (LookupError, ValueError, AttributeError):
        return False
    if not isinstance(value, str):
        return False
    return bool((strip_html(value) if part.get_content_type() == "text/html" else value).strip())


def message_body_parts(message: EmailMessage) -> Iterable[EmailMessage]:
    """A filename also identifies a file, but only an explicit attachment excludes a body rendition."""
    def visit(part: EmailMessage) -> Iterable[EmailMessage]:
        if part.get_content_disposition() == "attachment":
            return
        kind = part.get_content_type()
        if kind in {"text/plain", "text/html"} or (part is message and part.get_content_maintype() == "text"):
            yield part
        elif kind.startswith("multipart/") and part.is_multipart():
            children = list(part.iter_parts())
            if kind == "multipart/related" and children:
                start = str(part.get_param("start") or "").strip().strip("<>")
                root = next((child for child in children if start and header_value(child, "Content-ID").strip("<>") == start), children[0])
                # WHY: The MMS format allows a SMIL root with the message text in a sibling part.
                selected = list(visit(root))
                if any(map(_has_body_text, selected)):
                    yield from selected
                    return
                children.remove(root)
            for child in children:
                yield from visit(child)

    yield from visit(message)


def message_body_summary(message: EmailMessage) -> tuple[str, str, bool]:
    parts: list[str] = []
    for part in message_body_parts(message):
        try:
            text = part_text(part)
        except (LookupError, UnicodeDecodeError, AttributeError):
            continue
        if isinstance(text, str):
            parts.append(strip_html(text) if part.get_content_type() == "text/html" else text)
    body = "\n".join(item.strip() for item in parts if item.strip())
    normalized = " ".join(body.split())
    return normalized[:4000], sha256_text(body) if body else "", len(normalized) > 4000


def unknown_body_charsets(message: EmailMessage) -> dict[str, list[str]]:
    """``{"body_unknown_charsets": [...]}`` when a body part names a charset nothing can decode, else empty."""
    labels = dict.fromkeys(filter(None, map(unknown_charset, message_body_parts(message))))
    return {"body_unknown_charsets": list(labels)} if labels else {}


def sender_address_type(value: str) -> str:
    """``SMTP`` for an internet address, ``EX`` for an Exchange X.500 DN (``/O=EXCHANGELABS/...``), else ``""``."""
    _name, address = parseaddr(value)
    if "@" in address:
        return "SMTP"
    return "EX" if "/o=" in value.lower() else ""


def attachment_payloads(
    message: EmailMessage, *, raw: bytes | None = None, raw_offset: int = 0,
    limit: int = MAX_MESSAGE_ATTACHMENTS, truncated: bool = False,
) -> list[tuple[EmailMessage, bytes, dict[str, object]]]:
    """(part, hashed bytes, provenance) of every attachment of ``message``, numbered ``index = position + 1``.

    The one attachment enumeration for collector rows and attachment export: the ``attachment_parts`` of
    ``message``. ``raw`` are the bytes ``message`` was parsed from (``raw_offset`` bytes
    into the source file); with them an enclosed message is sized and hashed as stored in the source.
    ``provenance["hash_basis"]`` names the hashed byte range (see ``ATTACHMENT_HASH_BASIS``).
    """
    return _attachment_payloads(message, raw, raw_offset, stored_enclosure_spans(message, raw), limit, truncated=truncated)


INCOMPLETE_ATTACHMENT = {"incomplete": True, "hash_scope": "available-part", "incomplete_note_ko": ATTACHMENT_INCOMPLETE_KO}
"""Fields of an attachment whose end is not in the source; its size and hash are of what is there."""
INCOMPLETE_MESSAGE = {"message_incomplete": True, "message_incomplete_note_ko": MESSAGE_INCOMPLETE_KO}


_UNSHOWN_MESSAGE_PARTS = {
    "message/delivery-status": "반송 메일의 배달 상태를",
    "message/partial": "나누어 보낸 메일 조각을",
    "message/external-body": "외부 본문 참조를",
}


# WHY: format: mail programs write one of these fixed sentences above the parts of almost every mail (RFC 2046 5.1.1).
_STANDARD_PREAMBLE = re.compile(
    r"This is (?:a multi-?part message in MIME format|a cryptographically signed message in MIME format|a MIME-(?:encapsulated|encoded) message|"
    r"an OpenPGP/MIME (?:signed|encrypted) message(?: \(RFC 4880 and 3156\))?)\.?",
    re.IGNORECASE,
)


def mime_warning_fields(message: EmailMessage) -> dict[str, list[str]]:
    """What this mail's body and attachment list omit. An enclosed mail has its own warnings."""
    warnings: list[str] = []
    for part in own_message_parts(message):
        kind = part.get_content_type()
        if kind in _UNSHOWN_MESSAGE_PARTS:
            warnings.append(f"{_UNSHOWN_MESSAGE_PARTS[kind]}({kind}) 부분을 표시하지 못했습니다.")
        elif part.get_content_maintype() == "multipart":
            if not part.get_boundary():
                warnings.append("메일의 구분선 값(multipart boundary)이 없어 본문과 첨부를 나누지 못했습니다.")
            elif not part.is_multipart():
                warnings.append("메일의 구분선(multipart boundary)을 찾지 못해 본문과 첨부를 나누지 못했습니다.")
            preamble = (part.preamble or "").strip()
            if preamble and not _STANDARD_PREAMBLE.fullmatch(preamble):
                warnings.append("첫 구분선 앞의 글(preamble)을 표시하지 않았습니다.")
            if (part.epilogue or "").strip():
                warnings.append("마지막 구분선 뒤의 글(epilogue)을 표시하지 않았습니다.")
    return {"mime_warnings": list(dict.fromkeys(warnings))} if warnings else {}


def incomplete_fields(message: EmailMessage, attachments: Iterable[Mapping[str, object]], raw: bytes | None) -> dict[str, object]:
    """Report omitted MIME content separately from a message or attachment cut short."""
    cut, _last = missing_end(message, raw)
    parts = sum(1 for item in attachments if item.get("incomplete"))
    omissions = mime_warning_fields(message)
    notes = [MESSAGE_INCOMPLETE_KO] if cut else []
    notes.extend(omissions.get("mime_warnings", []))
    return {
        **omissions,
        **({"message_incomplete": True} if cut else {}),
        **({"message_incomplete_note_ko": " ".join(notes)} if notes else {}),
        **({"attachments_incomplete": True, "incomplete_attachment_count": parts} if parts else {}),
    }


def attachment_parts(message: EmailMessage) -> Iterable[EmailMessage]:
    """Attachments of ``message``'s own MIME tree: an enclosed message counts once, its own attachments belong to it."""
    return iter_attachment_parts(message, own_message_parts(message), body_parts=set(message_body_parts(message)))


def attachment_limit_fields(
    message: EmailMessage, attachments: list[dict[str, object]], *, limit: int = MAX_MESSAGE_ATTACHMENTS
) -> dict[str, object]:
    """``attachments_truncated`` and the real count, only for a message with more than the listed attachments."""
    if len(attachments) < limit:
        return {}
    total = sum(1 for _ in attachment_parts(message))
    return {"attachments_truncated": True, "attachment_total": total} if total > len(attachments) else {}


def stored_enclosure_spans(message: EmailMessage, raw: bytes | None) -> dict[int, tuple[int, int]]:
    stored: dict[int, tuple[int, int]] = {}
    if raw is not None:
        locate_enclosed_messages(message, raw, 0, len(raw), stored)
    return stored


def _attachment_payloads(
    message: EmailMessage,
    raw: bytes | None,
    raw_offset: int,
    stored: Mapping[int, tuple[int, int]],
    limit: int = MAX_MESSAGE_ATTACHMENTS,
    *,
    truncated: bool = False,
) -> list[tuple[EmailMessage, bytes, dict[str, object]]]:
    entries: list[tuple[EmailMessage, bytes, dict[str, object]]] = []
    _cut, last = missing_end(message)
    for part in attachment_parts(message):
        if len(entries) >= limit:
            break
        if is_enclosed_message(part):
            payload, basis, offset = enclosed_message_bytes(part, part.get_payload(0), raw, raw_offset, stored)
            provenance: dict[str, object] = {"hash_basis": basis, "source_byte_offset": offset}
            ended_early = False
        else:
            payload, ended_early = part_bytes(part)
            provenance = {"hash_basis": "decoded-transfer-payload"}
        # WHY: A single-part message has no closing MIME boundary to expose truncation at the byte limit.
        if ended_early or id(part) in last or (truncated and part is message):
            provenance.update(INCOMPLETE_ATTACHMENT)
        entries.append((part, payload, provenance))
    return entries


def attachment_summaries(
    message: EmailMessage, *, raw: bytes | None = None, raw_offset: int = 0, truncated: bool = False
) -> list[dict[str, object]]:
    """Entries of ``attachment_payloads``; an image with a Content-ID (signature image) is marked ``inline``
    and an enclosed message (RFC 2046 5.2.1) carries its own headers, body and attachments under
    ``enclosed_message``."""
    return _attachment_summaries(message, raw, raw_offset, stored_enclosure_spans(message, raw), depth=0, truncated=truncated)


def _attachment_summaries(
    message: EmailMessage,
    raw: bytes | None,
    raw_offset: int,
    stored: Mapping[int, tuple[int, int]],
    *,
    depth: int,
    truncated: bool = False,
) -> list[dict[str, object]]:
    attachments: list[dict[str, object]] = []
    for index, (part, payload, provenance) in enumerate(_attachment_payloads(message, raw, raw_offset, stored, truncated=truncated), start=1):
        preview = payload[:EMAIL_ATTACHMENT_PREVIEW_BYTES]
        entry: dict[str, object] = {
            "index": index,
            "filename": part.get_filename() or "",
            "content_type": part.get_content_type(),
            "content_id": str(part.get("Content-ID") or "").strip(),
            "inline": bool(str(part.get("Content-ID") or "").strip()) and part.get_content_type().startswith("image/"),
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest() if payload else "",
            **provenance,
            "bounded_preview_bytes": len(preview),
            "bounded_preview_hex": preview.hex(),
            "bounded_preview_sha256": hashlib.sha256(preview).hexdigest() if preview else "",
            "bounded_preview_truncated": len(payload) > len(preview),
            "export_warning": "Attachment export is bounded metadata/content evidence; validate against the original mailbox and trusted parser before report-grade use.",
        }
        if is_enclosed_message(part):
            try:
                decoded = enclosed_mail_bytes(part, payload)
                cut = bool(provenance.get("incomplete"))
                if decoded == payload:
                    entry.update(enclosed_message_summary(part.get_payload(0), raw, raw_offset, stored, depth=depth, truncated=cut))
                elif depth >= MAX_ENCLOSURE_DEPTH:
                    entry["enclosed_message_depth_limited"] = True
                else:
                    inner = email.message_from_bytes(decoded, policy=MAIL_POLICY)
                    entry.update(enclosed_message_summary(inner, None, 0, {}, depth=depth, truncated=cut))
            except binascii.Error:
                entry["enclosed_message_decode_error"] = "base64"
        elif PurePath(str(entry["filename"])).suffix.lower() in MSG_SUFFIXES and 0 < len(payload) <= MAX_ATTACHED_MSG_BYTES:
            entry.update(enclosed_msg(str(entry["filename"]), payload))
        attachments.append(entry)
    return attachments


def enclosed_message_summary(
    enclosed: EmailMessage,
    raw: bytes | None,
    raw_offset: int,
    stored: Mapping[int, tuple[int, int]],
    *,
    depth: int,
    truncated: bool,
) -> dict[str, object]:
    """``enclosed_message`` (headers, body, nested attachments) of an attached message, depth-bounded."""
    if depth >= MAX_ENCLOSURE_DEPTH:
        return {"enclosed_message_depth_limited": True}
    body_preview, body_hash, body_truncated = message_body_summary(enclosed)
    nested = _attachment_summaries(enclosed, raw, raw_offset, stored, depth=depth + 1, truncated=truncated)
    return {
        "enclosed_message": {
            "message_id": header_value(enclosed, "Message-ID"),
            "subject": header_value(enclosed, "Subject"),
            "from": header_value(enclosed, "From"),
            "to": header_value(enclosed, "To"),
            "cc": header_value(enclosed, "Cc"),
            "date": header_value(enclosed, "Date"),
            "body_preview": body_preview,
            "body_sha256": body_hash,
            "body_truncated": body_truncated,
            **unknown_body_charsets(enclosed),
            **mime_warning_fields(enclosed),
            "attachment_count": len(nested),
            "attachments": nested,
        }
    }


def enclosed_message_bytes(
    part: EmailMessage,
    enclosed: EmailMessage,
    raw: bytes | None,
    raw_offset: int,
    stored: Mapping[int, tuple[int, int]],
) -> tuple[bytes, str, int | None]:
    """(bytes, hash basis, absolute source offset). The stored span is used only when it re-parses to the
    same message the parser produced; otherwise the enclosure is re-serialised and labelled as such."""
    span = stored.get(id(part))
    if raw is not None and span is not None:
        candidate = raw[span[0] : span[1]]
        try:
            same = email.message_from_bytes(candidate, policy=MAIL_POLICY).as_bytes() == enclosed.as_bytes()
        except (LookupError, UnicodeError, ValueError, TypeError):
            same = False
        if same:
            return candidate, "enclosed-message-source-bytes", raw_offset + span[0]
    try:
        return enclosed.as_bytes(policy=policy.SMTP), "enclosed-message-reserialized-crlf", None
    except (LookupError, UnicodeError, ValueError, TypeError):
        return b"", "enclosed-message-reserialized-crlf", None


def locate_enclosed_messages(
    part: EmailMessage, raw: bytes, start: int, end: int, stored: dict[int, tuple[int, int]]
) -> None:
    """Record in ``stored`` (``id(part)`` -> span of ``raw``) where every enclosed message below ``part`` is
    stored. ``raw[start:end]`` is the entity ``part`` was parsed from; it is split at the header blank line
    and at RFC 2046 boundary delimiters the way the Python email parser splits it. A multipart whose span
    count differs from its parsed part count is skipped (its enclosures fall back to re-serialisation)."""
    if not part.is_multipart():
        return
    body_start = mime_body_offset(raw, start, end)
    if part.get_content_maintype() == "message":
        if is_enclosed_message(part):
            stored[id(part)] = (body_start, end)
            locate_enclosed_messages(part.get_payload(0), raw, body_start, end, stored)
        return
    boundary = part.get_boundary()
    children = list(part.iter_parts())
    if not boundary:
        return
    spans = mime_multipart_spans(raw, body_start, end, boundary)
    if len(spans) != len(children):
        return
    for child, (child_start, child_end) in zip(children, spans):
        locate_enclosed_messages(child, raw, child_start, child_end, stored)


def mime_body_offset(raw: bytes, start: int, end: int) -> int:
    """Offset just past the blank line that ends the header block of ``raw[start:end]`` (``end`` if none)."""
    offset = start
    for line in raw[start:end].splitlines(keepends=True):
        offset += len(line)
        if not line.rstrip(b"\r\n"):
            return offset
    return end


def mime_multipart_spans(raw: bytes, start: int, end: int, boundary: str) -> list[tuple[int, int]]:
    """Body parts of the multipart body ``raw[start:end]``: each span starts after a delimiter line and ends
    before the line break that precedes the next delimiter (RFC 2046 5.1.1: that break belongs to it)."""
    try:
        delimiter = b"--" + boundary.encode("ascii", "surrogateescape")
    except UnicodeError:
        return []
    spans: list[tuple[int, int]] = []
    part_start: int | None = None
    offset = start
    previous_break = 0
    for line in raw[start:end].splitlines(keepends=True):
        content = line.rstrip(b"\r\n")
        tail = content[len(delimiter) :] if content.startswith(delimiter) else None
        closing = tail is not None and tail.startswith(b"--")
        if tail is not None and not (tail[2:] if closing else tail).strip(b" \t"):
            if part_start is not None:
                spans.append((part_start, max(part_start, offset - previous_break)))
            if closing:
                return spans
            part_start = offset + len(line)
        previous_break = len(line) - len(content)
        offset += len(line)
    if part_start is not None:
        spans.append((part_start, end))
    return spans


def raw_header(message: EmailMessage, name: str) -> str:
    """The first ``name`` header as stored, unfolded; the parsed header rewrites a date (``EST`` to ``-0500``)."""
    stored = next((str(value) for key, value in message.raw_items() if key.lower() == name.lower()), "")
    return " ".join(stored.encode("utf-8", "replace").decode("utf-8").split())


def email_thread_profile(message: EmailMessage) -> dict[str, object]:
    subject = header_value(message, "Subject")
    message_id = header_value(message, "Message-ID")
    references = [item for item in header_value(message, "References").split() if item]
    in_reply_to = header_value(message, "In-Reply-To")
    thread_root_id = references[0] if references else in_reply_to or message_id
    participants = normalized_email_participants(message)
    return {
        "profile_version": "email-thread-profile-v1",
        "message_id": message_id,
        "thread_root_id": thread_root_id,
        "thread_parent_id": in_reply_to,
        "reference_count": len(references),
        "normalized_subject": normalize_thread_subject(subject),
        "participant_count": len(participants),
        "participants": participants[:50],
        "date_raw": raw_header(message, "Date"),
        "date_utc": email_date_to_utc(header_value(message, "Date")),
        "thread_graph_validation_status": "known-answer-required",
    }


def normalized_email_participants(message: EmailMessage) -> list[dict[str, str]]:
    participants: list[dict[str, str]] = []
    for field in ("From", "To", "Cc", "Bcc", "Reply-To"):
        for name, address in getaddresses([header_value(message, field)]):
            if not address:
                continue
            participants.append(
                {
                    "role": field.lower(),
                    "display_name": name,
                    "address": address.lower(),
                    "address_sha256": sha256_text(address.lower()),
                }
            )
    return participants


def normalize_thread_subject(subject: str) -> str:
    value = subject.strip()
    while True:
        updated = re.sub(r"^\s*(?:re|fw|fwd)\s*:\s*", "", value, flags=re.IGNORECASE).strip()
        if updated == value:
            return updated
        value = updated


def email_date_to_utc(value: str) -> str:
    """ISO-8601 UTC; ``""`` when ``value`` is no date or its UTC instant is outside years 1-9999."""
    if not value:
        return ""
    parsed = parse_mail_date(value)
    if parsed is None:
        return ""
    if parsed.tzinfo is None:
        return parsed.isoformat()
    try:
        return parsed.astimezone(timezone.utc).isoformat()
    except OverflowError:
        return ""
