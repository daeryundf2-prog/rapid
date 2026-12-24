"""Text of mail messages, mailboxes and bounded mail containers, and markup stripping."""

from __future__ import annotations

import email
import html
import re
from collections.abc import Iterator
from email.message import EmailMessage
from pathlib import Path

from .. import collection_index
from ..doc_text import decode_text_bytes, read_document_bytes
from ..mail_decoding import MAIL_POLICY, part_content, unknown_charset

BOUNDED_MAIL_CONTAINER_SCAN_LIMIT = 2 * 1024 * 1024


def iter_mail_messages(path: Path, kind: str) -> Iterator[EmailMessage]:
    """The message of an ``eml`` or every message of an ``mbox`` file."""
    data = read_document_bytes(path)
    if kind == "eml":
        yield email.message_from_bytes(data, policy=MAIL_POLICY)
        return
    for chunk in re.split(rb"\n(?=From [^\n]+\n)", data):
        if chunk.startswith(b"From "):
            chunk = chunk.split(b"\n", 1)[1] if b"\n" in chunk else b""
        if not chunk.strip():
            continue
        yield email.message_from_bytes(chunk, policy=MAIL_POLICY)


def _extract_bounded_container_text(path: Path, *, scan_limit: int = BOUNDED_MAIL_CONTAINER_SCAN_LIMIT) -> str:
    blob = _read_prefix(path, scan_limit)
    strings = _unique_strings([*_extract_ascii_strings(blob), *_extract_utf16_strings(blob)])
    return "\n".join(strings)


def _read_prefix(path: Path, limit: int) -> bytes:
    with collection_index.open_content(path) as handle:
        return handle.read(limit)


def email_message_to_text(message: EmailMessage) -> str:
    header_names = ("From", "To", "Cc", "Bcc", "Subject", "Date", "Message-ID", "In-Reply-To")
    sections: list[str] = []
    for name in header_names:
        value = message.get(name)
        if value:
            sections.append(f"{name}: {value}")
    body_parts: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_maintype() == "multipart":
                continue
            body = _email_part_to_text(part)
            if body:
                body_parts.append(body)
    else:
        body = _email_part_to_text(message)
        if body:
            body_parts.append(body)
    sections.extend(body_parts)
    return "\n".join(sections)


def _email_part_to_text(part: EmailMessage) -> str:
    content_type = part.get_content_type().lower()
    if content_type not in {"text/plain", "text/html"}:
        return ""
    if unknown_charset(part):
        # WHY: decoding the bytes with the same unknown MIME charset again aborts the entire document scan.
        content = decode_text_bytes(part.get_payload(decode=True) or b"")
    else:
        content = part_content(part)
    if not isinstance(content, str):
        return ""
    if content_type == "text/html":
        return _strip_markup(content)
    return content.strip()


def _extract_ascii_strings(blob: bytes, *, min_chars: int = 5) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for byte in blob:
        if 32 <= byte <= 126:
            current.append(byte)
            continue
        if len(current) >= min_chars:
            strings.append(current.decode("ascii", errors="ignore"))
        current.clear()
    if len(current) >= min_chars:
        strings.append(current.decode("ascii", errors="ignore"))
    return strings


def _extract_utf16_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    strings: list[str] = []
    for start in (0, 1):
        current = bytearray()
        for index in range(start, len(blob) - 1, 2):
            value = int.from_bytes(blob[index : index + 2], "little", signed=False)
            if 32 <= value <= 126:
                current.extend(blob[index : index + 2])
                continue
            if len(current) >= min_chars * 2:
                strings.append(current.decode("utf-16le", errors="ignore").strip())
            current.clear()
        if len(current) >= min_chars * 2:
            strings.append(current.decode("utf-16le", errors="ignore").strip())
    return strings


def _unique_strings(values: list[str]) -> list[str]:
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        unique.append(cleaned)
        if len(unique) >= 500:
            break
    return unique


_SCRIPT = re.compile(r"<script\b", re.IGNORECASE), re.compile(r"</script>", re.IGNORECASE)
_STYLE = re.compile(r"<style\b", re.IGNORECASE), re.compile(r"</style>", re.IGNORECASE)


def _without_elements(text: str, opening: re.Pattern[str], closing: re.Pattern[str]) -> str:
    """``text`` with a space for each element; an opening tag that is never closed stays."""
    kept: list[str] = []
    position = 0
    while (start := opening.search(text, position)) and (end := closing.search(text, start.end())):
        kept += (text[position : start.start()], " ")
        position = end.end()
    return "".join((*kept, text[position:]))


def _strip_markup(text: str) -> str:
    text = _without_elements(text, *_SCRIPT)
    text = _without_elements(text, *_STYLE)
    # WHY: the HTML specification (13.2.5.6, tag open state) starts a tag only at a letter, "/", "!" or "?"; any other "<" is text.
    last = text.rfind(">") + 1
    text = re.sub(r"<(?=[A-Za-z/!?])[^>]+>", " ", text[:last]) + text[last:]
    return re.sub(r"\s+", " ", html.unescape(text)).strip()
