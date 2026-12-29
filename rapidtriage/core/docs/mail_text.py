"""Text of mail messages, mailboxes and bounded mail containers, and markup stripping."""

from __future__ import annotations

import html
import io
import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from email.message import EmailMessage
from pathlib import Path

from ...artifacts._mbox import MboxReader
from .. import collection_index
from ..doc_text import decode_text_bytes, read_document_bytes
from ..html_tags import TAG_REST
from ..mail_decoding import (
    is_enclosed_message,
    parse_mail,
    part_content,
    unknown_charset,
)
from ..pst.mailbox import MAIL_KINDS
from ..text_runs import ascii_runs, utf16le_runs
from ..textnorm import locate_normalized, normalize_nfc
from .redaction import redact_document_text

BOUNDED_MAIL_CONTAINER_SCAN_LIMIT = 2 * 1024 * 1024
UNTITLED_MAIL = "제목 없는 메일"
_ATTACHMENT_LINE = re.compile(r"^\[첨부: (.*)\]$", re.MULTILINE)


def attachment_heading(name: str) -> str:
    """The line that starts the text of an attached file in the text of its mail."""
    return f"[첨부: {name}]"


def attachment_at(text: str, position: int, names: Sequence[str]) -> str:
    """Which of ``names`` (the attachments with text, in order) holds ``position`` of a mail's text; empty for the mail's own text.

    Headings are paired from the end, so a line of the mail body that looks like one is no attachment.
    """
    headings = [(found[1], found.start()) for found in _ATTACHMENT_LINE.finditer(text)]
    for name in reversed(names):
        start = -1
        while headings and start < 0:
            heading, at = headings.pop()
            start = at if normalize_nfc(heading) == normalize_nfc(name) else -1
        if 0 <= start <= position:
            return name
    return ""


def indexed_attachments(row: Mapping[str, object]) -> list[str]:
    """Attachments of a document row whose text is part of its text; none for an mbox, where the next message follows them."""
    names = row.get("attachments_indexed")
    return [str(name) for name in names] if isinstance(names, list) and row.get("item_kind") != "mailbox" else []


def document_title(row: Mapping[str, object]) -> str:
    """How a document row is named in lists: the subject of a mail, else the last part of its path."""
    name = Path(str(row.get("path") or "").replace("\\", "/")).name
    return str(row.get("title") or "") or (UNTITLED_MAIL if row.get("item_kind") in MAIL_KINDS else name)


def document_hit(row: Mapping[str, object], text: str, keyword: str) -> dict[str, object]:
    """``title`` and ``metadata`` of a search hit on a document row; the metadata names the attachment that holds the first match."""
    names = indexed_attachments(row)
    located = locate_normalized(text, keyword) if names else None
    attachment = attachment_at(located[0], located[1], names) if located else ""
    return {"title": document_title(row), "metadata": {**row, **({"matched_attachment": attachment} if attachment else {})}}


def iter_mail_messages(path: Path, kind: str) -> Iterator[EmailMessage]:
    """The message of an ``eml`` or every message of an ``mbox`` file."""
    data = read_document_bytes(path)
    if kind == "eml":
        yield parse_mail(data)[0]
        return
    # WHY: The document has passed the input limit. A hit may occur in the final byte of a message.
    for record in MboxReader(io.BytesIO(data), message_limit=None, max_bytes=len(data)):
        yield parse_mail(record.raw)[0]


def _extract_bounded_container_text(path: Path, *, scan_limit: int = BOUNDED_MAIL_CONTAINER_SCAN_LIMIT) -> str:
    blob = _read_prefix(path, scan_limit)
    strings = _unique_strings([*_extract_ascii_strings(blob), *_extract_utf16_strings(blob)])
    return "\n".join(strings)


def _read_prefix(path: Path, limit: int) -> bytes:
    with collection_index.open_content(path) as handle:
        return handle.read(limit)


def message_parts(message: EmailMessage) -> Iterator[EmailMessage]:
    """Walk one message only. Enclosed messages own their descendants."""
    pending = [message]
    while pending:
        part = pending.pop()
        yield part
        if part.is_multipart() and (part is message or not is_enclosed_message(part)):
            pending.extend(reversed(list(part.iter_parts())))


def email_message_to_text(message: EmailMessage, attachments: Collection[EmailMessage]) -> str:
    header_names = ("From", "To", "Cc", "Bcc", "Subject", "Date", "Message-ID", "In-Reply-To")
    sections: list[str] = []
    for name in header_names:
        value = message.get(name)
        if value:
            sections.append(f"{name}: {value}")
    for part in message_parts(message):
        if part not in attachments:
            body = _email_part_to_text(part)
            if body:
                sections.append(body)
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
        content = _strip_markup(content, html_inline=True)
    name = part.get_filename()
    # WHY: evidence mail attaches WinSCP.ini as text/plain; its saved-password rule keys on the attached file's name.
    return redact_document_text(Path(name), content).strip() if name else content.strip()


def _extract_ascii_strings(blob: bytes, *, min_chars: int = 5) -> list[str]:
    return [text for _offset, text in ascii_runs(blob, min_chars=min_chars)]


def _extract_utf16_strings(blob: bytes, *, min_chars: int = 4) -> list[str]:
    return [
        text.strip() for start in (0, 1) for _offset, text in utf16le_runs(blob, min_chars=min_chars, start=start)
    ]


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


_INLINE_TAG = re.compile(
    r"</?(?:a|abbr|b|bdi|bdo|big|cite|code|del|em|font|i|ins|kbd|mark|s|small|span|strike|strong|sub|sup|u|var|wbr)(?=[\s/>])",
    re.IGNORECASE,
)


# WHY: the HTML specification (13.2.5.6, tag open state) starts a tag only at a letter, "/", "!" or "?"; any other "<" is text.
_TAG = re.compile(r"<(?=[A-Za-z/!?])" + TAG_REST)


def _strip_markup(text: str, *, html_inline: bool = False) -> str:
    text = _without_elements(text, *_SCRIPT)
    text = _without_elements(text, *_STYLE)
    last = text.rfind(">") + 1
    def separator(tag: re.Match[str]) -> str:
        return "" if html_inline and _INLINE_TAG.match(tag.group()) else " "

    text = _TAG.sub(separator, text[:last]) + text[last:]
    return re.sub(r"\s+", " ", html.unescape(text)).strip()
