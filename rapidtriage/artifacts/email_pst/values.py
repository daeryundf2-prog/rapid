"""Header policy, text, label and time readers of exported Outlook items."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re
from collections.abc import Mapping, Sequence
from email import policy
from pathlib import Path

from ...core.mail_decoding import MAIL_HEADER_FACTORY, MailPolicy, parse_mail_date
from .constants import EXPORT_TEXT_LIMIT, TOOL_TIME_FORMATS


class _RawHeader(str):
    """A message-owned raw value with room for its most recent parse."""

    cached: tuple[policy.EmailPolicy, str, object] | None = None


class _MemoHeaderPolicy(MailPolicy):
    """Reuse parsed headers during repeated MIME lookups on the same message."""

    def header_source_parse(self, sourcelines):  # type: ignore[no-untyped-def]
        name, value = super().header_source_parse(sourcelines)
        return name, _RawHeader(value)

    def header_fetch_parse(self, name, value):  # type: ignore[no-untyped-def]
        if not isinstance(value, _RawHeader):
            return super().header_fetch_parse(name, value)
        cached = value.cached
        if cached is not None and cached[0] is self and cached[1] == name:
            return cached[2]
        parsed = super().header_fetch_parse(name, value)
        value.cached = (self, name, parsed)
        return parsed


HEADER_POLICY = _MemoHeaderPolicy(header_factory=MAIL_HEADER_FACTORY)


# --- shared text helpers ---------------------------------------------------------------


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()


def read_text_bounded(path: Path, limit: int = EXPORT_TEXT_LIMIT) -> str:
    try:
        with path.open("rb") as handle:
            data = handle.read(limit)
    except OSError:
        return ""
    return decode_text(data)[0]


def decode_text(data: bytes) -> tuple[str, str]:
    """``(text, encoding)`` in the first encoding that fits; Latin-1 fits any bytes but a UTF-16 file cut mid-pair."""
    for encoding in ("utf-8-sig", "utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp949", "latin-1"):
        try:
            return data.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace"), "utf-8-replace"


def normalise_label(label: str) -> str:
    return " ".join(label.strip().strip(":").lower().split())


def parse_label_lines(text: str) -> list[tuple[str, str]]:
    """``Label:<tabs>value`` lines of a pffexport text file, in order."""
    pairs: list[tuple[str, str]] = []
    # WHY: pffexport writes a property value as stored; ``splitlines`` also splits at U+2028, U+0085 and other
    # characters a subject can hold in this format, which turned the rest of the subject into a field of its own.
    for line in re.split(r"[\r\n]+", text):
        if ":" not in line:
            continue
        label, _sep, value = line.partition(":")
        if not label.strip() or len(label) > 80:
            continue
        pairs.append((normalise_label(label), value.strip()))
    return pairs


def first_value(fields: Mapping[str, str], *labels: str) -> str:
    for label in labels:
        value = fields.get(label)
        if value:
            return value
    return ""


def parse_tool_time(value: str) -> str:
    """pffexport ``Jan 02, 2024 10:00:00.123456789 UTC`` (or ISO / RFC 2822) -> ISO-8601 UTC."""
    text = value.strip()
    if not text or text.lower() in {"not set", "(null)", "0"}:
        return ""
    utc = text.upper().endswith(" UTC") or text.endswith("Z")
    core = re.sub(r"\s*(UTC|Z)$", "", text, flags=re.IGNORECASE)
    core = re.sub(r"(\.\d{6})\d+", r"\1", core)
    for pattern in TOOL_TIME_FORMATS:
        try:
            moment = dt.datetime.strptime(core, pattern)
        except ValueError:
            continue
        if utc:
            moment = moment.replace(tzinfo=dt.timezone.utc)
        return iso(moment)
    moment = parse_mail_date(text)
    return iso(moment) if moment is not None else ""


def iso(moment: dt.datetime) -> str:
    """ISO-8601, an aware time as UTC ``Z``; ``""`` when its UTC instant is outside years 1-9999."""
    if moment.tzinfo is None:
        return moment.isoformat()
    try:
        return moment.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")
    except OverflowError:
        return ""


def safe_folder(parts: Sequence[str]) -> str:
    """Export folder path; ``.`` / ``..`` segments (a PST folder can be named so) are neutralised."""
    return "/".join("\uff0e" * len(part) if part and set(part) == {"."} else part for part in parts)


# WHY: [MS-OXOMSG] 2.2.1.3 - PidTagConversationIndex is a 22-byte header block (reserved byte, FILETIME, GUID) shared by
# every message of one conversation, then a 5-byte child block per reply; only the header groups a thread.
CONVERSATION_HEADER_BYTES = 22
CONVERSATION_INDEX_MAX_BYTES = 1024


def conversation_fields(index: bytes) -> dict[str, str]:
    """``thread_id``: the shared header block of a conversation index, hex; ``conversation_index``: the whole index, hex."""
    return {
        "thread_id": index[:CONVERSATION_HEADER_BYTES].hex(),
        "conversation_index": index[:CONVERSATION_INDEX_MAX_BYTES].hex(),
    }


def thread_index_fields(header: str) -> dict[str, str]:
    """The same fields from a ``Thread-Index`` header (the index in base64); text that is no index is kept as it is."""
    text = "".join(header.split())
    try:
        index = base64.b64decode(text, validate=True)
    except ValueError:  # WHY: binascii.Error, raised for a bad base64 encoding, is a ValueError
        index = b""
    if len(index) >= CONVERSATION_HEADER_BYTES:
        return conversation_fields(index)
    return {"thread_id": text[:200], "conversation_index": text[:200]}
