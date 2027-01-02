"""Mail header policy, Korean charsets and date reading shared by every EML, mbox and mail export reader."""

from __future__ import annotations

import base64
import datetime as dt
import quopri
import re
from collections.abc import Iterable, Iterator
from email import errors, policy
from email.headerregistry import DateHeader, HeaderRegistry, UniqueDateHeader
from email.message import EmailMessage
from email.utils import parsedate_to_datetime

from .doc_text import decode_text_bytes

# WHY: every label of the WHATWG Encoding "EUC-KR" format is Windows code page 949. Python reads most of them as
# KS X 1001 alone, which loses 8,822 Hangul syllables, and does not know the others.
KOREAN_CHARSET_LABELS = frozenset(
    {
        "cseuckr",
        "csksc56011987",
        "euc-kr",
        "iso-ir-149",
        "korean",
        "ks_c_5601-1987",
        "ks_c_5601-1989",
        "ksc5601",
        "ksc_5601",
        "windows-949",
    }
)
# WHY: RFC 2047 encoded words (``=?label?B?``) and RFC 2231 parameters (``name*=label'lang'``) hold the label.
_KOREAN_HEADER_LABEL = re.compile(
    r"(=\?|\*=\s*\"?)(?:" + "|".join(sorted(map(re.escape, KOREAN_CHARSET_LABELS), reverse=True)) + r")(?=[?*'])", re.IGNORECASE
)


_CLOCK_OFFSET = re.compile(r"(?<!\d)\d{1,2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?\s*([+-])(\d{2}):?(\d{2})(?!\d)")


def invalid_time_offset(value: str) -> bool:
    """Both datetime and the mail parser carry excess offset minutes into the hour."""
    zone = _CLOCK_OFFSET.search(value)
    return zone is not None and (int(zone[2]) >= 24 or int(zone[3]) >= 60)


class _DateParsing:
    """A date whose numbers overflow ``datetime`` keeps its text and gets a defect, as any other invalid date does.

    A date with a missing or unknown zone (``KST``), or with a 12-hour clock, also keeps its text: the base class
    prints it with ``-0000``, which is Universal Time (RFC 5322 3.3).
    """

    @classmethod
    def parse(cls, value, kwds):  # type: ignore[no-untyped-def]
        try:
            if isinstance(value, str) and invalid_time_offset(value):
                raise ValueError
            super().parse(value, kwds)
        except (ValueError, OverflowError):
            DateHeader.parse("", kwds)
            kwds["defects"][-1] = errors.InvalidDateDefect("Invalid date value or format")
            kwds["decoded"] = value
        moment = kwds["datetime"]
        if (
            isinstance(value, str)
            and moment is not None
            and moment.tzinfo is None
            and parse_mail_date(value) != moment.replace(tzinfo=dt.timezone.utc)
        ):
            kwds["decoded"] = " ".join(value.split())
            kwds["parse_tree"] = cls.value_parser(kwds["decoded"])


class _MailDateHeader(_DateParsing, DateHeader):
    pass


class _MailUniqueDateHeader(_DateParsing, UniqueDateHeader):
    pass


MAIL_HEADER_FACTORY = HeaderRegistry()
MAIL_HEADER_FACTORY.map_to_type("date", _MailUniqueDateHeader)
MAIL_HEADER_FACTORY.map_to_type("resent-date", _MailDateHeader)
MAIL_HEADER_FACTORY.map_to_type("orig-date", _MailDateHeader)


class MailPolicy(policy.EmailPolicy):
    """``policy.default`` for reading: Korean header charsets are CP949; stored header text is not changed.

    A header stored as raw bytes without an encoded word reads as UTF-8 (RFC 6532), else as CP949.
    """

    def header_fetch_parse(self, name, value):  # type: ignore[no-untyped-def]
        if not hasattr(value, "name"):
            value = _KOREAN_HEADER_LABEL.sub(r"\1cp949", _unlabelled_header_text(value))
        return super().header_fetch_parse(name, value)


def _unlabelled_header_text(value: str) -> str:
    if value.isascii():
        return value
    try:
        raw = value.encode("ascii", errors="surrogateescape")
    except UnicodeEncodeError:
        return value
    for codec in ("utf-8", "cp949"):
        try:
            return raw.decode(codec)
        except UnicodeDecodeError:
            continue
    return value


MAIL_POLICY = MailPolicy(header_factory=MAIL_HEADER_FACTORY)


def part_content(part: EmailMessage) -> object:
    """``part.get_content()``, with text under a Korean charset label decoded as CP949 and 8-bit text
    without a charset label decoded by its bytes (UTF-8, CP949)."""
    if part.get_content_maintype() == "text":
        charset = str(part.get_param("charset", "")).strip().lower()
        if charset in KOREAN_CHARSET_LABELS:
            return part.get_payload(decode=True).decode("cp949", errors="replace")
        if charset in {"", "us-ascii"}:
            raw = part.get_payload(decode=True) or b""
            if not raw.isascii():
                return decode_text_bytes(raw)
    return part.get_content()


def unknown_charset(part: EmailMessage) -> str:
    """The charset label of a text part when no decoder for it exists, else ``""``."""
    if part.get_content_maintype() != "text":
        return ""
    label = str(part.get_param("charset", "ascii"))
    if label.strip().lower() in KOREAN_CHARSET_LABELS:
        return ""
    try:
        b"a".decode(label, errors="replace")
    except (LookupError, ValueError):
        return label or "(empty)"
    return ""


def part_text(part: EmailMessage) -> object:
    """``part_content``; under an unknown charset the bytes read as UTF-8, with U+FFFD for what is not UTF-8.
    A caller reports ``unknown_charset`` beside such text."""
    if unknown_charset(part):
        return (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
    return part_content(part)


def is_enclosed_message(part: EmailMessage) -> bool:
    """A message as one attachment (RFC 2046 5.2.1); "message/global" is its UTF-8 form (RFC 6532)."""
    return part.get_content_type() in {"message/rfc822", "message/global"} and part.is_multipart()


_NO_QUOTED_PRINTABLE = re.compile(rb"=(?![0-9A-Fa-f]{2}|[ \t]*\r?\n|\Z)")


def enclosed_mail_bytes(part: EmailMessage, stored: bytes) -> bytes:
    """The mail in ``stored``, the bytes of the enclosed message ``part``, without the transfer encoding of the part.

    Some programs name an encoding and store the mail as it is; it is returned unchanged. Base64 with other characters in it
    raises ``ValueError``.
    """
    encoding = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
    if encoding == "base64" and not part.get_payload(0).keys():
        text = b"".join(stored.split())
        # WHY: encoding: a mail that was cut ends inside a group of four characters; two or three of them still hold bytes.
        text = text[:-1] if len(text) % 4 == 1 else text
        return base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    if encoding == "quoted-printable" and not _NO_QUOTED_PRINTABLE.search(stored):
        return quopri.decodestring(stored)
    return stored


def is_named_part(message: EmailMessage, part: EmailMessage) -> bool:
    """A file name on a child identifies a file. A root text part may name the body itself."""
    return part is not message and bool(part.get_filename())


def iter_attachment_parts(
    message: EmailMessage, parts: Iterable[EmailMessage], *, body_parts: set[EmailMessage] | None = None
) -> Iterator[EmailMessage]:
    """The files and enclosed messages among ``parts``, a top-down walk of ``message``.

    RFC 2183 2: Content-Disposition is optional, so a part without ``attachment`` counts when it has a file
    name or is no text. When the reader supplies its body selection, also list any text outside it.
    A message that is itself one file (not multipart, no text) is that file.
    """
    alternatives: set[int] = set()
    for part in parts:
        if part.get_content_type() == "multipart/alternative" and part.is_multipart():
            alternatives.update(id(child) for child in part.iter_parts())
        if part is message and part.is_multipart() and not is_enclosed_message(part):
            continue
        maintype = part.get_content_maintype()
        if part.get_content_disposition() == "attachment" or is_enclosed_message(part):
            yield part
        elif part.is_multipart() or maintype == "multipart":
            continue
        elif maintype == "text":
            if is_named_part(message, part) or (body_parts is not None and part not in body_parts and part.get_payload()):
                yield part
        elif id(part) not in alternatives or part.get_filename():
            yield part


MESSAGE_INCOMPLETE_KO = "메일이 중간에서 끝납니다. 뒷부분의 본문과 첨부가 없을 수 있습니다."
ATTACHMENT_INCOMPLETE_KO = "첨부의 내용이 중간에서 끝납니다. 크기와 SHA-256은 남아 있는 부분의 값이며 원래 첨부의 값이 아닙니다."


def headers_end(raw: bytes) -> bool:
    """Whether the empty line that ends the headers is there (RFC 5322 2.1); an mbox also puts one after every message (RFC 4155)."""
    return re.search(rb"\r?\n\r?\n", raw) is not None


def _lacks_end(part: EmailMessage) -> bool:
    return any(isinstance(defect, (errors.CloseBoundaryNotFoundDefect, errors.StartBoundaryNotFoundDefect)) for defect in part.defects)


def _open_parts(message: EmailMessage) -> Iterator[EmailMessage]:
    """``message`` and the last part of each of its parts that is still open where the file ends."""
    yield message
    if message.is_multipart():
        whole = message.get_content_maintype() == "multipart" and not _lacks_end(message)
        for part in message.iter_parts():
            if not (whole and is_enclosed_message(part)):
                yield from _open_parts(part)


def missing_end(message: EmailMessage, raw: bytes | None = None) -> tuple[bool, set[int]]:
    """Whether ``message`` stops before its own end, and ``id(part)`` of the last part it still holds.

    RFC 2046 5.1.1: a multipart ends with its closing delimiter. RFC 5322 2.1: an empty line ends the headers, so
    ``raw`` (the bytes ``message`` was parsed from) without one that also lacks the last line break stops inside them.
    A multipart that has its end is whole, also when a message attached to it is a shortened copy (RFC 3462 2)."""
    cut = raw is not None and bool(raw.strip()) and not raw.endswith(b"\n") and not headers_end(raw)
    last: set[int] = set()
    for part in _open_parts(message):
        if _lacks_end(part):
            cut = True
            while part.is_multipart() and part.get_payload():
                part = part.get_payload()[-1]
                last.add(id(part))
    return cut, last


def part_bytes(part: EmailMessage) -> tuple[bytes, bool]:
    """The decoded content of ``part`` and whether its transfer encoding stops in the middle (RFC 2045 6.8)."""
    data = part.get_payload(decode=True) or b""
    if str(part.get("Content-Transfer-Encoding") or "").strip().lower() != "base64":
        return data, False
    if any(isinstance(defect, errors.InvalidBase64LengthDefect) for defect in part.defects):
        # WHY: format: one character more than a multiple of four cannot be base64; the parser then returns the encoded text itself.
        letters = re.sub(rb"[^A-Za-z0-9+/]", b"", data)
        return base64.b64decode(letters[: len(letters) // 4 * 4]), True
    return data, any(isinstance(defect, errors.InvalidBase64PaddingDefect) for defect in part.defects)


_MERIDIEM_CLOCK = re.compile(r"\b(\d{1,2})(:\d{2}(?::\d{2})?)\s*([ap])\.?m\b\.?", re.IGNORECASE)


def _day_clock(match: re.Match[str]) -> str:
    hour, afternoon = int(match[1]), match[3] in "pP"
    if 1 <= hour <= 12:
        hour = hour % 12 + 12 * afternoon
    elif afternoon == (hour < 12):
        return match[0]
    return f"{hour:02}{match[2]} "


def parse_mail_date(value: str) -> dt.datetime | None:
    """RFC 5322 date-time; ``None`` for text that is no date or a date ``datetime`` cannot hold.

    ``-0000`` is Universal Time (RFC 5322 3.3); a date whose zone is missing or unknown stays naive.
    A leap second (``10:00:60``) reads as second 59, as in a calendar file.
    """
    # WHY: format: exports and some mailers write ``1:30:00 PM +0900``; the parser takes PM for an unknown zone and stops there.
    clock = _MERIDIEM_CLOCK.sub(_day_clock, value, count=1).strip()
    if invalid_time_offset(clock):
        return None
    clock = re.sub(r"([\sT]\d{1,2}:\d{2}:)60(?!\d)", r"\g<1>59", clock, count=1)
    try:
        if re.match(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:", clock):
            # WHY: Python 3.10 expects an attached ±HH:MM offset even when mail exports include a space.
            if clock.endswith("Z"):
                clock = clock[:-1].rstrip() + "+00:00"
            elif zone := re.search(r"([+-]\d{2}):?(\d{2})$", clock):
                clock = clock[:zone.start()].rstrip() + f"{zone[1]}:{zone[2]}"
            return dt.datetime.fromisoformat(clock)
        clock = re.sub(r"([+-]\d{2}):?(\d{2})(?=\(|\s|$)", r"\1\2", clock, count=1)
        clock = re.sub(r"([+-]\d{4})(?=\()", r"\1 ", clock, count=1)
        moment = parsedate_to_datetime(clock)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if moment.tzinfo is None and re.search(r"\s-0000\s*(?:\(|$)", clock):
        return moment.replace(tzinfo=dt.timezone.utc)
    return moment
