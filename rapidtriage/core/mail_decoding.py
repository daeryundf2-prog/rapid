"""Mail header policy, Korean charsets and date reading shared by every EML, mbox and mail export reader."""

from __future__ import annotations

import datetime as dt
import re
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


class _DateParsing:
    """A date whose numbers overflow ``datetime`` keeps its text and gets a defect, as any other invalid date does."""

    @classmethod
    def parse(cls, value, kwds):  # type: ignore[no-untyped-def]
        try:
            super().parse(value, kwds)
        except OverflowError:
            DateHeader.parse("", kwds)
            kwds["defects"][-1] = errors.InvalidDateDefect("Invalid date value or format")
            kwds["decoded"] = value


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


def is_attachment_part(part: EmailMessage) -> bool:
    """Whether ``part`` (below the message root) is a file of its own rather than body text or a container.

    ``Content-Disposition`` is optional (RFC 2183 2), so a part with a file name and any part that is no text
    (an inline image) count too; so does an enclosed message (RFC 2046 5.2.1).
    """
    if part.get_content_disposition() == "attachment":
        return True
    if part.is_multipart():
        return part.get_content_type() in {"message/rfc822", "message/global"}
    return bool(part.get_filename()) or part.get_content_maintype() not in {"text", "multipart", "message"}


def raw_mail_date(message: EmailMessage) -> str:
    """The stored text of the Date header. ``str(message["Date"])`` rewrites a missing or unknown zone as ``-0000``."""
    return next((" ".join(str(value).split()) for name, value in message.raw_items() if name.lower() == "date"), "")


def parse_mail_date(value: str) -> dt.datetime | None:
    """RFC 5322 date-time; ``None`` for text that is no date or a date ``datetime`` cannot hold.

    ``-0000`` is Universal Time (RFC 5322 3.3); a date whose zone is missing or unknown stays naive.
    """
    try:
        moment = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if moment.tzinfo is None and re.search(r"\s-0000\s*(?:\(|$)", value):
        return moment.replace(tzinfo=dt.timezone.utc)
    return moment
