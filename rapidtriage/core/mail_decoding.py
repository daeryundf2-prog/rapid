"""Mail header policy, Korean charsets and date reading shared by every EML, mbox and mail export reader."""

from __future__ import annotations

import datetime as dt
import re
from email import errors, policy
from email.headerregistry import DateHeader, HeaderRegistry, UniqueDateHeader
from email.message import EmailMessage
from email.utils import parsedate_to_datetime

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
    """A date whose numbers overflow ``datetime`` keeps its text and gets a defect, as any other invalid date does.

    A date with a missing or unknown zone (``KST``) also keeps its text: the base class prints it with ``-0000``,
    which is Universal Time (RFC 5322 3.3).
    """

    @classmethod
    def parse(cls, value, kwds):  # type: ignore[no-untyped-def]
        try:
            super().parse(value, kwds)
        except OverflowError:
            DateHeader.parse("", kwds)
            kwds["defects"][-1] = errors.InvalidDateDefect("Invalid date value or format")
            kwds["decoded"] = value
        moment = kwds["datetime"]
        if isinstance(value, str) and moment is not None and moment.tzinfo is None and parse_mail_date(value).tzinfo is None:
            kwds["decoded"] = " ".join(value.split())


class _MailDateHeader(_DateParsing, DateHeader):
    pass


class _MailUniqueDateHeader(_DateParsing, UniqueDateHeader):
    pass


MAIL_HEADER_FACTORY = HeaderRegistry()
MAIL_HEADER_FACTORY.map_to_type("date", _MailUniqueDateHeader)
MAIL_HEADER_FACTORY.map_to_type("resent-date", _MailDateHeader)
MAIL_HEADER_FACTORY.map_to_type("orig-date", _MailDateHeader)


class MailPolicy(policy.EmailPolicy):
    """``policy.default`` for reading: Korean header charsets are CP949; stored header text is not changed."""

    def header_fetch_parse(self, name, value):  # type: ignore[no-untyped-def]
        if not hasattr(value, "name"):
            value = _KOREAN_HEADER_LABEL.sub(r"\1cp949", value)
        return super().header_fetch_parse(name, value)


MAIL_POLICY = MailPolicy(header_factory=MAIL_HEADER_FACTORY)


def part_content(part: EmailMessage) -> object:
    """``part.get_content()``, with text under a Korean charset label decoded as CP949."""
    if part.get_content_maintype() == "text" and str(part.get_param("charset", "")).strip().lower() in KOREAN_CHARSET_LABELS:
        return part.get_payload(decode=True).decode("cp949", errors="replace")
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


def parse_mail_date(value: str) -> dt.datetime | None:
    """RFC 5322 date-time; ``None`` for text that is no date or a date ``datetime`` cannot hold.

    ``-0000`` is Universal Time (RFC 5322 3.3); a date whose zone is missing or unknown stays naive.
    A leap second (``10:00:60``) reads as second 59, as in a calendar file.
    """
    try:
        moment = parsedate_to_datetime(re.sub(r"(\s\d{1,2}:\d{2}:)60(?!\d)", r"\g<1>59", value, count=1))
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if moment.tzinfo is None and re.search(r"\s-0000\s*(?:\(|$)", value):
        return moment.replace(tzinfo=dt.timezone.utc)
    return moment
