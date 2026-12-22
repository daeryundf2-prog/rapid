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


def parse_mail_date(value: str) -> dt.datetime | None:
    """RFC 5322 date-time; ``None`` for text that is no date or a date ``datetime`` cannot hold."""
    try:
        return parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
