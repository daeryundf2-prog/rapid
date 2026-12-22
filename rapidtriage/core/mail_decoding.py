"""Mail header policy and date reading shared by every EML, mbox and mail export reader."""

from __future__ import annotations

import datetime as dt
from email import errors, policy
from email.headerregistry import DateHeader, HeaderRegistry, UniqueDateHeader
from email.utils import parsedate_to_datetime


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
MAIL_POLICY = policy.EmailPolicy(header_factory=MAIL_HEADER_FACTORY)


def parse_mail_date(value: str) -> dt.datetime | None:
    """RFC 5322 date-time; ``None`` for text that is no date or a date ``datetime`` cannot hold."""
    try:
        return parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
