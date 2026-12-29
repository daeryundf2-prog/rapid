"""The time columns of a vendor export: which cells hold the time of a row, and what they leave open.

A time with a written offset is an instant. A time without one stays the wall clock the export wrote, marked
``local-unknown``. Text whose meaning the export does not settle (day and month, the epoch of a number) is no time.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .._shared import optional_text
from .._written_time import DayMonthOrder, is_clock_only, is_day_only
from .constants import CREATED_KEYS, RECEIVED_KEYS, SENT_KEYS
from .helpers import csv_message_timestamp, first_value

# WHY: export format: a Telegram file has the exact UTC timestamp beside the local one; a report may split date and clock.
EXACT_KEYS = ("dateunixtime", "timestampunixtime")
WHOLE_KEYS = ("timestamp", "datetime")
SPLIT_KEYS = (("timestampdate", "timestamptime"), ("date", "time"), ("startdate", "starttime"))
VISIT_KEYS = ("lastvisited", "visittime")
INSTALL_KEYS = ("installed", "installedtime", "installdate")
EDIT_KEYS = ("editedunixtime", "edited", "editedat", "lastedited", "updated")
START_KEYS = ("start", "starttime", "sleepstart")
END_KEYS = ("end", "endtime", "sleepend")
# WHY: normalized column names of the message schema: WhatsApp receipt_server_timestamp, Signal date_server / server_timestamp.
# A column of the time the device received the message is no server time.
SERVER_TIMESTAMP_KEYS = ("servertimestamp", "servertime", "serverdate", "dateserver", "receiptservertimestamp")


def _is_instant(fields: Mapping[str, str]) -> bool:
    return bool(fields["timestamp"]) and "timestamp_timezone" not in fields


def _has_clock(fields: Mapping[str, str]) -> bool:
    return len(fields["timestamp"]) > 10


def _day(fields: Mapping[str, str]) -> dt.date:
    return dt.date.fromisoformat(fields["timestamp"][:10])


def _may_be_time(value: object) -> bool:
    """Whether a cell under Sent or Received can be a time: exports also write a flag (``1``, ``Yes``) there."""
    text = optional_text(value).strip()
    return len(text) > 5 and any(char.isdigit() for char in text)


def _same_moment(wall_clock: Mapping[str, str], instant: Mapping[str, str]) -> bool:
    """Whether a time without a zone is ``instant`` as clocks of some whole-hour zone show it."""
    moment = dt.datetime.fromisoformat(instant["timestamp"]).astimezone(dt.timezone.utc).replace(tzinfo=None)
    apart = dt.datetime.fromisoformat(wall_clock["timestamp"]) - moment
    return -12 <= apart / dt.timedelta(hours=1) <= 14 and not apart % dt.timedelta(hours=1)


def _filled(row: Mapping[str, object], keys: Iterable[str]) -> list[object]:
    return [value for key in keys if (value := first_value(row, (key,))) != ""]


class ExportTimes:
    """Reads the time cells of the rows of one export file."""

    def __init__(self, path: Path, rows: Sequence[Mapping[str, object]] = ()) -> None:
        self._csv = path.suffix.lower() == ".csv"
        self._order = DayMonthOrder(lambda: rows)

    def cell(self, value: object) -> dict[str, str]:
        """``timestamp`` with ``timestamp_raw``, and ``timestamp_status`` / ``timestamp_timezone`` for what is open."""
        raw = optional_text(value).strip()
        if not raw:
            return {"timestamp": ""}
        if self._csv and "timestamp_status" in (compact := csv_message_timestamp(raw)):
            return compact
        text, status = self._order.read(raw)
        fields = {"timestamp": text, "timestamp_raw": raw}
        if status:
            fields["timestamp_status"] = status
        if text and status:
            fields["timestamp_timezone"] = UNDECLARED_WALL_CLOCK_TIMEZONE
        return fields

    def _joined(self, row: Mapping[str, object]) -> dict[str, str] | None:
        """The time of an export that writes date and clock in two columns."""
        unread = None
        for date_key, clock_key in SPLIT_KEYS:
            date, clock = (optional_text(row.get(key)).strip() for key in (date_key, clock_key))
            # WHY: format: spreadsheets store a day as its midnight; the clock beside it is then the time of the row.
            date = re.sub(r"[ T]00:00(?::00(?:\.0+)?)?$", "", date)
            if is_clock_only(clock) and is_day_only(date):
                fields = self.cell(f"{date} {clock}")
                if fields["timestamp"]:
                    return fields
                unread = unread or fields
        return unread

    def _first_read(self, values: Iterable[object], unread: list[dict[str, str]]) -> dict[str, str]:
        """Prefer instants, then clocks, then dates within a group of equivalent columns."""
        best = {"timestamp": ""}
        for value in values:
            fields = self.cell(value)
            if _is_instant(fields):
                return fields
            if fields["timestamp"]:
                if not best["timestamp"] or (_has_clock(fields) and not _has_clock(best)):
                    best = fields
                continue
            if "timestamp_raw" in fields and fields not in unread:
                unread.append(fields)
        return best

    def _finer_date(self, row: Mapping[str, object], found: dict[str, str]) -> dict[str, str]:
        """The ``date`` cell when it states the moment of ``found`` with a zone or clock that ``found`` lacks."""
        date = self.cell(row.get("date"))
        finer = _is_instant(date) or (_has_clock(date) and not _has_clock(found))
        # WHY: time zone format: the same moment has another day in another zone, but never one further than the next.
        return date if finer and abs(_day(date) - _day(found)).days <= 1 else found

    def _row_time(self, row: Mapping[str, object], extra_keys: tuple[str, ...], unread: list[dict[str, str]]) -> dict[str, str]:
        exact = self._first_read(_filled(row, (*EXACT_KEYS, *WHOLE_KEYS)), unread)
        if _is_instant(exact):
            return exact
        if exact["timestamp"]:
            exact = self._finer_date(row, exact)
            if _is_instant(exact):
                return exact
        joined = self._joined(row)
        if joined and (_is_instant(joined) or (joined["timestamp"] and not _has_clock(exact))):
            return joined
        if exact["timestamp"]:
            if _has_clock(exact):
                return exact
            return self._clock_of_day(row, exact)
        if joined:
            unread.insert(0, joined)
        for keys in (extra_keys, ("time", "date", "timestamptime", "timestampdate"), CREATED_KEYS, SENT_KEYS, RECEIVED_KEYS, ("starttime",)):
            cells = _filled(row, keys)
            found = self._first_read([value for value in cells if not is_clock_only(optional_text(value).strip())] or cells[:1], unread)
            if found["timestamp"]:
                return found
        return {"timestamp": ""}

    def _clock_of_day(self, row: Mapping[str, object], day: dict[str, str]) -> dict[str, str]:
        """``day`` with the clock another column of the row gives the same event, else ``day``."""
        best = day
        for value in _filled(row, ("date", "time", "timestampdate", "timestamptime")):
            text = optional_text(value).strip()
            fields = self.cell(f"{day['timestamp']} {text}" if is_clock_only(text) else text)
            if not _has_clock(fields):
                continue
            # WHY: a UTC timestamp can lie one day beside the local date; one further away tells of another event.
            apart = dt.date.fromisoformat(fields["timestamp"][:10]) - dt.date.fromisoformat(day["timestamp"])
            if abs(apart.days) > 1:
                continue
            if _is_instant(fields):
                return fields
            if best is day:
                best = fields
        return best

    def row(self, row: Mapping[str, object], extra_keys: tuple[str, ...] = ()) -> dict[str, str]:
        """The time of a row. An instant wins over a wall clock, and a time over a day: columns such as ``Date`` and ``Time``
        repeat an exact ``Timestamp`` in local time. A cell that is no time (a zero for "not set") gives way to the next one
        and stays in ``timestamp_unread_raw``."""
        unread: list[dict[str, str]] = []
        return self._with_unread(self._row_time(row, extra_keys, unread), unread)

    @staticmethod
    def _with_unread(found: dict[str, str], unread: list[dict[str, str]]) -> dict[str, str]:
        if not found["timestamp"]:
            return unread[0] if unread else found
        if unread:
            found["timestamp_unread_raw"] = "; ".join(f"{cell['timestamp_raw']} ({cell['timestamp_status']})" for cell in unread)
        return found

    def communication(self, row: Mapping[str, object], *, mail: bool) -> dict[str, str]:
        """A delivery never supplies a missing send time. Preserve both clocks with their respective zones."""
        unread: list[dict[str, str]] = []
        sent = self._first_read([cell for cell in _filled(row, SENT_KEYS) if _may_be_time(cell)], unread)
        received = self._first_read([cell for cell in _filled(row, RECEIVED_KEYS) if _may_be_time(cell)], unread)
        other = {key: value for key, value in row.items() if key not in SENT_KEYS + RECEIVED_KEYS}
        if _is_instant(sent):
            primary, kind = sent, "sent"
        else:
            other_unread: list[dict[str, str]] = []
            primary = self._row_time(other, (), other_unread)
            kind = "event" if mail else "recorded-message-time"
            if _has_clock(sent) and _is_instant(primary) and _same_moment(sent, primary):
                kind = "sent"
            elif sent["timestamp"] and (_has_clock(sent) or not _has_clock(primary)):
                primary, kind = sent, "sent"
            else:
                unread += other_unread
            if not mail and not primary["timestamp"] and received["timestamp"]:
                primary, kind = received, "received"
        result = self._with_unread(primary, unread)
        if result["timestamp"]:
            result["timestamp_kind"] = kind
        if received["timestamp"] and primary is not received:
            result.update({key.replace("timestamp", "received_at", 1): value for key, value in received.items()})
        elif mail:
            result["received_at"] = ""
        return result

    def named(self, name: str, value: object) -> dict[str, str]:
        """:meth:`cell` for another column: ``name``, and ``name_raw`` / ``name_timezone`` for what is open."""
        fields = self.cell(value)
        named = {name: fields["timestamp"]}
        if "timestamp_status" in fields:
            named[f"{name}_raw"] = fields["timestamp_raw"]
        if "timestamp_timezone" in fields:
            named[f"{name}_timezone"] = fields["timestamp_timezone"]
        return named
