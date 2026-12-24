"""The time columns of a vendor export: which cells hold the time of a row, and what they leave open.

A time with a written offset is an instant. A time without one stays the wall clock the export wrote, marked
``local-unknown``. Text whose meaning the export does not settle (day and month, the epoch of a number) is no time.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .._shared import optional_text
from .._written_time import DayMonthOrder, is_clock_only, is_day_only
from .constants import TIMESTAMP_KEYS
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
            if is_clock_only(clock) and is_day_only(date):
                fields = self.cell(f"{date} {clock}")
                if fields["timestamp"]:
                    return fields
                unread = unread or fields
        return unread

    def row(self, row: Mapping[str, object], extra_keys: tuple[str, ...] = ()) -> dict[str, str]:
        """The time of a row. An instant wins over a wall clock, and a time over a day: columns such as ``Date`` and ``Time``
        repeat an exact ``Timestamp`` in local time."""
        exact = self.cell(first_value(row, (*EXACT_KEYS, *WHOLE_KEYS)))
        if _is_instant(exact):
            return exact
        joined = self._joined(row)
        if joined and (_is_instant(joined) or (joined["timestamp"] and not _has_clock(exact))):
            return joined
        if _has_clock(exact):
            return exact
        if joined and not exact["timestamp"]:
            return joined
        keys = (*EXACT_KEYS, *TIMESTAMP_KEYS, "timestamptime", "timestampdate", *extra_keys)
        cells = [value for key in keys if (value := first_value(row, (key,))) != ""]
        # WHY: format: a clock alone is half of a timestamp; the date column beside it may hold the whole one.
        return self.cell(next((value for value in cells if not is_clock_only(optional_text(value).strip())), cells[0] if cells else ""))

    def named(self, name: str, value: object) -> dict[str, str]:
        """:meth:`cell` for another column: ``name``, and ``name_raw`` / ``name_timezone`` for what is open."""
        fields = self.cell(value)
        named = {name: fields["timestamp"]}
        if "timestamp_status" in fields:
            named[f"{name}_raw"] = fields["timestamp_raw"]
        if "timestamp_timezone" in fields:
            named[f"{name}_timezone"] = fields["timestamp_timezone"]
        return named
