"""Times whose zone or time of day the evidence does not record, read by every consumer after the parser.

Expected values are worked out by hand from the format documents named in each test.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.row_conditions import parse_row_conditions, row_reading
from rapidtriage.artifacts.windows.system.setupapi_usb import (
    setupapi_usb_device_rows,
)
from rapidtriage.core.filetime import LOCAL_TIMEZONE_LABELS
from rapidtriage.core.timeline import TIMELINE_FIELD_MAP
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.user_activity import classify_row

REPO = Path(__file__).resolve().parents[1]
WALL = "2024-03-05T08:00:00.000"


def events(artifact_type: str, details: dict[str, object]) -> list[dict[str, object]]:
    payload = {"kind": "windows-registry", "artifacts": [{"artifact_type": artifact_type, "path": "p", "details": details}]}
    return extract_artifact_events(payload, Path("a.json"))


class SetupApiZoneTests(unittest.TestCase):
    """The ``time_stamp`` of a SetupAPI text log section is local time (Microsoft, Format of a Text Log Section Header)."""

    def test_device_row_says_that_its_time_has_no_zone(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "setupapi.dev.log"
            log.write_text("x", encoding="utf-8")
            device = {"device_id": "USB\\VID_0781&PID_5581\\1", "first_timestamp_hint": WALL, "last_timestamp_hint": WALL}
            (row,) = setupapi_usb_device_rows(log, {"devices": [device]})
        self.assertEqual((row.details["timestamp"], row.details["timestamp_timezone"]), (WALL, "local-unknown"))

    def test_time_conditions_do_not_read_it_as_utc(self) -> None:
        # 08:00 on an unknown clock is neither 08:00 KST nor 17:00 KST; the row has no label in outputs written earlier.
        old = {"artifact_type": "usb-setupapi-device", "details": {"timestamp": WALL, "first_install_at": WALL}}
        self.assertTrue(row_reading(old, "artifacts")[1])
        window = parse_row_conditions(time_from="2024-03-05T16:55:00+09:00", time_to="2024-03-05T17:05:00+09:00")
        self.assertFalse(window.matches(old, "artifacts"))
        self.assertTrue(parse_row_conditions(hours="08-09", tz="Asia/Seoul").matches(old, "artifacts"))
        self.assertFalse(parse_row_conditions(hours="17-18", tz="Asia/Seoul").matches(old, "artifacts"))

    def test_user_activity_names_the_zone_of_the_time_it_quotes(self) -> None:
        row = classify_row("usb-setupapi-device", "windows-system", {"details": {"first_install_at": WALL, "product": "Stick"}})
        self.assertEqual((row.other_time, row.other_time_zone), (WALL, "local-unknown"))


class FieldZoneTests(unittest.TestCase):
    def test_a_field_label_outranks_the_declared_zone(self) -> None:
        details = {"message_timestamp": "2024-05-06T07:08:10+09:00", "edited_at": "2024-05-06T07:30:00", "edited_at_timezone": "local-unknown"}
        found = {event["timestamp_kind"]: (event["timestamp"], event["timezone"]) for event in events("mobile-message", details)}
        self.assertEqual(found, {"message": ("2024-05-05T22:08:10+00:00", "UTC"), "edited": ("2024-05-06T07:30:00", "local-unknown")})

    def test_console_knows_every_field_the_timeline_reads_as_a_wall_clock(self) -> None:
        source = (REPO / "frontend/src/features/grid/columns/common.ts").read_text(encoding="utf-8")
        listed = set(re.findall(r'"(\w+)"', source.split("WALL_CLOCK_FIELDS: ReadonlySet<string> = new Set([")[1].split("]")[0]))
        declared = {
            field.path
            for fields in TIMELINE_FIELD_MAP.values()
            for field in fields
            if (field.timezone in LOCAL_TIMEZONE_LABELS or not field.timezone) and re.fullmatch(r"\w+", field.path)
        }
        # ``timestamp`` and ``sent_at`` take the row's own label: other types of the same key are UTC.
        self.assertEqual(declared - {"timestamp", "sent_at"}, listed)


class DateOnlyTests(unittest.TestCase):
    """Uninstall ``InstallDate`` is ``YYYYMMDD`` and shadow(5) counts days: neither records a time of day."""

    def test_an_install_day_is_not_an_event_at_midnight(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "20240501", "display_name": "x"})
        self.assertEqual((event["timestamp"], event["details"]["time_precision"]), ("2024-05-01T00:00:00", "date"))
        self.assertIn("날짜만 기록됨", event["summary"])
        # 2024-05-01 is a Wednesday: a weekday, and no hour that could be outside office hours.
        self.assertFalse(parse_row_conditions(offhours=True, tz="Asia/Seoul").matches(event, "timeline"))
        self.assertFalse(parse_row_conditions(hours="00-01").matches(event, "timeline"))
        self.assertTrue(parse_row_conditions(weekday=["wed"], tz="America/New_York").matches(event, "timeline"))

    def test_a_weekend_install_day_is_outside_office_days(self) -> None:
        (event,) = events("windows-installed-program", {"install_date": "2024-05-04"})
        self.assertTrue(parse_row_conditions(offhours=True).matches(event, "timeline"))

    def test_a_recorded_midnight_stays_a_time(self) -> None:
        (event,) = events("windows-service-config", {"key_last_written_at": "2024-05-01T00:00:00+00:00"})
        self.assertNotIn("time_precision", event["details"])
        self.assertTrue(parse_row_conditions(hours="00-01").matches(event, "timeline"))


if __name__ == "__main__":
    unittest.main()
