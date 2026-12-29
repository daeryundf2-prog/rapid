"""Times keep their recorded precision and zone in the list filter, the histogram and the timeline."""

from __future__ import annotations

import unittest
from pathlib import Path

from rapidtriage.api.app.row_conditions import parse_row_conditions
from rapidtriage.api.app.timeline_hist import build_timeline_histogram
from rapidtriage.core.timeline.builder import TimelineBuilder
from rapidtriage.core.timeline.file_events import extract_file_events
from rapidtriage.core.timeline.stats import TimelineStats


def event(timestamp: str, **details: object) -> dict[str, object]:
    return {"timestamp": timestamp, "timezone": "UTC", "source": "fs", "event_type": "modified", "path": "a", "details": details}


def inside(row: dict[str, object], start: str | None, end: str | None, collection: str = "timeline", tz: str = "UTC") -> bool | None:
    conditions = parse_row_conditions(time_from=start, time_to=end, tz=tz)
    assert conditions is not None
    return conditions.matches(row, collection)


class RowTimeTests(unittest.TestCase):
    def test_seventh_digit_decides(self) -> None:
        bound = "2024-01-01T00:00:00.0000007Z"
        for digit, expected in ((1, False), (6, False), (7, True), (8, False)):
            with self.subTest(digit):
                self.assertIs(inside(event(f"2024-01-01T00:00:00.000000{digit}Z"), bound, bound), expected)
        self.assertTrue(inside(event("2024-01-01T00:00:00.0000009Z"), "2024-01-01T00:00:00.0000009Z", "2024-01-01T00:00:00.0000009Z"))
        self.assertTrue(inside(event("2024-01-01T00:00:00.0000009Z"), None, "2024-01-01T00:00:00Z"))
        conditions = [parse_row_conditions(time_from=f"2024-01-01T00:00:00.000000{digit}Z") for digit in (1, 7)]
        self.assertNotEqual(conditions[0].cache_key(), conditions[1].cache_key())
        described = parse_row_conditions(time_from=bound, time_to="2024-01-01T00:00:00.0000009Z").describe()
        self.assertEqual(
            (described["from"], described["to"], described["to_exclusive"]),
            ("2024-01-01T00:00:00.0000007+00:00", "2024-01-01T00:00:00.0000009+00:00", "2024-01-01T00:00:00.000001+00:00"),
        )

    def test_artifact_row_uses_its_100ns_sibling(self) -> None:
        details = {"timestamp": "2024-01-01T00:00:00.000000+00:00", "timestamp_100ns": "2024-01-01T00:00:00.0000007Z"}
        row = {"artifact_type": "eventlog-event", "details": details}
        self.assertTrue(inside(row, "2024-01-01T00:00:00.0000007Z", None, "artifacts"))
        self.assertFalse(inside(row, "2024-01-01T00:00:00.0000008Z", None, "artifacts"))

    def test_offset_label_of_the_row_applies_once(self) -> None:
        def row(text: str, zone: str = "+09:00") -> dict[str, object]:
            return {"artifact_type": "lab-entry", "details": {"timestamp": text, "timestamp_timezone": zone}}

        minute = "2024-05-30T00:00Z"
        self.assertTrue(inside(row("2024-05-30T09:00:00"), minute, minute, "artifacts"))
        self.assertTrue(inside(row("2024-05-30T09:00:00+09:00"), minute, minute, "artifacts"))
        self.assertFalse(inside(row("2024-05-30T00:00:00"), minute, minute, "artifacts"))
        self.assertIsNone(inside(row("2024-05-30T09:00:00", "local-unknown"), minute, minute, "artifacts"))
        self.assertIsNone(inside(row("2024-05-30T09:00:00", "+24:00"), minute, minute, "artifacts"))

    def test_timeline_filter_histogram_and_workbook_share_the_offset(self) -> None:
        from rapidtriage.api.app.row_conditions import artifact_display_time, parse_tz
        from rapidtriage.core.timeline import event_utc_ticks

        minute = "2025-05-26T00:00Z"
        stamp = "2025-05-26T09:00:00.1234567"
        row = {**event(stamp), "timezone": "+09:00"}
        assert inside(row, minute, minute)
        assert event_utc_ticks(row) == event_utc_ticks(event("2025-05-26T00:00:00.1234567Z"))
        chart = build_timeline_histogram({"events": [row]}, grid_scope=True)
        assert chart["buckets"][0]["start"].startswith("2025-05-26T00:00")
        artifact = {"details": {"timestamp": stamp, "timestamp_timezone": "+09:00"}}
        assert artifact_display_time(artifact, parse_tz("UTC")[0]) == "2025-05-26T00:00:00.1234567+00:00"

    def test_clock_time_that_the_zone_skipped_is_refused(self) -> None:
        zone = "America/New_York"
        for name, bounds in (("from", ("2024-03-10T02:15", None)), ("to", (None, "2024-03-10T02:30"))):
            with self.subTest(name), self.assertRaisesRegex(ValueError, f"^{name} .*없는 시각"):
                inside(event("2024-03-10T07:20:00Z"), *bounds, tz=zone)
        self.assertTrue(inside(event("2024-03-10T07:20:00Z"), "2024-03-10T03:15", "2024-03-10T03:30", tz=zone))
        self.assertTrue(inside(event("2024-03-10T07:20:00Z"), "2024-03-10T02:15-05:00", None, tz=zone))
        # WHY: a local day whose midnight was skipped still holds its UTC instants.
        self.assertTrue(inside(event("2018-11-04T12:00:00Z"), "2018-11-04", "2018-11-04", tz="America/Sao_Paulo"))

    def test_end_date_covers_its_day_from_any_start_in_it(self) -> None:
        self.assertTrue(inside(event("2025-05-30T13:00:00Z"), "2025-05-30T12:00Z", "2025-05-30"))
        with self.assertRaisesRegex(ValueError, "늦습니다"):
            inside(event("2025-05-30T13:00:00Z"), "2025-05-31T00:00Z", "2025-05-30")

    def test_recorded_day_is_no_instant_of_the_histogram(self) -> None:
        events = [event("2024-05-30T00:00:00+00:00", time_precision="date"), event("2024-05-30T00:00:00+00:00")]
        instants = build_timeline_histogram({"events": events}, grid_scope=True, instants_only=True)
        self.assertEqual((instants["parsed_events"], instants["date_only_events"]), (1, 1))
        self.assertEqual(build_timeline_histogram({"events": events}, grid_scope=True)["parsed_events"], 2)


class DayMergeTests(unittest.TestCase):
    def merged(self, **times: str) -> list[tuple[str, list[str]]]:
        candidate = {"path": "/x/a.txt", "name": "a.txt", "fs_timezone": "local-unknown", **times}
        builder = TimelineBuilder(TimelineStats())
        builder.extend(extract_file_events({"candidates": [candidate]}, Path("files.json")))
        return [(str(row["event_type"]), list(row.get("labels") or [])) for row in builder.events()]

    def test_day_of_access_is_not_merged_with_a_midnight(self) -> None:
        self.assertEqual(
            self.merged(fs_modified_at="2025-05-28T00:00:00", fs_accessed_at="2025-05-28"),
            [("file-modified", []), ("file-accessed", [])],
        )
        self.assertEqual(
            self.merged(fs_created_at="2025-05-28T00:00:00", fs_modified_at="2025-05-28T00:00:00"),
            [("file-created", ["created", "modified"])],
        )


if __name__ == "__main__":
    unittest.main()
