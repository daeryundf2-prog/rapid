from __future__ import annotations

import unittest

from rapidtriage.api.app.row_conditions import parse_row_conditions
from rapidtriage.api.app.timeline_hist import (
    build_timeline_histogram,
    choose_bucket_seconds,
    parse_event_timestamp,
)


class TimelineHistogramTests(unittest.TestCase):
    def test_parse_event_timestamp_handles_iso_variants(self) -> None:
        self.assertEqual(
            parse_event_timestamp("2024-01-01T10:00:00Z").isoformat(),
            "2024-01-01T10:00:00+00:00",
        )
        self.assertEqual(
            parse_event_timestamp("2024-01-01 10:00:00").isoformat(),
            "2024-01-01T10:00:00+00:00",
        )
        self.assertIsNone(parse_event_timestamp("not-a-date"))
        self.assertIsNone(parse_event_timestamp(None))
        self.assertIsNone(parse_event_timestamp(""))

    def test_choose_bucket_seconds_stays_bounded(self) -> None:
        self.assertEqual(choose_bucket_seconds(0), 3600)
        self.assertLessEqual(choose_bucket_seconds(3600), 3600)
        # Year-scale spans get large buckets.
        self.assertGreaterEqual(choose_bucket_seconds(365 * 86400), 86400)

    def test_histogram_buckets_by_time_and_source(self) -> None:
        payload = {
            "events": [
                {"timestamp": "2024-01-01T10:00:00Z", "source": "files"},
                {"timestamp": "2024-01-01T10:30:00Z", "source": "files"},
                {"timestamp": "2024-01-01T12:00:00Z", "source": "evtx"},
                {"timestamp": "bad", "source": "files"},
            ]
        }
        result = build_timeline_histogram(payload)

        self.assertEqual(result["total_events"], 4)
        self.assertEqual(result["parsed_events"], 3)
        self.assertEqual(result["unparsed_events"], 1)
        self.assertGreater(result["bucket_count"], 0)
        self.assertEqual(sum(b["count"] for b in result["buckets"]), 3)
        sources = {item["name"] for item in result["sources"]}
        self.assertEqual(sources, {"files", "evtx"})
        per_source = sum(
            sum(b["by_source"].values()) for b in result["buckets"]
        )
        self.assertEqual(per_source, 3)
        self.assertEqual(result["max_bucket_count"], max(b["count"] for b in result["buckets"]))

    def test_out_of_range_timestamps_are_excluded(self) -> None:
        payload = {
            "events": [
                {"timestamp": "1628-03-01T00:00:00Z", "source": "lnk"},
                {"timestamp": "9999-12-31T23:59:59Z", "source": "lnk"},
                {"timestamp": "2024-01-01T10:00:00Z", "source": "files"},
                {"timestamp": "2024-06-01T10:00:00Z", "source": "files"},
            ]
        }
        result = build_timeline_histogram(payload)
        self.assertEqual(result["out_of_range_count"], 2)
        self.assertTrue(result["out_of_range_min"].startswith("1628"))
        self.assertTrue(result["out_of_range_max"].startswith("9999"))
        self.assertEqual(result["parsed_events"], 2)
        self.assertEqual(sum(b["count"] for b in result["buckets"]), 2)
        self.assertLessEqual(result["bucket_count"], 2000)

    def test_only_out_of_range_returns_empty_with_count(self) -> None:
        result = build_timeline_histogram({"events": [{"timestamp": "1628-03-01T00:00:00Z"}]})
        self.assertEqual(result["out_of_range_count"], 1)
        self.assertEqual(result["buckets"], [])

    def test_empty_timeline_returns_empty_profile(self) -> None:
        result = build_timeline_histogram({"events": []})
        self.assertEqual(result["parsed_events"], 0)
        self.assertEqual(result["buckets"], [])
        self.assertIsNone(result["bucket_seconds"])

    def test_non_mapping_events_are_counted_unparsed(self) -> None:
        result = build_timeline_histogram({"events": ["x", 1, {"timestamp": "2024-01-01T00:00:00Z"}]})
        self.assertEqual(result["unparsed_events"], 2)
        self.assertEqual(result["parsed_events"], 1)

    def test_instants_only_counts_what_a_time_condition_selects(self) -> None:
        # 사건 기간 quick ranges (craft S2): a bucket's count = the events GET /timeline?from&to
        # lists for it; zone-undetermined wall clocks are counted apart, not put at UTC.
        events = [
            {"timestamp": "2026-10-21T15:00:00Z", "timezone": "UTC", "source": "artifacts"},
            {"timestamp": "2026-10-21T15:30:00", "source": "files"},
            {"timestamp": "2026-10-21T15:40:00", "timezone": "local-unknown", "source": "artifacts"},
            {"timestamp": "2026-10-21T16:10:00", "timezone": "exif-local", "source": "artifacts"},
            {"timestamp": "2026-10-21T16:20:00+09:00", "timezone": "+09:00", "source": "docs"},
            {"timestamp": "2026-10-21T17:05:00", "timezone": "device-local", "source": "artifacts"},
        ]
        default = build_timeline_histogram({"events": events})
        self.assertNotIn("zone_undetermined_events", default)
        self.assertEqual(default["parsed_events"], 6)
        result = build_timeline_histogram({"events": events}, instants_only=True)
        self.assertEqual(result["zone_undetermined_events"], 3)
        self.assertEqual(result["parsed_events"], 3)
        for bucket in result["buckets"]:
            conditions = parse_row_conditions(time_from=bucket["start"], time_to=bucket["end"])
            assert conditions is not None
            listed = sum(
                1
                for event in events
                if conditions.matches(event, "timeline")
                and parse_event_timestamp(event["timestamp"]) < parse_event_timestamp(bucket["end"])
            )
            self.assertEqual(bucket["count"], listed, bucket)

    def test_group_kind_keys_artifact_events_by_family(self) -> None:
        payload = {
            "events": [
                {"timestamp": "2024-01-01T10:00:00Z", "source": "artifacts", "details": {"kind": "browser"}},
                {"timestamp": "2024-01-01T10:10:00Z", "source": "artifacts", "details": {"kind": "browser"}},
                {"timestamp": "2024-01-01T11:00:00Z", "source": "artifacts", "details": {"kind": "eventlog"}},
                {"timestamp": "2024-01-01T12:00:00Z", "source": "files"},
                {"timestamp": "2024-01-01T12:30:00Z", "source": "artifacts", "details": {"kind": " "}},
                # A document's details.kind is its file type, not a family: it stays `docs`.
                {"timestamp": "2024-01-01T12:40:00Z", "source": "docs", "details": {"kind": "pdf"}},
            ]
        }
        by_kind = build_timeline_histogram(payload, group="kind")
        self.assertEqual(by_kind["group"], "kind")
        self.assertEqual(
            {item["name"]: item["count"] for item in by_kind["sources"]},
            {"browser": 2, "eventlog": 1, "files": 1, "artifacts": 1, "docs": 1},
        )
        self.assertEqual(by_kind["other_sources"], [])
        by_source = build_timeline_histogram(payload)
        # The default response keeps its shape (no new keys).
        self.assertNotIn("group", by_source)
        self.assertNotIn("other_sources", by_source)
        self.assertEqual({item["name"] for item in by_source["sources"]}, {"artifacts", "files", "docs"})
        # Same buckets either way: only the per-bucket keys differ.
        self.assertEqual([b["count"] for b in by_kind["buckets"]], [b["count"] for b in by_source["buckets"]])
        # Families past the named rows fold into `__other__` and are listed by name.
        capped = build_timeline_histogram(payload, group="kind", max_source_rows=2)
        self.assertEqual([item["name"] for item in capped["sources"]], ["browser", "artifacts"])
        self.assertEqual(capped["other_sources"], ["docs", "eventlog", "files"])

    def test_group_kind_and_instants_only_combine(self) -> None:
        # Both opt-ins at once: family keys over only the events a time condition can select.
        payload = {
            "events": [
                {"timestamp": "2024-01-01T10:00:00Z", "timezone": "UTC", "source": "artifacts", "details": {"kind": "browser"}},
                {"timestamp": "2024-01-01T10:05:00", "timezone": "local-unknown", "source": "artifacts", "details": {"kind": "browser"}},
                {"timestamp": "2024-01-01T11:00:00Z", "source": "artifacts", "details": {"kind": "eventlog"}},
            ]
        }
        result = build_timeline_histogram(payload, group="kind", instants_only=True)
        self.assertEqual(result["group"], "kind")
        self.assertEqual(result["zone_undetermined_events"], 1)
        self.assertEqual({item["name"]: item["count"] for item in result["sources"]}, {"browser": 1, "eventlog": 1})


if __name__ == "__main__":
    unittest.main()
