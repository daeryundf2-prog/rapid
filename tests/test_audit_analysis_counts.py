"""Counts, ranges and values stated by the search analysis and by the event log summary."""

from __future__ import annotations

import unittest

from rapidtriage.core.analysis.correlated_timeline import build_correlated_timeline


class SearchAnalysisTests(unittest.TestCase):
    def test_range_and_day_counts_cover_the_events_that_were_cut(self) -> None:
        """RFC 3339 instants: the latest event is the latest of all matches, not the last one that fits the page."""
        matches = [{"path": f"m{day}", "timestamp": f"2024-05-{day:02d}T10:00:00Z"} for day in range(1, 11)]
        timeline = build_correlated_timeline(matches, max_events=3)
        summary = timeline["summary"]
        self.assertEqual((summary["earliest_event_at"], summary["latest_event_at"]), ("2024-05-01T10:00:00+00:00", "2024-05-10T10:00:00+00:00"))
        self.assertEqual((summary["event_count"], summary["original_event_count"], summary["truncated"]), (3, 10, True))
        self.assertEqual((summary["date_bucket_count"], len(timeline["date_buckets"])), (10, 10))


if __name__ == "__main__":
    unittest.main()
