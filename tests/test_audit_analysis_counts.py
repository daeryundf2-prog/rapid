"""Counts, ranges and values stated by the search analysis and by the event log summary."""

from __future__ import annotations

import unittest

from rapidtriage.core.analysis.clusters import build_result_clusters
from rapidtriage.core.analysis.correlated_timeline import build_correlated_timeline
from rapidtriage.core.analysis.entities import build_entity_view


class SearchAnalysisTests(unittest.TestCase):
    def test_range_and_day_counts_cover_the_events_that_were_cut(self) -> None:
        """RFC 3339 instants: the latest event is the latest of all matches, not the last one that fits the page."""
        matches = [{"path": f"m{day}", "timestamp": f"2024-05-{day:02d}T10:00:00Z"} for day in range(1, 11)]
        timeline = build_correlated_timeline(matches, max_events=3)
        summary = timeline["summary"]
        self.assertEqual((summary["earliest_event_at"], summary["latest_event_at"]), ("2024-05-01T10:00:00+00:00", "2024-05-10T10:00:00+00:00"))
        self.assertEqual((summary["event_count"], summary["original_event_count"], summary["truncated"]), (3, 10, True))
        self.assertEqual((summary["date_bucket_count"], len(timeline["date_buckets"])), (10, 10))

    def test_cluster_names_the_sources_of_all_its_matches(self) -> None:
        """match_count speaks of the whole cluster, so its sources, keywords and most frequent paths must as well."""
        matches = [{"source": "docs", "path": f"a{index}", "matched_keywords": ["key"]} for index in range(8)]
        matches += [{"source": "timeline", "path": "b", "matched_keywords": ["key", "later"]}] * 3
        cluster = next(item for item in build_result_clusters(matches, max_clusters=10)["clusters"] if item["value"] == "key")
        self.assertEqual((cluster["match_count"], cluster["sources"], cluster["keywords"]), (11, ["docs", "timeline"], ["key", "later"]))
        self.assertEqual(cluster["top_paths"][0], "b")

    def test_entity_after_a_line_break_keeps_its_own_letters(self) -> None:
        """RFC 5321 address, RFC 3986 URL: the line break of a preview is a separator, not the letters backslash and n."""
        view = build_entity_view([{"preview": "To:\nkim@example.com\nhttps://example.com/a\nnext"}], max_entities=20)
        found = {(item["type"], item["value"]) for item in view["entities"]}
        self.assertEqual({value for kind, value in found if kind in {"email", "url"}}, {"kim@example.com", "https://example.com/a"})

    def test_url_entity_keeps_the_case_of_its_path(self) -> None:
        """RFC 3986 6.2.2.1: scheme and host are case-insensitive, every other part is not."""
        view = build_entity_view([{"preview": "HTTPS://YouTu.be/dQw4w9WgXcQ?t=1M"}], max_entities=20)
        self.assertEqual([item["value"] for item in view["entities"] if item["type"] == "url"], ["https://youtu.be/dQw4w9WgXcQ?t=1M"])


if __name__ == "__main__":
    unittest.main()
