"""Counts, ranges and values stated by the search analysis and by the event log summary."""

from __future__ import annotations

import unittest

from rapidtriage.core.analysis.clusters import build_result_clusters
from rapidtriage.core.analysis.correlated_timeline import build_correlated_timeline
from rapidtriage.core.analysis.entities import build_entity_view
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.derived.engine import iter_items
from rapidtriage.core.derived.normalize import person_key
from rapidtriage.core.timeline.stats import TimelineStats
from tests.test_audit_rule_conclusions import collect_events, event_xml, logon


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

class EventLogSummaryTests(unittest.TestCase):
    def summary(self, *files: list[str]) -> dict[str, object]:
        rows = collect_events(*files)
        return next(row["details"] for row in rows if row["artifact_type"] == "eventlog-summary")

    def test_record_numbers_of_two_computers_are_two_sequences(self) -> None:
        """MS-EVEN6: EventRecordID counts within one log of one computer, so two computers leave no gap between them."""
        first = [logon(number, number, computer="WS01") for number in (100, 101)]
        second = [logon(number, number, computer="WS02") for number in (5000, 5001)]
        self.assertEqual(self.summary(first, second)["record_sequence_gaps"], [])
        gaps = self.summary(first, [*second, logon(5005, 5005, computer="WS02")])["record_sequence_gaps"]
        self.assertEqual([(gap["computer"], gap["after_record_id"], gap["missing_count"]) for gap in gaps], [("WS02", 5001, 3)])

    def test_number_of_gaps_is_stated_when_the_list_is_cut(self) -> None:
        """A list of 50 gaps out of 59 must say so (EventRecordID, MS-EVEN6)."""
        summary = self.summary([logon(number * 2, number) for number in range(60)])
        self.assertEqual((len(summary["record_sequence_gaps"]), summary["record_sequence_gap_count"]), (50, 59))

    def test_second_copy_of_a_log_opens_no_second_session(self) -> None:
        """MS events 4624 / 4634: one session is one logon record and its logoff, however many files hold them."""
        data = [("TargetUserName", "kim"), ("TargetLogonId", "0x1a2b"), ("LogonType", "10"), ("IpAddress", "10.0.0.5")]
        log = [event_xml(4624, 1, 0, data), event_xml(4634, 2, 600, data[:3])]
        sessions = [row["details"] for row in collect_events(log, log) if row["artifact_type"] == "eventlog-logon-session"]
        self.assertEqual([(item["session_status"], item["duration_seconds"]) for item in sessions], [("closed", 600)])

class TimelineCountTests(unittest.TestCase):
    def test_unmapped_rows_are_summed_over_all_types(self) -> None:
        """The report states the sum of unmapped_artifact_type_counts as the number of rows without an event."""
        stats = TimelineStats()
        stats.unmapped_types.update({f"type-{index}": 1 for index in range(130)})
        self.assertEqual(sum(stats.as_dict()["unmapped_artifact_type_counts"].values()), 130)

    def _report(self, template: str, *, run_summary: dict[str, object], bookmarks: list[dict[str, object]], items: list[dict[str, object]]) -> str:
        return build_case_report_markdown(
            run_summary=run_summary,
            case_payload={"bookmarks": bookmarks, "summary": {}},
            submission_manifest={"items": items, "summary": {}, "generated_at": "2024-05-03T00:00:00+00:00"},
            metadata={"template": template},
        )

    def test_every_reviewed_indicator_is_in_the_case_report(self) -> None:
        """The appendix lists the examiner's own reviewed indicators: none may be missing without a word."""
        bookmarks = [{"summary": f"ioc-{index}", "reference": {"command": "indicators"}, "review": {}} for index in range(25)]
        text = self._report("legal-handoff", run_summary={"steps": []}, bookmarks=bookmarks, items=[])
        self.assertEqual([index for index in range(25) if f"| ioc-{index} |" not in text], [])

    def test_expert_report_lists_every_item_with_its_hash(self) -> None:
        """The appraisal answers for all handed-over evidence; 60 items in the manifest are not 50."""
        items = [{"path": f"e{index}.bin", "sha256": f"{index:064x}"} for index in range(60)]
        text = self._report("korean-expert", run_summary={"steps": []}, bookmarks=[], items=items)
        findings, _heading, hashes = text.partition("증거 파일과 해시\n")
        self.assertEqual([index for index in range(60) if f"`e{index}.bin`" not in findings], [])
        self.assertEqual([index for index in range(60) if f"SHA-256 `{index:064x}`" not in hashes], [])

    def test_expert_report_states_the_read_errors_of_the_run(self) -> None:
        run_summary = {"steps": [{"name": "artifacts-eventlog", "status": "completed", "artifact_count": 3, "parser_error_count": 7}]}
        text = self._report("korean-expert", run_summary=run_summary, bookmarks=[], items=[])
        limits = text.partition("## 5. 한계\n")[2].partition("\n## ")[0]
        self.assertIn("다음 단계는 일부 자료를 읽지 못했습니다: 이벤트 로그 7건.", limits)


class PeopleTests(unittest.TestCase):
    def test_every_recipient_counts_when_a_display_name_has_a_comma(self) -> None:
        """RFC 5322 3.4 mailbox-list; Outlook writes "Surname, Name" as the display name."""
        for header, expected in (
            ('"Kim, Min" <kim@a.example>, lee@b.example', ["kim@a.example", "lee@b.example"]),
            ('Kim, Min <kim@a.example>; "park@c.example" <park@c.example>', ["kim@a.example", "park@c.example"]),
            ('"Kim, Min" <kim@a.example>', ["kim@a.example"]),
            ("kim@a.example, lee@b.example", ["kim@a.example", "lee@b.example"]),
        ):
            self.assertEqual([person_key(str(item)) for item in iter_items(header, "person_recipient")], expected, header)


if __name__ == "__main__":
    unittest.main()
