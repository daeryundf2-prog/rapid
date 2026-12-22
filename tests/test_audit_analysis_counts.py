"""Counts, ranges and values stated by the search analysis and by the event log summary."""

from __future__ import annotations

import sqlite3
import unittest

from rapidtriage.core.analysis.clusters import build_result_clusters
from rapidtriage.core.analysis.correlated_timeline import build_correlated_timeline
from rapidtriage.core.analysis.entities import build_entity_view
from rapidtriage.core.case_db.time_analysis import build_clock_skew_analysis
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.derived.engine import iter_items
from rapidtriage.core.derived.normalize import person_key
from rapidtriage.core.reporting import append_extract_section, append_hit_sections
from rapidtriage.core.run.summary.disclosures import summarize_input_row_truncation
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

class ReportListTests(unittest.TestCase):
    def test_bounded_report_lists_state_what_they_leave_out(self) -> None:
        """A report list of the first ten of 25 hits must not read as all of them."""
        hits = [{"type": "domain", "value": f"h{index}.example", "rule_id": "r", "count": 1} for index in range(25)]
        lines: list[str] = []
        append_hit_sections(
            lines,
            {"key_hits": [], "matched_rules": [], "ioc_hits": hits, "indicator_summary": [{"type": "ip", "value": "203.0.113.9"}], "indicator_count": 40},
        )
        self.assertIn("- … 외 15건(전체 25건은 실행 요약의 `ioc_hits`)", lines)
        self.assertIn("- … 외 39건(전체 40건은 지표 출력 파일)", lines)
        lines = []
        entries = [{"original_path": f"f{index}"} for index in range(10)]
        append_extract_section(
            lines,
            {"title": "", "source_command": "", "output_dir": "", "selected_count": 10, "extracted_count": 10, "skipped_count": 0, "entries": entries},
        )
        self.assertFalse([line for line in lines if "외" in line])

    def test_one_cut_row_is_reported_as_one(self) -> None:
        """eventlog-file / eventlog-summary tallies (docs/rapidtriage-output-schemas.md) restate the rows that carry the flag."""
        stats = TimelineStats()
        stats.observe_row_truncation("eventlog", "eventlog-event", {"script_block_text_truncated": True, "event_message_truncated": True})
        stats.observe_row_truncation("eventlog", "eventlog-event", {"event_message_truncated": True})
        for restating in ("eventlog-file", "eventlog-summary"):
            stats.observe_row_truncation("eventlog", restating, {"payload_truncated_rows": 1, "text_truncated_rows": 2})
        step = {"name": "artifacts-eventlog", "row_truncation": stats.row_truncation_disclosure()["eventlog"]}
        total = summarize_input_row_truncation([step])
        self.assertEqual((total["payload_truncated_rows"], total["preview_truncated_rows"]), (1, 1))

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
        """The examiner's own reviewed items are the content of section 4: none may be missing without a word."""
        bookmarks = [{"summary": f"ioc-{index}", "reference": {"command": "indicators"}, "review": {}} for index in range(25)]
        text = self._report("legal-handoff", run_summary={"steps": []}, bookmarks=bookmarks, items=[])
        self.assertEqual([index for index in range(25) if f"ioc-{index}`" not in text], [])

    def test_expert_report_says_its_evidence_table_is_shortened(self) -> None:
        """Chapter 2 lists the handed-over evidence; 60 items in the manifest are not 50."""
        items = [{"path": f"e{index}.bin", "sha256": "0" * 64} for index in range(60)]
        text = self._report("korean-expert", run_summary={"steps": []}, bookmarks=[], items=items)
        self.assertIn("앞의 50건만 적었다. 전체 60건은 부록", text)

    def test_expert_report_states_the_validation_issues_of_the_run(self) -> None:
        """Run summaries store the number under summary.counts (core/run/summary/run_summary.py), not at the top level."""
        run_summary = {"steps": [], "summary": {"counts": {"validation_issues": 7}}}
        text = self._report("korean-expert", run_summary=run_summary, bookmarks=[], items=[])
        self.assertIn("- 검증 상태: validation_issues=7", text)

    def test_clock_warnings_are_counted_before_the_export_cut(self) -> None:
        """Warnings are exported in time order, 100 at most: the ones about the future are always the last."""
        connection = sqlite3.connect(":memory:")
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE event (id INTEGER PRIMARY KEY, case_id, timestamp, timezone, source, event_type, description)")
        stamps = [f"1970-01-01T00:{index // 60:02}:{index % 60:02}+00:00" for index in range(100)] + ["2399-01-01T00:00:00+00:00"]
        connection.executemany(
            "INSERT INTO event (case_id, timestamp, timezone, source, event_type) VALUES ('c', ?, 'UTC', 's', 't')", [(stamp,) for stamp in stamps]
        )
        result = build_clock_skew_analysis(connection, "c")
        connection.close()
        matrix = result["clock_skew_baseline_manifest"]["clock_skew_range_matrix"]
        self.assertEqual(matrix["warning_type_counts"], {"timestamp-before-1980": 100, "timestamp-in-future": 1})
        self.assertEqual((matrix["warning_count"], result["summary"]["warning_count"], len(result["warnings"])), (101, 101, 100))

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
