"""Counts, ranges and values stated by the event log summary, the timeline and the case report."""

from __future__ import annotations

import unittest

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.derived.engine import iter_items
from rapidtriage.core.derived.normalize import person_key
from rapidtriage.core.timeline.stats import TimelineStats
from tests.test_audit_rule_conclusions import collect_events, event_xml, logon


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
        """The appendix lists all submitted indicators and keeps unsubmitted reviews private."""
        bookmarks = [{"summary": f"ioc-{index}", "reference": {"command": "indicators"}, "review": {}} for index in range(25)]
        omitted = self._report("legal-handoff", run_summary={"steps": []}, bookmarks=bookmarks, items=[])
        self.assertNotIn("ioc-", omitted)
        submitted = [{**row, "review": {"include_in_report": True}} for row in bookmarks]
        text = self._report("legal-handoff", run_summary={"steps": []}, bookmarks=submitted, items=submitted)
        appendix = text.split("### 검토한 지표와 파일 비교")[1]
        self.assertEqual([index for index in range(25) if f"| ioc-{index} |" not in appendix], [])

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
