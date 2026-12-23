"""Case report numbers checked against the records the report was built from (report-numbers)."""

from __future__ import annotations

import unittest

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.report_number_check import check_report_numbers

CASE = {
    "title": "synthetic case",
    "summary": {"bookmark_count": 3, "report_item_count": 2},
    "bookmarks": [],
}
MANIFEST = {
    "generated_at": "2026-01-01T00:00:00+00:00",
    "summary": {"hashed_item_count": 2, "skipped_count": 0},
    "items": [
        {"bookmark_id": "b1", "summary": "memo.txt", "evidence": {"name": "memo.txt", "path": "/e/memo.txt",
                                                                    "size": 600, "hashes": {}}},
        {"bookmark_id": "b2", "summary": "ledger.csv", "evidence": {"name": "ledger.csv", "path": "/e/ledger.csv",
                                                                      "size": 2400, "hashes": {}}},
    ],
    "skipped": [],
}
RUN = {"steps": [{"name": "files", "status": "ok", "output": "files.json", "duration_ms": 1530}]}
RECORDS = {"case": CASE, "manifest": MANIFEST, "run_summary": RUN}


def report(conclusion: str = "검토 결과는 아래와 같음.") -> str:
    return build_case_report_markdown(run_summary=RUN, case_payload=CASE, submission_manifest=MANIFEST,
                                      metadata={"conclusion": conclusion})


class ReportNumberCheckTest(unittest.TestCase):
    def test_generated_reports_pass_with_nothing_to_check_by_hand(self):
        for template in ("legal-handoff", "technical-appendix", "executive-summary", "hash-only", "korean-expert"):
            with self.subTest(template=template):
                markdown = build_case_report_markdown(run_summary=RUN, case_payload=CASE, submission_manifest=MANIFEST,
                                                      metadata={"template": template})
                result = check_report_numbers(markdown, RECORDS)
                self.assertEqual(result["verdict"], "passed")
                self.assertEqual([item["number"] for item in result["free"] if item["status"] == "typed"], [])
        self.assertGreaterEqual(len(check_report_numbers(report(), RECORDS)["bound"]), 6)

    def test_an_edited_count_or_size_fails_and_names_the_record(self):
        edited = report().replace("| 검토 항목 수 | 3건 |", "| 검토 항목 수 | 4건 |").replace(
            "| 크기 | 2.3 KB (2,400바이트) |", "| 크기 | 2.4 KB (2,500바이트) |")
        result = check_report_numbers(edited, RECORDS)
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertIn("manifest:items.1.evidence.size gives 2400", result["mismatches"][0])
        self.assertIn("case:summary.bookmark_count gives 3", result["mismatches"][1])

    def test_a_rounded_size_that_does_not_fit_its_bytes_fails(self):
        result = check_report_numbers(report().replace("2.3 KB (2,400바이트)", "2.9 KB (2,400바이트)"), RECORDS)
        self.assertEqual((result["verdict"], len(result["mismatches"])), ("failed", 1))

    def test_a_report_delivered_in_the_earlier_layout_is_still_checked(self):
        earlier = "- 검토 항목 수: 3\n\n## 5. 증거\n\n### 5.1. memo.txt\n\n- 크기: 600바이트\n\n### 5.2. ledger.csv\n\n- 크기: 2500바이트\n"
        result = check_report_numbers(earlier, RECORDS)
        self.assertEqual(len(result["bound"]), 3)
        self.assertEqual([entry["label"] for entry in result["bound"] if entry["status"] == "mismatch"], ["크기 (5.2)"])

    def test_typed_numbers_are_listed_and_recorded_ones_are_not(self):
        result = check_report_numbers(report("17개 파일 중 복구율 92.4%, 처리 1.5초."), RECORDS)
        self.assertEqual(result["verdict"], "passed")
        status = {item["number"]: item["status"] for item in result["free"]}
        self.assertEqual(status["17개"], "typed")
        self.assertEqual(status["92.4%"], "typed")
        self.assertEqual(status["1.5초"], "recorded")

    def test_a_missing_record_makes_the_check_incomplete(self):
        result = check_report_numbers(report(), {"case": CASE})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertTrue(any("manifest" in problem for problem in result["problems"]))


if __name__ == "__main__":
    unittest.main()
