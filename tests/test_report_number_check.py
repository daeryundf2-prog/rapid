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
    def test_uncited_legacy_size_needs_its_path_and_digest(self):
        digest = "a" * 64
        item = {"bookmark_id": "b", "evidence": {"path": "/e/memo.txt", "size": 25, "hashes": {"sha256": digest}}}
        row = f"| 2.1 | `/e/memo.txt`<br>25바이트<br>SHA-256 `{digest}` |"
        records = {"manifest": {"items": [item]}}
        self.assertEqual(check_report_numbers(row, records)["verdict"], "passed")
        self.assertEqual(check_report_numbers(row.replace("25바이트", "26바이트"), records)["verdict"], "failed")
        for other in (row.replace("memo", "log"), row.replace(digest, "b" * 64)):
            self.assertEqual(check_report_numbers(other, records)["verdict"], "incomplete")
        records["manifest"]["items"].append({**item, "bookmark_id": "other"})
        self.assertEqual(check_report_numbers(row, records)["verdict"], "passed")
        self.assertEqual(check_report_numbers(row.replace("25바이트", "26바이트"), records)["verdict"], "failed")
        records["manifest"]["items"].append({**item, "evidence": {**item["evidence"], "size": 26}})
        self.assertEqual(check_report_numbers(row, records)["verdict"], "incomplete")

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
        edited = report().replace("| 표시한 항목 수(북마크·판정·보고서 포함) | 3건 |", "| 표시한 항목 수(북마크·판정·보고서 포함) | 4건 |").replace(
            "| 크기 | 2.3 KB (2,400바이트) |", "| 크기 | 2.4 KB (2,500바이트) |")
        result = check_report_numbers(edited, RECORDS)
        self.assertEqual(result["verdict"], "failed")
        self.assertEqual(len(result["mismatches"]), 2)
        self.assertIn("manifest:items.1.evidence.size gives 2400", result["mismatches"][0])
        self.assertIn("case:summary.bookmark_count gives 3", result["mismatches"][1])

    def test_a_rounded_size_that_does_not_fit_its_bytes_fails(self):
        result = check_report_numbers(report().replace("2.3 KB (2,400바이트)", "2.9 KB (2,400바이트)"), RECORDS)
        # WHY: the evidence item table and the hash list both state the size.
        self.assertEqual((result["verdict"], len(result["mismatches"])), ("failed", 2))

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

    def test_the_findings_do_not_call_unreviewed_bookmarks_reviewed(self):
        markdown = build_case_report_markdown(run_summary=RUN, case_payload=CASE, metadata={},
                                              submission_manifest={**MANIFEST, "items": MANIFEST["items"][:1]})
        self.assertIn("북마크하거나 판정을 남긴 3건 가운데 1건을 보고서에 담았습니다", markdown)
        self.assertNotIn("검토한 3건", markdown)

    def test_sizes_swapped_in_the_hash_list_fail(self):
        for template in ("hash-only", "legal-handoff"):
            with self.subTest(template=template):
                lines = build_case_report_markdown(run_summary=RUN, case_payload=CASE, submission_manifest=MANIFEST,
                                                   metadata={"template": template}).splitlines()
                small, large = "<br>600바이트<br>", "<br>2.3 KB (2,400바이트)<br>"
                swapped = [line.replace(small, large) if small in line else line.replace(large, small) for line in lines]
                result = check_report_numbers("\n".join(swapped), RECORDS)
                self.assertEqual((result["verdict"], len(result["mismatches"])), ("failed", 2))

    def test_a_size_in_a_file_name_is_not_the_size_of_the_file(self):
        name = "/e/a<br>7바이트<br>.txt"
        item = {**MANIFEST["items"][0], "summary": name, "evidence": {**MANIFEST["items"][0]["evidence"], "name": name, "path": name}}
        records = {**RECORDS, "manifest": {**MANIFEST, "items": [item]}}
        markdown = build_case_report_markdown(run_summary=RUN, case_payload=CASE, submission_manifest=records["manifest"],
                                              metadata={"template": "hash-only"})
        self.assertEqual(check_report_numbers(markdown, records)["mismatches"], [])
        self.assertEqual(check_report_numbers(markdown.replace("600바이트", "601바이트"), records)["verdict"], "failed")

    def test_the_folder_count_is_checked(self):
        manifest = {**MANIFEST, "summary": {**MANIFEST["summary"], "folder_item_count": 1}}
        markdown = build_case_report_markdown(run_summary=RUN, case_payload=CASE, submission_manifest=manifest, metadata={})
        row = "| 폴더 기록 항목 수(해시 없음) | 1건 |"
        self.assertIn(row, markdown)
        records = {**RECORDS, "manifest": manifest}
        self.assertEqual(check_report_numbers(markdown, records)["verdict"], "passed")
        self.assertEqual(check_report_numbers(markdown.replace(row, row.replace("1건", "2건")), records)["verdict"], "failed")

    def test_a_space_before_the_unit_does_not_take_a_field_out_of_the_check(self):
        for before, spaced, wrong in (
            ("| 표시한 항목 수(북마크·판정·보고서 포함) | 3건 |", "| 표시한 항목 수(북마크·판정·보고서 포함) | 3 건 |", "| 표시한 항목 수(북마크·판정·보고서 포함) | 4 건 |"),
            ("| 크기 | 600바이트 |", "| 크기 | 600 바이트 |", "| 크기 | 601 바이트 |"),
        ):
            with self.subTest(before=before):
                self.assertIn(before, report())
                self.assertEqual(check_report_numbers(report().replace(before, spaced), RECORDS)["verdict"], "passed")
                self.assertEqual(check_report_numbers(report().replace(before, wrong), RECORDS)["verdict"], "failed")

    def test_a_field_without_a_number_is_told(self):
        result = check_report_numbers(report().replace("| 표시한 항목 수(북마크·판정·보고서 포함) | 3건 |", "| 표시한 항목 수(북마크·판정·보고서 포함) | 세 건 |"), RECORDS)
        self.assertEqual((result["verdict"], len(result["problems"])), ("incomplete", 1))

    def test_a_size_whose_citation_is_gone_is_not_confirmed(self):
        lines = report().splitlines()
        lines.remove("| 인용 번호 | `b1` |")
        result = check_report_numbers("\n".join(lines), RECORDS)
        self.assertEqual((result["verdict"], len(result["problems"])), ("incomplete", 1))

    def test_the_size_of_a_document_in_a_zip_is_not_compared_with_the_zip(self):
        item = {"bookmark_id": "z", "summary": "memo.txt", "evidence": {"name": "set.zip", "path": "/e/set.zip", "size": 600,
                                                                         "item_path": "/e/set.zip::memo.txt", "hashes": {}}}
        markdown = "### 2.1 memo.txt\n\n| 크기 | 1바이트 |\n| 인용 번호 | `z` |\n"
        result = check_report_numbers(markdown, {"manifest": {"items": [item]}})
        self.assertEqual((result["verdict"], [entry["number"] for entry in result["free"]]), ("passed", ["1바이트"]))

    def test_the_own_size_of_a_record_is_not_compared_with_the_file_that_holds_it(self):
        item = {"bookmark_id": "d", "evidence": {"name": "History", "path": "/e/History", "size": 5000, "hashes": {}}}
        markdown = "### 2.1 b.zip\n\n| 크기 | 1.0 MB (1,048,576바이트) |\n| 인용 번호 | `d` |\n\n| 2.1 | `/e/History`<br>4.9 KB (5,000바이트)<br>인용 번호 `d` |\n"
        for command, verdict in (("artifacts", "passed"), ("timeline", "passed"), ("files", "failed")):
            with self.subTest(command=command):
                manifest = {"items": [{**item, "reference": {"command": command}}]}
                self.assertEqual(check_report_numbers(markdown, {"manifest": manifest})["verdict"], verdict)
                wrong = check_report_numbers(markdown.replace("(5,000바이트)", "(5,001바이트)"), {"manifest": manifest})
                self.assertEqual(wrong["verdict"], "failed")

    def test_zero_bytes_of_an_item_without_a_size_are_not_confirmed(self):
        text = "### 5.1. missing.txt\n- 크기: 0바이트"
        for items, verdict in (([], "incomplete"), ([{"evidence": {}}], "incomplete"), ([{"evidence": {"size": 0}}], "passed")):
            with self.subTest(items=items):
                self.assertEqual(check_report_numbers(text, {"manifest": {"items": items}})["verdict"], verdict)

    def test_an_integer_too_large_for_a_float_does_not_stop_the_check(self):
        records = {"case": {"summary": {"bookmark_count": 3}, "extra": 10**400}}
        self.assertEqual(check_report_numbers("- 검토 항목 수: 4", records)["verdict"], "failed")

    def test_neighbouring_integers_are_told_apart(self):
        count = 2**53 + 1
        for key, record, typed, recorded in (
            ("count", count, f"{count - 1}건", f"{count}건"),
            ("duration_ms", count, f"{count // 1000}.{count % 1000 - 1:03}초", f"{count // 1000}.{count % 1000:03}초"),
        ):
            with self.subTest(key=key):
                result = check_report_numbers(f"집계는 {typed}, {recorded}.", {"case": {key: record}})
                self.assertEqual([item["status"] for item in result["free"]], ["typed", "recorded"])

    def test_a_missing_record_makes_the_check_incomplete(self):
        result = check_report_numbers(report(), {"case": CASE})
        self.assertEqual(result["verdict"], "incomplete")
        self.assertTrue(any("manifest" in problem for problem in result["problems"]))


if __name__ == "__main__":
    unittest.main()
