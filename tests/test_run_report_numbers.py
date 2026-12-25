"""Numbers of the run report: each count must be the one of its own record, and nothing left out may be hidden.

Every count in the fixtures is a different number, so a count printed under the wrong label is noticed.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from typing import ClassVar

from rapidtriage.artifacts.windows.vss import collect_vss_shadow_copies
from rapidtriage.core.case_report import TEMPLATES, build_case_report_markdown
from rapidtriage.core.report_disclosures import RunDisclosures, collect_disclosures
from rapidtriage.core.run.steps import _artifact_step
from rapidtriage.core.run_report import build_run_report, document_index_counts
from tests.vss_fixtures import CATALOG_FILE_NAME


def section(markdown: str, heading: str) -> list[str]:
    """The lines with content between ``heading`` and the next heading."""
    lines = markdown.splitlines()
    start = lines.index(heading) + 1
    end = next((n for n in range(start, len(lines)) if lines[n].startswith("#")), len(lines))
    return [line for line in lines[start:end] if line.strip()]


SUMMARY = {
    "document_match_count": 7, "scanned_file_count": 1009, "file_candidate_count": 53, "timeline_event_count": 211,
    "matched_keyword_counts": {"wire": 23, "mule": 29},
}
DISCLOSURES = {
    "documents": {"candidate_count": 101, "indexed_with_text_count": 90, "encrypted_count": 3, "match_count": 7,
                  "text_status_counts": {"ok": 90, "encrypted": 3, "binary-rejected": 8},
                  "not_indexed_status_counts": {"encrypted": 3, "binary-rejected": 8, "too-large": 0}},
}


def run_report(**changes: object) -> str:
    payload = {
        "mode": "fraud", "root": "/e", "generated_at": "2024-01-01", "output_dir": "/o",
        "steps": [
            {"name": "files", "status": "completed", "candidate_count": 53},
            {"name": "artifacts-eventlog", "status": "completed", "artifact_count": 307},
        ],
        "summary": SUMMARY, "disclosures": DISCLOSURES, **changes,
    }
    return build_run_report(
        payload,
        docs_extract_payload={"summary": {"selected_count": 37, "extracted_count": 5, "skipped_count": 32}},
        files_extract_payload={"summary": {"selected_count": 41, "extracted_count": 11, "skipped_count": 30}},
    )


class RunReportCountTests(unittest.TestCase):
    def test_summary_counts(self) -> None:
        summary = section(run_report(), "## 1. 요약")
        self.assertEqual(summary[-5:], [
            "| 파일 | 1,009개 |", "| 문서 | 101건 (본문 색인 90건, 색인 못 함 11건) |", "| 검색어 일치 문서 | 7건 |",
            "| 파일 후보 | 53건 |", "| 타임라인 사건 | 211건 |",
        ])

    def test_each_step_and_keyword_has_its_own_count(self) -> None:
        report = run_report()
        self.assertEqual(section(report, "## 3. 찾은 자료")[2:], ["| 파일 인벤토리 | 완료 | 53 | - |", "| 이벤트 로그 | 완료 | 307 | - |"])
        self.assertEqual(section(report, "### 검색어별 일치 문서")[2:], ["| wire | 23건 |", "| mule | 29건 |"])

    def test_documents_that_were_not_indexed_are_counted_by_reason(self) -> None:
        [line] = section(run_report(), "## 2. 결과에 영향을 주는 것")
        self.assertIn("문서 101건 중 11건은", line)
        self.assertIn("암호화되어 열지 못함 3건, 글자가 아닌 내용 8건.", line)

    def test_extract_counts_stay_with_their_step(self) -> None:
        self.assertEqual(section(run_report(), "## 4. 추출한 파일")[2:], ["| 문서 | 37개 | 5개 | 32개 |", "| 파일 | 41개 | 11개 | 30개 |"])

    def test_carving_is_listed_with_its_result_whether_or_not_it_finished(self) -> None:
        for status, shown in (("partial", "일부 완료"), ("complete", "완료")):
            report = run_report(carving={"status": status, "skipped": [], "summary": {"candidate_count": 4}})
            self.assertIn(f"| 카빙 | {shown} | 4 | - |", section(report, "## 3. 찾은 자료"))

    def test_skipped_carving_paths_are_listed_unambiguously(self) -> None:
        report = run_report(carving={"skipped": [{"path": '/x/한글 "x"\n## 요약'}, {"path": "/x/two"}]})
        self.assertEqual(section(report, "### 카빙에서 건너뛴 파일"), ['- `/x/한글 "x"␊## 요약`', "- `/x/two`"])
        self.assertIn("- 카빙: 읽지 못한 파일 2개는 카빙에서 건너뛰었습니다.", report)

    def test_files_behind_the_candidate_cap_are_not_called_unreadable(self) -> None:
        unread = [{"path": "/x/locked", "reason": "PermissionError", "retry_blocked": "candidate-cap-reached"}]
        behind = [{"path": f"/x/{n}", "reason": "candidate-cap-reached"} for n in range(3)]
        for skipped, said in (
            (unread, ["- 카빙: 읽지 못한 파일 1개는 카빙에서 건너뛰었습니다."]),
            (behind, ["- 카빙: 후보 수가 상한에 닿아 남은 파일 3개에서는 찾지 않았습니다."]),
        ):
            lines = section(run_report(carving={"skipped": skipped}), "## 2. 결과에 영향을 주는 것")
            self.assertEqual([line for line in lines if line.startswith("- 카빙")], said)
        report = run_report(carving={"skipped": [*unread, *behind]})
        self.assertIn("읽지 못한 파일 1개는", report)
        self.assertIn("남은 파일 3개에서는", report)
        self.assertEqual(len(section(report, "### 카빙에서 건너뛴 파일")), 4)

    def test_a_direction_control_in_a_carving_path_never_reverses_the_byte_counts(self) -> None:
        name = "/e/annual\u202exls.exe"
        report = run_report(carving={
            "status": "complete", "search_coverage": "partial", "summary": {"candidate_count": 4},
            "skipped": [{"path": name}], "partly_searched": [{"path": name, "size": 5_000, "searched_bytes": 1_234}],
        })
        self.assertNotIn("\u202e", report)
        self.assertEqual(section(report, "### 카빙에서 일부만 본 파일"), ["- `e › /annual[U+202E]xls.exe`: 5,000바이트 중 앞 1,234바이트"])
        self.assertEqual(section(report, "### 카빙에서 건너뛴 파일"), ["- `e › /annual[U+202E]xls.exe`"])

    def test_carving_that_searched_only_the_start_of_a_file_is_not_shown_as_finished(self) -> None:
        partly = [{"path": "/x/big.dd", "size": 5_000, "searched_bytes": 1_234}]
        report = run_report(carving={"status": "complete", "search_coverage": "partial", "partly_searched": partly, "summary": {"candidate_count": 4}})
        self.assertIn("| 카빙 | 일부 완료 | 4 | - |", section(report, "## 3. 찾은 자료"))
        self.assertIn("- 카빙: 파일 1개는 앞부분에서만 찾았고 그 뒤는 확인하지 못했습니다.", section(report, "## 2. 결과에 영향을 주는 것"))

    def test_links_that_carving_did_not_follow_are_named_and_counted(self) -> None:
        report = run_report(carving={"status": "complete", "search_coverage": "complete", "skipped_links": [f"/x/link{n}" for n in range(203)]})
        self.assertIn("- 카빙: 입력 폴더 밖을 가리키는 링크 203개는 따라가지 않아 그 내용은 보지 않았습니다.", report)
        listed = section(report, "### 카빙에서 따라가지 않은 링크")
        self.assertEqual((listed[0], len(listed)), ("- `/x/link0`", 201))
        self.assertIn("그 밖에 3개가 더 있습니다.", listed[-1])

    def test_a_registry_value_stays_on_its_report_line(self) -> None:
        lines = run_report(disclosures={
            **DISCLOSURES,
            "registry_context": {"computer_name": "PC\n## 요약 `x`\u202e", "os_version": "Windows 11 Pro"},
            "timezone": {"evidence_timezone": {"name": "Korea\nStandard", "utc_offset": "+09:00"}},
            "image_extraction_notes": ["볼륨 이름 A\u202eB"],
        }).splitlines()
        self.assertIn("| 컴퓨터 이름 | PC ¶ ## 요약 \\`x\\`[U+202E] |", lines)
        self.assertIn("| 운영체제 | Windows 11 Pro |", lines)
        self.assertIn("| 증거의 시간대 | Korea ¶ Standard (UTC+09:00) |", lines)
        self.assertTrue([line for line in lines if line.endswith("볼륨 이름 A[U+202E]B")])


class DocumentCountTests(unittest.TestCase):
    def test_counts_without_the_newer_fields_come_from_the_status_split(self) -> None:
        counts = document_index_counts({"candidate_count": 12, "match_count": 2, "text_status_counts": {"ok": 7, "encrypted": 4, "empty": 1}})
        self.assertEqual(counts, {"candidate_count": 12, "indexed_count": 7, "not_indexed_count": 5,
                                  "not_indexed_status_counts": {"empty": 1, "encrypted": 4}, "match_count": 2})

    def test_unknown_limits_are_not_reported_as_none(self) -> None:
        report = build_run_report({"steps": [], "summary": {}})
        self.assertIn("처리 한계 기록이 없어 결과가 증거 전체를 담은 것인지 알 수 없습니다.", report)
        self.assertNotIn("기록된 것이 없습니다.", report)


class PlanTests(unittest.TestCase):
    PLAN: ClassVar[dict[str, object]] = {
        "outcome": "partial",
        "groups": [
            {"label": "로그", "tasks": [
                {"id": "prefetch", "status": "completed", "artifact_count": 9},
                {"id": "eventlog", "status": "partial", "artifact_count": 12345, "reason": "시간", "requested_by": {"actor": "kim", "at": "10:00"}},
            ]},
            {"label": "파일", "tasks": [
                {"id": "carve", "status": "skipped", "reason": "옵션 꺼짐"},
                {"id": "windows-registry", "status": "cancelled", "reason": "요청"},
                {"id": "browser", "status": "failed"},
            ]},
        ],
    }

    def test_every_task_that_did_not_finish_is_listed(self) -> None:
        report = run_report(plan=self.PLAN)
        self.assertEqual(section(report, "## 2. 결과에 영향을 주는 것")[:3], [
            "- 이벤트 로그: 일부만 처리했습니다. 저장된 기록은 12,345건입니다. 사유: 시간. 요청: kim, 10:00.",
            "- 브라우저(캐시·WebCache 포함): 처리하지 못했습니다.",
            "- 사용자가 멈춰 처리하지 않은 항목이 1개 있습니다: 레지스트리. 사유: 요청.",
        ])
        self.assertEqual(section(report, "### 실행하지 않은 처리"), ["- 카빙: 선택하지 않은 처리입니다."])
        [outcome] = [line for line in section(report, "## 1. 요약") if line.startswith("| 처리 결과 |")]
        self.assertTrue(outcome.startswith("| 처리 결과 | 일부 완료. "), outcome)

    def test_a_complete_run_shows_nothing(self) -> None:
        found = collect_disclosures({"plan": {"outcome": "complete", "groups": [{"tasks": [{"id": "carve", "status": "completed"}]}]}})
        self.assertEqual((found.affecting, found.left_out), ([], []))


class DisclosureTests(unittest.TestCase):
    def found(self, **disclosures: object) -> RunDisclosures:
        return collect_disclosures({"steps": [{"name": "artifacts-email", "status": "completed", "artifact_count": 3}], "disclosures": disclosures})

    def test_rows_left_out_of_the_timeline_are_totalled_by_reason(self) -> None:
        found = self.found(timeline_excluded={
            "out_of_range": 3, "duplicates": 5, "copy_time_candidates": 7,
            "unmapped_artifact_type_counts": {"b-type": 20, "a-type": 11}, "excluded_artifact_type_counts": {"c-type": 13},
        })
        excluded, unmapped = (finding.text for finding in found.affecting)
        self.assertIn("날짜로 볼 수 없는 시각 3건, 중복 5건, 사본의 시각만 있는 파일 7개", excluded)
        self.assertIn("연결되지 않은 기록이 31건", unmapped)
        self.assertTrue(any("요약·상태 기록 13건" in line for line in found.reading), found.reading)
        self.assertEqual([code.text for code in found.codes], ["a-type 11", "b-type 20", "c-type 13"])

    def test_the_tally_of_a_file_does_not_count_its_cut_rows_twice(self) -> None:
        found = self.found(input_row_truncation={"by_step": {"artifacts-email": {
            "rows_with_truncation": 2, "flag_counts": {"email-message.body_truncated": 2}, "count_fields": {"payload_truncated_rows": 2},
            "preview_only_rows": 4, "preview_count_fields": {"text_truncated_rows": 9},
        }}})
        [cut] = found.affecting
        self.assertEqual(cut.text, "기록 2건은 긴 값의 일부만 저장했습니다(메일 본문 2건).")
        self.assertTrue(any("기록 7건은 화면용 미리보기만" in line for line in found.reading), found.reading)
        self.assertEqual(found.codes, [])

    def test_a_scan_that_stopped_early_is_no_shortened_value(self) -> None:
        only_scan = {"rows_with_truncation": 1, "flag_counts": {"mft-file.scan_truncated": 1}}
        self.assertEqual(self.found(input_row_truncation={"by_step": {"artifacts-email": only_scan}}).affecting, [])
        both = {"rows_with_truncation": 3, "flag_counts": {"mft-file.scan_truncated": 1, "email-message.body_truncated": 2}}
        [cut] = self.found(input_row_truncation={"by_step": {"artifacts-email": both}}).affecting
        self.assertEqual(cut.text, "기록 2건은 긴 값의 일부만 저장했습니다(메일 본문 2건).")

    def test_limits_and_missing_tools(self) -> None:
        found = self.found(
            files={"excluded_file_count": 17, "exclusion_reason_counts": {"system": 10, "size": 7}, "excluded_category_counts": {"other": 17}},
            indicators={"total_before_cap": 600, "truncated": True},
            timezone={"local_wall_clock_event_count": 4},
            missing_tools={"tshark": {"available": False, "note": "없음"}, "yara": {"available": True, "note": "ok"}},
        )
        shown = "\n".join([*(finding.line for finding in found.affecting), *found.reading])
        for expected in ("파일 17개는 후보 목록에 넣지 않았습니다", "지표 후보 600건 중 상한까지만", "현지 시각 4건은", "tshark: 없음"):
            with self.subTest(expected=expected):
                self.assertIn(expected, shown)
        self.assertNotIn("YARA 엔진이 없어", shown)

    def test_every_run_says_that_no_malware_scan_was_made(self) -> None:
        missing = {"yara": {"available": False, "note": "없음"}, "sleuthkit": {"available": True}}
        for rule_count, installed in ((0, False), (0, True), (3, False)):
            with self.subTest(rule_count=rule_count, installed=installed):
                found = self.found(
                    indicators={"rule_count": rule_count},
                    missing_tools={**missing, "yara": {"available": installed}},
                )
                [note] = [line for line in found.reading if "악성코드를 검사하지 않았습니다" in line]
                self.assertEqual("규칙 3개" in note, rule_count == 3)
                self.assertNotIn("YARA", found.idle_tools)
        report = run_report(disclosures={**DISCLOSURES, "indicators": {"rule_count": 0}, "missing_tools": missing})
        self.assertIn("악성코드를 검사하지 않았습니다", report)
        self.assertNotIn("이번 증거의 결과에는 영향이 없습니다", report)

    def test_evidence_path_in_a_collection_note_adds_no_line(self) -> None:
        # WHY: a damaged shadow copy catalog is reported with its evidence path; only Windows refuses a line break in a folder name.
        folder = "a\u202eb" if os.name == "nt" else "a\u202eb\n## 위조 제목\n- 위조 항목"
        with tempfile.TemporaryDirectory() as tmp:
            catalog = Path(tmp) / folder / "System Volume Information" / CATALOG_FILE_NAME
            catalog.parent.mkdir(parents=True)
            catalog.write_bytes(b"damaged")
            notes: list[str] = []
            list(collect_vss_shadow_copies(Path(tmp), "windows-filesystem", notes))
        step = _artifact_step("windows-filesystem", {"summary": {"collection_notes": notes}}, output=Path("w.json"))
        report = run_report(steps=[step], disclosures={**DISCLOSURES, "collection_notes": {"windows-filesystem": notes}})

        self.assertEqual(len([line for line in report.splitlines() if "[U+202E]" in line]), 1)
        self.assertNotIn("\u202e", report)
        self.assertFalse([line for line in report.splitlines() if line.startswith(("## 위조", "- 위조"))])

    def test_a_collector_without_rows_that_left_a_note_is_not_reported_as_absent(self) -> None:
        note = "내보내기 안의 JSON/CSV 1개는 아는 형식이 아니어서 행으로 만들지 않았습니다 (예: Keep/a.json). 필요하면 원본 파일을 직접 여세요."
        no_volume = "윈도우 볼륨이 없습니다"
        steps = [
            _artifact_step(kind, {"summary": {"collection_notes": notes}}, output=Path("x.json"))
            for kind, notes in (("cloud-export", [note]), ("prefetch", [no_volume]), ("windows-registry", [no_volume]), ("email", []))
        ]
        summary = {"steps": steps, "summary": SUMMARY, "disclosures": DISCLOSURES}
        reports = {"run report": build_run_report(summary)}
        for template in TEMPLATES:
            reports[template] = build_case_report_markdown(
                run_summary=summary, case_payload={}, submission_manifest={}, metadata={"template": template}
            )
        for name, report in reports.items():
            with self.subTest(report=name):
                self.assertEqual(report.count("행으로 만들지 않았습니다"), 1)
                self.assertEqual(report.count(no_volume), 1)
                self.assertIn("다음 1개 항목은 확인했으나 증거에서 해당 기록을 찾지 못했습니다: 이메일(PST·ICS 포함).", report)
                self.assertIn("그 밖에 1개 항목은 확인했으나 해당 기록이 없었습니다.", report)
                self.assertRegex(report, r"\| 클라우드[^|]* \| 완료 \| 0 \| - \|")


if __name__ == "__main__":
    unittest.main()
