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
from rapidtriage.core.run.markdown import (
    apply_report_disclosures,
    build_disclosure_section,
    build_markdown_report,
    build_plan_section,
    document_index_counts,
)
from rapidtriage.core.run.steps import _artifact_step
from tests.vss_fixtures import CATALOG_FILE_NAME


def section(markdown: str, heading: str) -> list[str]:
    """The bullet lines between ``heading`` and the next heading."""
    lines = markdown.splitlines()
    start = lines.index(heading) + 1
    end = next((n for n in range(start, len(lines)) if lines[n].startswith("#")), len(lines))
    return [line for line in lines[start:end] if line.strip()]


SUMMARY = {
    "document_candidate_count": 101, "document_match_count": 7, "scanned_file_count": 1009, "file_candidate_count": 53,
    "docs_extracted_count": 5, "files_extracted_count": 11, "preferred_location_candidate_count": 13, "timeline_event_count": 211,
    "windows_provider_artifact_counts": {"registry": 17, "prefetch": 19},
    "artifacts": {"eventlog": {"artifact_count": 307, "output": "e.json"}},
    "matched_keyword_counts": {"wire": 23, "mule": 29}, "file_category_counts": {"images": 31},
}
DISCLOSURES = {
    "documents": {"candidate_count": 101, "indexed_with_text_count": 90, "encrypted_count": 3, "match_count": 7,
                  "text_status_counts": {"ok": 90, "encrypted": 3, "binary-rejected": 8},
                  "not_indexed_status_counts": {"encrypted": 3, "binary-rejected": 8, "too-large": 0}},
}


def run_report(**changes: object) -> str:
    payload = {
        "mode": "fraud", "root": "/e", "scan_scope_root": "/e", "generated_at": "2024-01-01", "output_dir": "/o",
        "profile": {"description": "d", "keywords": [], "docs_extract_kinds": [], "file_extract_categories": [], "file_scan_categories": []},
        "steps": [{"name": "files", "status": "ok", "output": "f.json", "candidate_count": 53}],
        "summary": SUMMARY, "disclosures": DISCLOSURES, "highlights": {}, "outputs": {}, **changes,
    }
    return build_markdown_report(
        payload,
        artifact_payloads={"eventlog": {"summary": {"artifact_count": 307}, "artifacts": []}},
        docs_extract_payload={"summary": {"selected_count": 37, "extracted_count": 5, "skipped_count": 32}},
        files_extract_payload={"summary": {"selected_count": 41, "extracted_count": 11, "skipped_count": 30},
                               "entries": [{"original_path": "/e/a", "extracted_path": "/o/a", "sha256": "ab"}],
                               "skipped": [{"original_path": "/e/b", "reason": "too-large"}]},
    )


class RunReportCountTests(unittest.TestCase):
    def test_summary_counts(self) -> None:
        report = run_report()
        self.assertEqual(section(report, "## 요약"), [
            "- 문서 후보: 101", "- 문서 키워드 일치(후보 중): 7", "- 스캔 파일: 1009", "- 파일 후보: 53",
            "- 추출한 문서: 5", "- 추출한 파일: 11", "- 우선 확인 위치의 파일 후보: 13", "- 타임라인 이벤트: 211",
        ])
        [collected] = section(report, "### 종류별 아티팩트 수")
        self.assertTrue(collected.endswith(": 307"), collected)
        self.assertEqual(section(report, "### 일치한 키워드 수"), ["- `wire`: 23", "- `mule`: 29"])
        self.assertEqual(section(report, "### 파일 범주별 수"), ["- 이미지: 31"])
        [hit] = section(report, "## 주요 적중 항목")
        self.assertTrue(hit.endswith(": 아티팩트 307건"), hit)

    def test_overview_shows_what_was_not_indexed(self) -> None:
        overview = section(run_report(), "## 사건 개요")
        self.assertIn("- 스캔 파일: 1009", overview)
        self.assertIn("- 문서 후보: 101 (텍스트 색인 90, 미색인 11 [이진 본문 제외 8건, 암호화 3건], 암호화 3, 키워드 일치 7)", overview)
        self.assertIn("- 파일 후보: 53", overview)
        self.assertIn("- 타임라인 이벤트: 211", overview)

    def test_extract_counts_stay_with_their_step(self) -> None:
        report = run_report()
        docs = section(report, "### 추출한 문서")
        files = section(report, "### 추출한 파일")
        self.assertIn("- 선택 37, 추출 5, 건너뜀 32", docs)
        self.assertIn("- 선택 41, 추출 11, 건너뜀 30", files)
        self.assertTrue(any(line.startswith("  - `/e/b`: ") for line in files), files)

    def test_skipped_carving_paths_are_listed_unambiguously(self) -> None:
        path = '/e/한글 "x"\n## 요약'
        report = run_report(carving={"skipped": [{"path": path}, {"path": "/e/two"}]})
        lines = section(report, "### 카빙에서 건너뛴 경로")
        self.assertEqual(lines, ['    "/e/한글 \\"x\\"\\n## 요약"', '    "/e/two"'])


    def test_a_direction_control_in_a_carving_path_never_reverses_the_byte_counts(self) -> None:
        name = "/e/annual\u202exls.exe"
        text = apply_report_disclosures("", {"carving": {
            "skipped": [{"path": name}], "partly_searched": [{"path": name, "size": 5_000, "searched_bytes": 1_234}],
        }})
        self.assertNotIn("\u202e", text)
        self.assertIn('    "/e/annual[U+202E]xls.exe": 5,000바이트 중 앞 1,234바이트', text.splitlines())
        self.assertIn('    "/e/annual[U+202E]xls.exe"', text.splitlines())

    def test_a_registry_value_stays_on_its_report_line(self) -> None:
        lines = build_disclosure_section({
            "registry_context": {"computer_name": "PC\n## 요약 `x`\u202e", "os_version": "Windows 11 Pro"},
            "timezone": {"evidence_timezone": {"name": "Korea\nStandard", "utc_offset": "+09:00"}},
            "image_extraction_notes": ["볼륨 이름 A\u202eB"],
        }).splitlines()
        self.assertIn("- 컴퓨터 이름: ``PC␊## 요약 `x`[U+202E]``", lines)
        self.assertIn("- OS 버전: `Windows 11 Pro`", lines)
        self.assertIn("- 증거 시스템 시간대: `Korea␊Standard` (UTC 오프셋 +09:00, 레지스트리 TimeZoneInformation)", lines)
        self.assertIn("- 이미지 추출: 볼륨 이름 A[U+202E]B", lines)


class DocumentCountTests(unittest.TestCase):
    def test_counts_without_the_newer_fields_come_from_the_status_split(self) -> None:
        counts = document_index_counts({"candidate_count": 12, "match_count": 2, "text_status_counts": {"ok": 7, "encrypted": 4, "empty": 1}})
        self.assertEqual(counts, {"candidate_count": 12, "indexed_count": 7, "not_indexed_count": 5,
                                  "not_indexed_status_counts": {"empty": 1, "encrypted": 4}, "match_count": 2})

    def test_unknown_counts_are_not_printed_as_zero(self) -> None:
        text = apply_report_disclosures("- 문서 키워드 일치: 4\n\n## 처리 설정\n", {})
        self.assertIn("- 문서 후보: ? (텍스트 색인 ?, 미색인 ?, 암호화 ?, 키워드 일치 4)", text)
        self.assertLess(text.index("## 처리 한계"), text.index("## 처리 설정"))


class PlanSectionTests(unittest.TestCase):
    PLAN: ClassVar[dict[str, object]] = {
        "outcome": "partial",
        "counts": {"tasks": {"total": 47, "completed": 31, "partial": 2, "skipped": 3, "cancelled": 5, "failed": 6}},
        "groups": [
            {"label": "로그", "tasks": [
                {"label": "이벤트", "status": "completed", "artifact_count": 9},
                {"label": "EVTX", "status": "partial", "artifact_count": 12345, "reason": "시간", "requested_by": {"actor": "kim", "at": "10:00"}},
            ]},
            {"label": "파일", "tasks": [
                {"label": "카빙", "status": "skipped", "artifact_count": 77},
                {"label": "해시", "status": "skipped", "reason": "옵션 꺼짐"},
                {"label": "썸네일", "status": "cancelled", "reason": "요청"},
            ]},
        ],
    }

    def test_every_task_the_examiner_stopped_is_listed(self) -> None:
        lines = build_plan_section(self.PLAN).splitlines()
        self.assertEqual([line for line in lines if line.startswith("| ")][1:], [
            "| 로그 | EVTX | 일부 완료 | 12,345 | 시간 | kim · 10:00 |",
            "| 파일 | 카빙 | 건너뜀 | - |  | - |",
            "| 파일 | 썸네일 | 취소 | - | 요청 | - |",
        ])
        self.assertIn("- 처리 결과: 부분 완료 (태스크 47 · 완료 31 · 일부 2 · 건너뜀 3 · 취소 5 · 실패 6)", lines)

    def test_failures_alone_still_show_and_a_complete_run_shows_nothing(self) -> None:
        failed = build_plan_section({"outcome": "failed", "counts": {"tasks": {"total": 2, "failed": 1}}, "groups": []})
        self.assertIn("- 처리 결과: 실패 (태스크 2 · 완료 0 · 일부 0 · 건너뜀 0 · 취소 0 · 실패 1)", failed)
        self.assertNotIn("|---|", failed)
        self.assertEqual(build_plan_section({"outcome": "complete", "groups": [{"label": "g", "tasks": [{"label": "t", "status": "completed"}]}]}), "")


class DisclosureSectionTests(unittest.TestCase):
    def lines(self, **disclosures: object) -> str:
        return build_disclosure_section(disclosures)

    def test_rows_left_out_of_the_timeline_are_totalled_by_reason(self) -> None:
        text = self.lines(timeline_excluded={
            "out_of_range": 3, "duplicates": 5, "copy_time_candidates": 7,
            "unmapped_artifact_type_counts": {"b-type": 20, "a-type": 11}, "excluded_artifact_type_counts": {"c-type": 13},
        })
        self.assertIn("- 타임라인 제외: 범위 밖 시각 3건, 중복 5건, 사본 시각만 있는 파일 7건", text)
        self.assertIn("- 타임라인 미반영 아티팩트 행: 매핑 없음 31건 (a-type 11, b-type 20), 설계상 제외 13건 (c-type 13)", text)

    def test_limits_and_truncation(self) -> None:
        text = self.lines(
            input_row_truncation={"payload_truncated_rows": 2, "preview_truncated_rows": 9, "by_step": {"mail": {}, "web": {}}},
            files={"excluded_file_count": 17, "exclusion_reason_counts": {"system": 10, "size": 7}, "excluded_category_counts": {"other": 17}},
            indicators={"total_before_cap": 600, "truncated": True, "rule_status_message": "규칙 없음"},
            caps={"mail": ["row-cap"]},
            timezone={"local_wall_clock_event_count": 4, "evidence_timezone": {"name": "Korea Standard Time", "utc_offset": "+09:00"}},
            missing_tools={"tshark": {"available": False, "note": "없음"}, "yara": {"available": True, "note": "ok"}},
        )
        for expected in (
            "원문 일부만 보존 2건, 표시용 미리보기만 절단 9건 (`mail`, `web`)", "- 파일 후보 제외: 17건 (사유: system 10건, size 7건; 범주: 기타 17건)",
            "(상한 전 600건, 절단 예)", "  - `mail`: `row-cap`", "- 시간대 미확정 현지 벽시계 시각 4건", "`Korea Standard Time` (UTC 오프셋 +09:00",
            "- 누락 도구: tshark — 없음\n",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, text)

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

        shown = [line for line in report.splitlines() if "[U+202E]" in line]
        self.assertEqual(len(shown), 2)
        self.assertNotIn("\u202e", report)
        self.assertFalse([line for line in report.splitlines() if line.startswith(("## 위조", "- 위조"))])

    def test_nothing_known_is_said_so(self) -> None:
        text = self.lines()
        for expected in (
            "- 증거 시스템 시간대: 레지스트리에서 확인되지 않음", "- 누락 도구: 알 수 없음(기록 없음)",
            "- 상한/절단 적용 단계: 알 수 없음(기록 없음)",
        ):
            self.assertIn(expected, text)


if __name__ == "__main__":
    unittest.main()
