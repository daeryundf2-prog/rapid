"""분석 못 한 데이터 card: run problems reshaped into reason groups an examiner reads at a glance.

Field report: opening a finished case, the examiner could see "처리 문제" counts by
reason but had to open each warning/parser-error group to work out which ones meant
the run simply could not read something, and what would fix that. This tests the
reshaping directly against synthetic ``group_problems`` output (no real case data).
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.unanalyzed import build_unanalyzed_summary


def group(reason_id: str, label_ko: str, count: int, steps: list[str] | None = None) -> dict:
    return {"reason_id": reason_id, "label_ko": label_ko, "level": "error", "count": count, "steps": steps or []}


class BuildUnanalyzedSummaryTests(unittest.TestCase):
    def test_empty_groups_and_no_summary(self) -> None:
        result = build_unanalyzed_summary([], run_summary=None)
        self.assertEqual(result, {"total": 0, "groups": []})

    def test_collector_error_reasons_pass_through_with_missing_piece(self) -> None:
        groups = [
            group("parser-error-corrupt", "파서 오류 - 파일 손상·형식 불일치", 7),
            group("parser-error-locked", "파서 오류 - 윈도우가 잠근 파일 (섀도 복사본 필요)", 3),
        ]
        result = build_unanalyzed_summary(groups, run_summary=None)
        by_id = {item["reason_id"]: item for item in result["groups"]}
        self.assertEqual(result["total"], 10)
        self.assertEqual(by_id["parser-error-corrupt"]["count"], 7)
        self.assertEqual(by_id["parser-error-corrupt"]["missing_ko"], "손상 복구·전용 도구")
        self.assertEqual(by_id["parser-error-locked"]["missing_ko"], "섀도 복사본(VSS) 접근")

    def test_partial_parser_reasons_merge_into_one_group(self) -> None:
        groups = [
            group("row-truncated", "행 단위 절단 (원문 일부만 보존)", 5, ["artifacts-browser"]),
            group("size-cap", "크기 상한 초과로 본문 미추출", 2, ["artifacts-email"]),
            group("binary-rejected", "비인쇄 문자 비율 초과로 미색인", 1),
        ]
        result = build_unanalyzed_summary(groups, run_summary=None)
        self.assertEqual(result["total"], 8)
        self.assertEqual(len(result["groups"]), 1)
        partial = result["groups"][0]
        self.assertEqual(partial["reason_id"], "parser-partial")
        self.assertEqual(partial["label_ko"], "일부만 해석한 파서")
        self.assertEqual(partial["count"], 8)
        # WHY: evidence of which limit was hit comes from each merged reason's own label_ko.
        self.assertEqual(
            partial["missing_ko"],
            ", ".join(
                sorted(
                    [
                        "크기 상한 초과로 본문 미추출",
                        "행 단위 절단 (원문 일부만 보존)",
                        "비인쇄 문자 비율 초과로 미색인",
                    ]
                )
            ),
        )
        # WHY: evidence of which provider hit a limit comes from the group's recorded steps.
        self.assertEqual(partial["detail_ko"], ["브라우저(캐시·WebCache 포함)", "이메일(PST·ICS 포함)"])

    def test_encrypted_documents_come_from_run_summary_not_problem_groups(self) -> None:
        run_summary = {"disclosures": {"documents": {"encrypted_count": 1}}}
        result = build_unanalyzed_summary([], run_summary=run_summary)
        self.assertEqual(result["total"], 1)
        self.assertEqual(
            result["groups"],
            [{"reason_id": "doc-encrypted", "label_ko": "암호 걸린 문서", "count": 1, "missing_ko": "문서 암호"}],
        )

    def test_zero_encrypted_count_is_left_out(self) -> None:
        run_summary = {"disclosures": {"documents": {"encrypted_count": 0}}}
        result = build_unanalyzed_summary([], run_summary=run_summary)
        self.assertEqual(result, {"total": 0, "groups": []})

    def test_process_notices_are_not_unanalyzed_data(self) -> None:
        """건너뛴 단계/처리 작업 취소 같은 절차적 사유는 "읽지 못함"이 아니므로 빠진다."""
        groups = [
            group("step-skipped", "건너뛴 단계", 4),
            group("run-cancelled", "처리 작업 취소됨", 1),
            group("other-notice", "기타 알림", 9),
        ]
        result = build_unanalyzed_summary(groups, run_summary=None)
        self.assertEqual(result, {"total": 0, "groups": []})

    def test_app_data_no_parser_group_counts_unclaimed_stores(self) -> None:
        """N11: synthetic AppData tree with stores no declared provider glob covers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            unclaimed = root / "Users" / "alice" / "AppData" / "Local" / "SyntheticApp" / "Storage"
            unclaimed.mkdir(parents=True)
            (unclaimed / "data.sqlite").write_text("", encoding="utf-8")
            (unclaimed / "index.ldb").write_text("", encoding="utf-8")
            # WHY: evidence this path is already claimed is its match to a declared provider glob (not counted).
            claimed = root / "Users" / "alice" / "AppData" / "Local" / "Vendor" / "Chromium" / "User Data" / "Default"
            claimed.mkdir(parents=True)
            (claimed / "History").write_text("", encoding="utf-8")
            # WHY: E01 run summaries also carry scan_scope_root narrowed to the evidence Users folder.
            for summary in ({"root": str(root)}, {"root": str(root), "scan_scope_root": str(root / "Users")}):
                with self.subTest(summary=sorted(summary)):
                    result = build_unanalyzed_summary([], run_summary=summary)
                    self.assertEqual(result["total"], 2)
                    self.assertEqual(len(result["groups"]), 1)
                    app_group = result["groups"][0]
                    self.assertEqual(app_group["reason_id"], "app-data-no-parser")
                    self.assertEqual(app_group["label_ko"], "해석기 없는 앱 데이터")
                    self.assertEqual(app_group["count"], 2)
                    self.assertEqual(app_group["detail_ko"], ["SyntheticApp (2개)"])

    def test_app_data_scan_skipped_when_root_missing(self) -> None:
        result = build_unanalyzed_summary([], run_summary={"root": ""})
        self.assertEqual(result, {"total": 0, "groups": []})

    def test_sorted_biggest_first_across_all_three_kinds(self) -> None:
        groups = [
            group("parser-error-corrupt", "파서 오류 - 파일 손상·형식 불일치", 2),
            group("cap-truncated", "상한·절단 적용 (전수 아님)", 49),
        ]
        run_summary = {"disclosures": {"documents": {"encrypted_count": 1}}}
        result = build_unanalyzed_summary(groups, run_summary=run_summary)
        self.assertEqual(result["total"], 52)
        ordered_ids = [item["reason_id"] for item in result["groups"]]
        self.assertEqual(ordered_ids, ["parser-partial", "parser-error-corrupt", "doc-encrypted"])


if __name__ == "__main__":
    unittest.main()
