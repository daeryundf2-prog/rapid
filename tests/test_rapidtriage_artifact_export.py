"""Run-wide artifact Excel export (core/artifact_export.py): sheets, titles, headers, manifest hashes, formula-safe cells."""

from __future__ import annotations

import csv
import re
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from openpyxl import load_workbook

from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    artifact_type_label,
    build_artifact_export_workbook,
    build_cover_fields,
    unique_sheet_title,
    write_artifact_export_manifest,
)
from rapidtriage.core.hash_cache import compute_hashes_fresh
from rapidtriage.core.spreadsheet_cells import spreadsheet_csv_cell


def synthetic_rows(count: int, *, prefix: str = "row") -> list[dict[str, object]]:
    return [
        {"value": f"{prefix}-{index}", "timestamp_utc": f"2026-01-01T00:00:{index % 60:02d}Z"}
        for index in range(count)
    ]


class ArtifactExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_unique_sheet_title_truncates_and_dedupes(self) -> None:
        used: set[str] = set()
        long_label = "아주 아주 아주 아주 아주 아주 아주 긴 아티팩트 유형 이름"
        first = unique_sheet_title(long_label, used)
        second = unique_sheet_title(long_label, used)
        self.assertLessEqual(len(first.encode("utf-16-le")) // 2, 31)
        self.assertLessEqual(len(second), 31)
        self.assertNotEqual(first, second)
        self.assertTrue(second.endswith("(2)"))

    def test_artifact_type_label_known_and_fallback(self) -> None:
        self.assertEqual(artifact_type_label("browser-history-visit"), "방문 URL")
        self.assertEqual(artifact_type_label("some-unseen-kind"), "some unseen kind")

    def test_workbook_sheets_titles_and_headers(self) -> None:
        output_path = self.root / "export.xlsx"
        long_type_id = "a-very-long-synthetic-artifact-type-name-that-exceeds-the-excel-limit"
        korean_rows = synthetic_rows(6762)
        long_type_rows = synthetic_rows(3, prefix="long")
        cover = build_cover_fields(
            run_id="run-synthetic-1",
            case_id="CASE-0001",
            generated_at="2026-01-02T03:04:05+00:00",
            generated_by="examiner-kim",
            total_rows=len(korean_rows) + len(long_type_rows),
            time_zone_label="Asia/Seoul",
            evidence_name="disk-image.e01",
            evidence_integrity_state="검증됨(SHA-256 일치)",
        )
        header_pairs = [("value", "값"), ("timestamp_utc", "시각(UTC)")]
        sources = [
            ArtifactTypeSource("browser-history-visit", iter(korean_rows), len(korean_rows), header_pairs),
            ArtifactTypeSource(long_type_id, iter(long_type_rows), len(long_type_rows), header_pairs),
        ]

        stats = build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)

        self.assertEqual(stats["total_rows"], len(korean_rows) + len(long_type_rows))
        workbook = load_workbook(output_path, read_only=True)
        try:
            sheet_names = workbook.sheetnames
            self.assertIn("표지", sheet_names)
            self.assertIn("방문 URL", sheet_names)
            # WHY: confirms the over-long artifact type id got its own truncated sheet, not collapsed onto the Korean-labeled one.
            long_sheet_name = next(name for name in sheet_names if name not in {"표지", "방문 URL"})
            self.assertLessEqual(len(long_sheet_name), 31)

            visit_sheet = workbook["방문 URL"]
            rows = list(visit_sheet.iter_rows(values_only=True))
            self.assertEqual(rows[0][0], "방문 URL (6762건)")
            self.assertEqual(rows[1][0], "값")
            self.assertEqual(rows[1][1], "시각(UTC)")
            self.assertEqual(len(rows) - 2, 6762)

            cover_sheet = workbook["표지"]
            cover_rows = {row[0]: row[1] for row in cover_sheet.iter_rows(values_only=True) if len(row) > 1}
            self.assertEqual(cover_rows["사건/처리 작업"], "CASE-0001")
            self.assertEqual(cover_rows["내보낸 사람"], "examiner-kim")
            self.assertIn(str(len(korean_rows) + len(long_type_rows)), cover_rows["범위"])
        finally:
            workbook.close()

    def test_sheet_continuation_past_row_limit(self) -> None:
        output_path = self.root / "export-overflow.xlsx"
        # WHY: a small synthetic artifact row limit keeps this sheet-continuation test fast instead of writing past a million real rows.
        import rapidtriage.core.artifact_export as artifact_export_module

        original_limit = artifact_export_module.MAX_SHEET_DATA_ROWS
        artifact_export_module.MAX_SHEET_DATA_ROWS = 10
        try:
            rows = synthetic_rows(25)
            sources = [
                ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값"), ("timestamp_utc", "시각(UTC)")])
            ]
            stats = build_artifact_export_workbook(
                output_path, cover=build_cover_fields(
                    run_id="r", case_id="c", generated_at="t", generated_by=None,
                    total_rows=25, time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
                ), type_sources=sources,
            )
        finally:
            artifact_export_module.MAX_SHEET_DATA_ROWS = original_limit

        sheet_names = {entry["sheet"] for entry in stats["sheets"]}
        self.assertIn("시작 프로그램 항목", sheet_names)
        self.assertIn("시작 프로그램 항목 (2)", sheet_names)
        self.assertIn("시작 프로그램 항목 (3)", sheet_names)

    def test_manifest_hashes_match_actual_file_bytes(self) -> None:
        output_path = self.root / "export.xlsx"
        rows = synthetic_rows(10)
        sources = [ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값"), ("timestamp_utc", "시각(UTC)")])]
        build_artifact_export_workbook(
            output_path,
            cover=build_cover_fields(
                run_id="r", case_id="c", generated_at="t", generated_by=None,
                total_rows=10, time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
            ),
            type_sources=sources,
        )
        manifest_path = self.root / "생성된 전자정보.csv"
        write_artifact_export_manifest(manifest_path, [output_path])

        with manifest_path.open("r", encoding="utf-8-sig", newline="") as handle:
            manifest_rows = list(csv.DictReader(handle))
        self.assertEqual([row["파일명"] for row in manifest_rows], ["export.xlsx"])
        xlsx_row = next(row for row in manifest_rows if row["파일명"] == "export.xlsx")
        actual_hashes = compute_hashes_fresh(output_path)
        self.assertEqual(xlsx_row["MD5"], actual_hashes["md5"])
        self.assertEqual(xlsx_row["SHA-1"], actual_hashes["sha1"])
        self.assertEqual(xlsx_row["SHA-256"], actual_hashes["sha256"])
        self.assertEqual(int(xlsx_row["크기(byte)"]), output_path.stat().st_size)

    def test_formula_like_evidence_text_stays_literal_in_xlsx(self) -> None:
        output_path = self.root / "export-formula.xlsx"
        texts = [
            "=1+1",
            '=HYPERLINK("http://127.0.0.1:9/x","a")',
            "@SUM(A1)",
            "+1",
            "-1",
            "#N/A",
        ]
        rows: list[dict[str, object]] = [{"value": text, "timestamp_utc": "t"} for text in texts]
        rows += [{"value": 42, "timestamp_utc": -1.5}]
        sources = [ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값"), ("timestamp_utc", "시각(UTC)")])]
        cover = build_cover_fields(
            run_id="r", case_id="c", generated_at="t", generated_by=None,
            total_rows=len(rows), time_zone_label="UTC",
            evidence_name="=cmd|' /C calc'!A0", evidence_integrity_state="s",
        )

        build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)

        with zipfile.ZipFile(output_path) as archive:
            sheet_xml = {
                name: archive.read(name).decode("utf-8")
                for name in archive.namelist()
                if name.startswith("xl/worksheets/sheet")
            }
        self.assertTrue(sheet_xml)
        for name, xml in sheet_xml.items():
            self.assertIsNone(re.search(r"<f[ >/]", xml), f"{name} holds a formula element")
            self.assertNotIn('t="e"', xml, name)

        workbook = load_workbook(output_path)
        try:
            data = [row[0] for row in workbook["시작 프로그램 항목"].iter_rows(min_row=3, values_only=True)]
            self.assertEqual(data, [*texts, 42])
            self.assertEqual(workbook["시작 프로그램 항목"]["B9"].value, -1.5)
            self.assertEqual(workbook["시작 프로그램 항목"]["A9"].data_type, "n")
            cover_rows = {row[0]: row[1] for row in workbook["표지"].iter_rows(values_only=True) if len(row) > 1}
            self.assertEqual(cover_rows["증거명"], "=cmd|' /C calc'!A0")
        finally:
            workbook.close()

    def test_spreadsheet_csv_cell_prefixes_formula_starts_only(self) -> None:
        cases = {
            "=1+1": "'=1+1",
            "+1": "'+1",
            "@SUM(A1)": "'@SUM(A1)",
            "-x": "'-x",
            " =1": "' =1",
            "\u200b=1": "'\u200b=1",
            "\tplain": "'\tplain",
            "\rplain": "'\rplain",
            "-1": "-1",
            "-1.5": "-1.5",
            "a=b": "a=b",
            "-\u0663": "'-\u0663",
            "-1.\u0665": "'-1.\u0665",
            "": "",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(spreadsheet_csv_cell(text), expected)
        for value in (None, 7, -3, 1.5, True):
            with self.subTest(value=value):
                self.assertIs(spreadsheet_csv_cell(value), value)

    def test_formula_like_type_label_and_header_stay_literal_in_xlsx(self) -> None:
        output_path = self.root / "export-header.xlsx"
        rows: list[dict[str, object]] = [{"value": "plain"}]
        sources = [ArtifactTypeSource("=1+1", iter(rows), 1, [("value", '=HYPERLINK("http://127.0.0.1:9/x","h")')])]
        cover = build_cover_fields(
            run_id="r", case_id="c", generated_at="t", generated_by=None,
            total_rows=1, time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
        )

        build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)

        with zipfile.ZipFile(output_path) as archive:
            for name in archive.namelist():
                if name.startswith("xl/worksheets/sheet"):
                    self.assertIsNone(re.search(r"<f[ >/]", archive.read(name).decode("utf-8")), name)
        workbook = load_workbook(output_path)
        try:
            sheet = workbook["=1+1"]
            self.assertEqual(sheet["A1"].value, "=1+1 (1건)")
            self.assertEqual(sheet["A2"].value, '=HYPERLINK("http://127.0.0.1:9/x","h")')
        finally:
            workbook.close()

    def test_control_characters_removed_from_cells_are_disclosed_on_the_cover(self) -> None:
        output_path = self.root / "export-control.xlsx"
        rows: list[dict[str, object]] = [
            {"value": "REG\x00SZ\x00", "timestamp_utc": "t"},
            {"value": "clean", "timestamp_utc": "t\x01"},
            {"value": "clean", "timestamp_utc": "t"},
        ]
        sources = [ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값"), ("timestamp_utc", "시각(UTC)")])]
        cover = build_cover_fields(
            run_id="r", case_id="c", generated_at="t", generated_by=None,
            total_rows=len(rows), time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
        )

        stats = build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)

        self.assertEqual(stats["control_char_cells"], 2)
        self.assertEqual(stats["sheets"][0]["control_char_cells"], 2)
        workbook = load_workbook(output_path)
        try:
            self.assertEqual(workbook["시작 프로그램 항목"]["A3"].value, "REGSZ")
            cover_rows = {row[0]: row[1] for row in workbook["표지"].iter_rows(values_only=True) if len(row) > 1}
            self.assertIn("2개 셀", cover_rows["제어 문자 제거"])
            self.assertIn("시작 프로그램 항목 2", cover_rows["제어 문자 제거"])
        finally:
            workbook.close()

    def test_cover_says_when_no_cell_lost_control_characters(self) -> None:
        output_path = self.root / "export-clean.xlsx"
        rows = synthetic_rows(2)
        sources = [ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값"), ("timestamp_utc", "시각(UTC)")])]
        cover = build_cover_fields(
            run_id="r", case_id="c", generated_at="t", generated_by=None,
            total_rows=len(rows), time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
        )
        stats = build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)
        self.assertEqual(stats["control_char_cells"], 0)
        workbook = load_workbook(output_path)
        try:
            cover_rows = {row[0]: row[1] for row in workbook["표지"].iter_rows(values_only=True) if len(row) > 1}
            self.assertEqual(cover_rows["제어 문자 제거"], "없음")
        finally:
            workbook.close()

    def test_200k_row_export_throughput(self) -> None:
        output_path = self.root / "export-200k.xlsx"
        row_count = 200_000
        rows = synthetic_rows(row_count)
        header_pairs = [("value", "값"), ("timestamp_utc", "시각(UTC)")]
        sources = [ArtifactTypeSource("browser-history-visit", iter(rows), row_count, header_pairs)]
        cover = build_cover_fields(
            run_id="r", case_id="c", generated_at="t", generated_by=None,
            total_rows=row_count, time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
        )

        started = time.perf_counter()
        stats = build_artifact_export_workbook(output_path, cover=cover, type_sources=sources)
        elapsed = time.perf_counter() - started

        self.assertEqual(stats["total_rows"], row_count)
        rows_per_second = row_count / elapsed if elapsed > 0 else float("inf")
        print(f"\n[artifact-export timing] {row_count} rows in {elapsed:.2f}s => {rows_per_second:.0f} rows/s")


if __name__ == "__main__":
    unittest.main()
