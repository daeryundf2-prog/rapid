"""Run-wide artifact Excel export (core/artifact_export.py): sheets, titles, headers, manifest hashes."""

from __future__ import annotations

import csv
import tempfile
import time
import unittest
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
        write_artifact_export_manifest(manifest_path, [output_path, manifest_path])

        with manifest_path.open("r", encoding="utf-8-sig", newline="") as handle:
            manifest_rows = list(csv.DictReader(handle))
        self.assertEqual(len(manifest_rows), 2)
        xlsx_row = next(row for row in manifest_rows if row["파일명"] == "export.xlsx")
        actual_hashes = compute_hashes_fresh(output_path)
        self.assertEqual(xlsx_row["MD5"], actual_hashes["md5"])
        self.assertEqual(xlsx_row["SHA-1"], actual_hashes["sha1"])
        self.assertEqual(xlsx_row["SHA-256"], actual_hashes["sha256"])
        self.assertEqual(int(xlsx_row["크기(byte)"]), output_path.stat().st_size)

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
