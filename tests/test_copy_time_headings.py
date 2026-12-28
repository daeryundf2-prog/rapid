"""Headings of the times that belong to the analysed copy of a file, not to the evidence."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openpyxl import load_workbook

from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
    infer_header_pairs,
    rows_with_detail_columns,
)
from rapidtriage.core.triage_rules.catalog import load_catalog

COPIED = "2026-12-26T18:43:15+00:00"
USN = 9_007_199_254_740_993


class CopyTimeHeadingTest(unittest.TestCase):
    def test_workbook_says_which_columns_hold_the_time_of_a_copy(self) -> None:
        details = {"source_file_mtime": COPIED, "modified_at": COPIED, "usn": USN}
        rows = [{"timestamp": "2020-01-01T00:00:00Z", "details": details}]
        pairs = infer_header_pairs({"timestamp": None}, dict.fromkeys(details, 1))
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "export.xlsx"
            source = ArtifactTypeSource("mft-file", rows_with_detail_columns(rows, pairs), 1, pairs)
            build_artifact_export_workbook(output, cover={}, type_sources=[source])
            workbook = load_workbook(output)
            _, headers, values = workbook.worksheets[1].values
            workbook.close()
        self.assertEqual(
            dict(zip(headers, values)),
            {
                "시각": "2020-01-01T00:00:00Z",
                "파일 수정(사본 기준)": COPIED,
                "수정(사본의 시각일 수 있음)": COPIED,
                "usn": str(USN),
            },
        )

    def test_workbook_of_recorded_times_names_the_copy_only_where_the_rows_do(self) -> None:
        def headings(**rows: int) -> dict[str, str]:
            pairs = infer_header_pairs({}, {"source_file_mtime": 3, **rows}, recorded_times=True)
            return {key.removeprefix("details."): header for key, header in pairs}

        self.assertEqual(headings()["source_file_mtime"], "파일 수정")
        self.assertEqual(headings(source_file_mtime_origin=3)["source_file_mtime"], "파일 수정(사본 기준)")
        some = headings(source_file_mtime_origin=1, source_file_mtime_timezone=1)
        self.assertEqual(
            some,
            {
                "source_file_mtime": "파일 수정(일부는 사본 기준)",
                "source_file_mtime_origin": "파일 수정 출처",
                "source_file_mtime_timezone": "파일 수정 시간대",
            },
        )

    def test_every_list_names_the_copy_in_the_heading_of_a_file_time(self) -> None:
        columns = [
            (family["id"], column["key"], column["label"])
            for family in load_catalog().payload()["families"]
            for column in (*family["core_columns"], *family["aux_columns"])
            if column["key"] == "source_file_mtime"
            or (column["key"] == "modified_at" and column.get("ts_kind") == "file-modified")
        ]
        self.assertGreater(len(columns), 10)
        self.assertEqual([column for column in columns if "사본 기준" not in column[2]], [])


if __name__ == "__main__":
    unittest.main()
