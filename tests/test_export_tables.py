"""The same synthetic records in each file format, with their source bytes intact."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile import collect_mobile_export
from rapidtriage.artifacts.mobile.loaders import load_rows


class ExportTableTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_text_files(self):
        row = {"보낸 사람": "A", "보낸 시각": "2026. 12. 29. 오후 1:20", "내용": "T", "추가 (확인)": "?"}
        headings = "".join(f"<th>{key}</th>" for key in row)
        cells = "".join(f"<td>{val}</td>" for val in row.values())
        files = {
            "csv": "\n내보내기,,,\n\n" + ",".join(row) + "\n" + ",".join(row.values()),
            "json": json.dumps(row, ensure_ascii=False),
            "html": f'<table><tr><td colspan="4">목록</td></tr><tr>{headings}</tr><tr>{cells}</tr></table>',
        }
        for suffix, text in files.items():
            for codec in ("utf-8", "utf-8-sig", "cp949", "utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(suffix=suffix, codec=codec):
                    path = self.root / f"table.{suffix}"
                    path.write_bytes(text.encode(codec))
                    record = next(iter(collect_mobile_export(path)))
                    self.assertEqual(record.artifact_type, "mobile-message")
                    self.assertEqual(record.details["timestamp"], "2026-12-29T13:20:00")
                    self.assertEqual(record.details["raw"], row)
                    self.assertEqual(record.details["source_hashes"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())

    def test_without_mark_and_non_ascii_first_cell(self):
        for codec in ("utf-16-le", "utf-16-be"):
            path = self.root / "test.csv"
            path.write_bytes("이름,전화번호\nA,01000000000".encode(codec))
            self.assertEqual(load_rows(path), [{"이름": "A", "전화번호": "01000000000"}])

    def test_html_tables(self):
        path = self.root / "table.htm"
        path.write_text("<table><tr><th>이름</th><th>전화번호</th></tr><tr><td>A</td><td>X</td></tr></table>"
                        "<table><tr><td>보낸 사람</td><td>내용</td></tr><tr><td>B</td><td>&amp;<br>C</td></tr></table>")
        self.assertEqual(load_rows(path), [{"이름": "A", "전화번호": "X"}, {"보낸 사람": "B", "내용": "&\nC"}])

    def test_worksheets(self):
        from openpyxl import Workbook

        path = self.root / "table.xlsx"
        book = Workbook()
        sheet = book.active
        sheet.append(["통화 내역"])
        sheet.append([])
        sheet.append(["전화번호", "통화 시간(초)", "수/발신"])
        sheet.append(["01000000000", 200, "거절"])
        sheet = book.create_sheet()
        sheet.append(["파일명", "크기", "기타 (표기)"])
        sheet.append(["a.txt", 0, "T"])
        book.save(path)
        book.close()
        call, file, source, _ = collect_mobile_export(path)
        self.assertEqual((call.details["duration_seconds"], call.details["call_type"]), ("200", "rejected"))
        self.assertEqual(file.details["raw"], {"파일명": "a.txt", "크기": "0", "기타 (표기)": "T"})
        self.assertEqual(source.details["source_hashes"]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(source.details["source_format"], "xlsx")
        path.write_bytes(b"broken")
        self.assertEqual(next(iter(collect_mobile_export(path))).artifact_type, "collection-error")
