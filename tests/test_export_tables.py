"""The same synthetic records in each file format, with their source bytes intact."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile import collect_mobile_export
from rapidtriage.artifacts.mobile.loaders import load_rows
from tests.test_export_columns import KOREAN

MATRIX_FORMATS = ("csv", "json", "html", "xlsx")


def write_table(path, row):
    if path.suffix == ".xlsx":
        from openpyxl import Workbook

        book = Workbook()
        book.active.append(["목록"])
        book.active.append(list(row))
        book.active.append(list(row.values()))
        book.save(path)
        book.close()
    elif path.suffix == ".json":
        path.write_text(json.dumps([row], ensure_ascii=False), encoding="utf-16")
    elif path.suffix == ".html":
        labels = "".join(f"<th>{key}</th>" for key in row)
        cells = "".join(f"<td>{value}</td>" for value in row.values())
        path.write_text(f"<table><tr>{labels}</tr><tr>{cells}</tr></table>", encoding="utf-8-sig")
    else:
        path.write_text("목록\n\n" + ",".join(row) + "\n" + ",".join(row.values()), encoding="cp949")


class ExportTableTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_file_matrix(self):
        for index, (family, headings, values, field, expected) in enumerate(KOREAN):
            suffix = MATRIX_FORMATS[index % len(MATRIX_FORMATS)]
            with self.subTest(headings=headings, suffix=suffix):
                row = dict(zip(headings.split("|"), values.split("|"), strict=True))
                path = self.root / f"table.{suffix}"
                write_table(path, row)
                record, source, _ = collect_mobile_export(path)
                self.assertEqual((record.artifact_type, record.details[field]), ("mobile-" + family, expected))
                self.assertEqual(record.details["raw"], row)
                self.assertEqual(source.details["row_count"], 1)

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

    def test_several_title_rows(self):
        titles = "통화 내역 보고서,\n추출 도구,시험\n기간,2026-12-01\n\n"
        for codec in ("utf-8", "cp949", "utf-16"):
            path = self.root / "table.csv"
            path.write_bytes((titles + "이름,전화번호,통화 유형\nA,01000000000,발신\n").encode(codec))
            self.assertEqual(load_rows(path), [{"이름": "A", "전화번호": "01000000000", "통화 유형": "발신"}])

    def test_a_data_row_of_column_names_is_no_header(self):
        path = self.root / "table.csv"
        path.write_text("Key,Label\nPhone,이메일\nx,y\n", encoding="utf-8")
        self.assertEqual(load_rows(path)[0], {"Key": "Phone", "Label": "이메일"})
        path.write_text("Name,Key,Phone\nEmail,Phone,0100\n", encoding="utf-8")
        self.assertEqual(load_rows(path), [{"Name": "Email", "Key": "Phone", "Phone": "0100"}])

    def test_implicit_row_ends_and_spanning_cells(self):
        path = self.root / "sms.html"
        path.write_text(
            "<table><tr><th>Date<th>From<th>To<th>Body<th>Service</tr>"
            "<tr><td rowspan=2>2025-04-17<td>A<td>B<td>one<td rowspan=2>SMS"
            "<tr><td>B<td>A<td>two</table>"
            "<table><tr><th>From<th>Body<tr><td>C<td>three</table>"
        )
        self.assertEqual(load_rows(path), [
            {"Date": "2025-04-17", "From": "A", "To": "B", "Body": "one", "Service": "SMS"},
            {"Date": "2025-04-17", "From": "B", "To": "A", "Body": "two", "Service": "SMS"},
            {"From": "C", "Body": "three"},
        ])

    def test_loose_and_nested_tables(self):
        path = self.root / "sms.html"
        head = "<tr><th>From<th>To<th>Body</tr>"
        for page, bodies in (
            (f"<table>{head}<td>A</td><td>B</td><td>one</td></tr><tr><td>B<td>A<td>two", ["one", "two"]),
            (f"<table><tr><td><table>{head}<tr><td>A<td>B<td>one</table></td></tr></table>", ["one"]),
            (f"<table>{head}<tr><td>A<td>B<td>one<table>{head}<tr><td>B<td>A<td>two</table></table>", None),
            (f"<table>{head}<tr><td>A<td>B<td>one</tr><table>{head}<tr><td>B<td>A<td>two</table>", ["one", "two"]),
            (f"<table>{head}<tr><td>\n A \n<td>B<script>var a='x';</script><td><p>one</p><p>two</p></table>", ["one\ntwo"]),
        ):
            with self.subTest(page=page):
                path.write_text(page)
                rows = [row for row in load_rows(path) if row.get("To")]
                if bodies is None:
                    self.assertTrue(str(rows[0]["Body"]).startswith("one"))
                    self.assertEqual(rows[-1]["Body"], "two")
                else:
                    self.assertEqual([row["Body"] for row in rows], bodies)
                self.assertEqual((rows[0]["From"], rows[0]["To"]), ("A", "B"))

    def test_rows_before_a_broken_cell(self):
        import csv

        previous = csv.field_size_limit(1_000)
        self.addCleanup(csv.field_size_limit, previous)
        for head, row in (("Colour,Shape", "red,round"), ("발신자,내용", "A,one")):
            with self.subTest(head=head):
                path = self.root / "sms.csv"
                path.write_text(f"{head}\n{row}\n{'x' * 2_000}\n", encoding="utf-8")
                errors: list[str] = []
                self.assertEqual([list(r.values()) for r in load_rows(path, errors=errors)], [row.split(",")])
                self.assertIn("field larger than field limit", errors[0])

    def test_header_of_two_rows(self):
        path = self.root / "통화.html"
        path.write_text("<table><tr><th rowspan=2>이름<th colspan=2>통화<th rowspan=2>상대 번호<tr><th>유형<th>길이<tr><td>A<td>수신<td>61<td>555</table>",
                        encoding="utf-8")
        self.assertEqual(load_rows(path), [{"이름": "A", "통화 유형": "수신", "통화 길이": "61", "상대 번호": "555"}])

    def test_date_cell_joins_the_clock_beside_it(self):
        import datetime as dt

        from openpyxl import Workbook

        for header in ("날짜 시각 발신자 내용", "Date Time From Body"):
            path = self.root / "sms.xlsx"
            book = Workbook()
            book.active.append(header.split())
            for value in (dt.date(2025, 4, 17), dt.datetime(2025, 4, 17), dt.datetime(2025, 4, 17, 8)):
                book.active.append([value, dt.time(9, 30), "A", "one, two\nthree"])
            book.save(path)
            book.close()
            rows = [r.details for r in collect_mobile_export(path) if r.artifact_type == "mobile-message"]
            self.assertEqual([d["timestamp"] for d in rows], [
                "2025-04-17T09:30:00", "2025-04-17T09:30:00", "2025-04-17T08:00:00",
            ])
            self.assertEqual(rows[0]["message_text"], "one, two\nthree")
