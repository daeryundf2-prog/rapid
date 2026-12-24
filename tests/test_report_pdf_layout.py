"""The exported PDF read back from its own bytes: every line fits the page and no character is lost."""

from __future__ import annotations

import io
import unittest

from PIL import Image

from rapidtriage.core.report_document import image_data_line, image_line, meta_line
from rapidtriage.core.report_pdf import render_report_pdf
from tests.report_pdf_reader import ReadPdf, Shown

SHA256 = "0123456789abcdef" * 4
KOREAN = "".join(chr(0xAC00 + index * 7) for index in range(200))
LONG_PATH = "C:\\증거\\" + "WWWWMMMM\\" * 40 + "끝.docx"
META = meta_line(title="보고서", case_number="2026-1", report_id="R-1")


def body_lines(pdf: ReadPdf) -> list[Shown]:
    """The lines between the header and the footer."""
    return [line for line in pdf.shown if 60 < line.y < 790]


class ReportPdfLayoutTests(unittest.TestCase):
    def assert_fits(self, pdf: ReadPdf) -> None:
        self.assertTrue(pdf.shown)
        for line in pdf.shown:
            width, height = pdf.media[line.page]
            self.assertGreaterEqual(line.x, 50, line)
            self.assertLessEqual(line.right, width - 50, line)
            self.assertGreater(line.y, 20, line)
            self.assertLess(line.y, height - 40, line)

    def assert_no_overlap(self, pdf: ReadPdf) -> None:
        """Cells of one table row stand beside each other."""
        by_line: dict[tuple[int, float], list[Shown]] = {}
        for line in pdf.shown:
            by_line.setdefault((line.page, line.y), []).append(line)
        for shown in by_line.values():
            shown.sort(key=lambda line: line.x)
            for left, right in zip(shown, shown[1:], strict=False):
                self.assertLessEqual(left.right, right.x, (left, right))

    def test_a_hash_a_long_korean_line_and_a_path_fit_and_survive_whole(self) -> None:
        pdf = ReadPdf(render_report_pdf(f"# 보고서\n\n- SHA256: `{SHA256}`\n\n{KOREAN}\n\n- 경로: `{LONG_PATH}`\n"))
        self.assert_fits(pdf)
        for expected in (SHA256, KOREAN, LONG_PATH):
            self.assertIn(expected, pdf.text)

    def test_the_widest_letters_do_not_leave_the_page(self) -> None:
        self.assert_fits(ReadPdf(render_report_pdf("# " + "W@M" * 60 + "\n\n" + "@" * 400 + "\n")))

    def test_table_cells_stay_in_their_column_and_the_header_repeats(self) -> None:
        rows = "".join(f"| {number} | `{LONG_PATH}` | `{SHA256}` |\n" for number in range(1, 30))
        pdf = ReadPdf(render_report_pdf(f"| 순번 | 증거물 | SHA-256 |\n|---|---|---|\n{rows}"))
        self.assert_fits(pdf)
        self.assert_no_overlap(pdf)
        self.assertGreater(len(pdf.media), 1)
        columns = sorted({line.x for line in pdf.shown if line.text in ("순번", "증거물", "SHA-256")})
        texts = ["".join(line.text for line in body_lines(pdf) if line.x == x) for x in columns]
        self.assertEqual(texts[0].count("순번"), len(pdf.media))
        self.assertEqual(texts[1].replace("증거물", "").count(LONG_PATH), 29)
        self.assertEqual(texts[2].replace("SHA-256", "").count(SHA256), 29)
        self.assertNotIn("|", pdf.text)

    def test_a_cell_taller_than_a_page_continues_on_the_next_one(self) -> None:
        note = KOREAN * 30
        pdf = ReadPdf(render_report_pdf(f"| 번호 | 비고 |\n|---|---|\n| 1 | {note} |\n"))
        self.assert_fits(pdf)
        self.assertGreater(len(pdf.media), 1)
        self.assertEqual("".join(line.text for line in body_lines(pdf) if line.text[0] in KOREAN and len(line.text) > 2), note)

    def test_every_page_names_the_case_the_report_and_the_page_of_the_total(self) -> None:
        pdf = ReadPdf(render_report_pdf(META + "\n\n# 보고서\n\n" + "본문입니다.\n\n" * 120))
        total = len(pdf.media)
        self.assertGreater(total, 2)
        for page in range(total):
            edges = [line.text for line in pdf.shown if line.page == page and line not in body_lines(pdf)]
            self.assertEqual(edges, ["보고서", "사건번호 2026-1", "보고서 번호 R-1", f"{page + 1} / {total}"])

    def test_a_heading_is_never_the_last_line_of_a_page(self) -> None:
        for filler in range(30, 50):
            table = "| 항목 | 내용 |\n|---|---|\n" + "| 종류 | 문서 |\n" * 6
            pdf = ReadPdf(render_report_pdf("본문입니다.\n\n" * filler + f"## 2. 제목\n\n### 태그\n\n설명입니다.\n\n{table}"))
            with self.subTest(filler=filler):
                place = {line.text: line.page for line in pdf.shown}
                self.assertEqual({place["2. 제목"], place["태그"], place["설명입니다."], place["종류"]}, {place["2. 제목"]})

    def test_a_picture_stays_with_the_facts_it_belongs_to(self) -> None:
        stream = io.BytesIO()
        Image.new("RGB", (400, 300), (200, 220, 240)).save(stream, "JPEG")
        table = "| 항목 | 내용 |\n|---|---|\n| 종류 | 사진 |\n| 크기 | 1바이트 |\n"
        for filler in (0, 22, 30):
            text = "본문입니다.\n\n" * filler + f"### 사진.jpg\n\n{table}\n{image_line('사진.jpg', 1)}\n\n{image_data_line(1, stream.getvalue())}\n"
            pdf = ReadPdf(render_report_pdf(text))
            with self.subTest(filler=filler):
                (picture,) = pdf.pictures
                self.assertEqual({line.page for line in pdf.shown if line.text in ("종류", "크기", "사진.jpg")}, {picture[0]})
                self.assertGreater(picture[2], 60)

    def test_an_empty_form_field_is_a_row_without_text(self) -> None:
        pdf = ReadPdf(render_report_pdf("| 항목 | 내용 |\n|---|---|\n| 의뢰인 | " + "\\_" * 24 + " |\n"))
        self.assertIn("의뢰인", pdf.text)
        self.assertNotIn("_", pdf.text)

    def test_the_bookmarks_are_the_headings(self) -> None:
        pdf = ReadPdf(render_report_pdf("# 보고서\n\n## 1. 분석 대상\n\n가\n\n## 2. 확인한 내용\n\n### 2.1 메모.txt\n\n나\n"))
        self.assertEqual(pdf.bookmarks, ["1. 분석 대상", "2. 확인한 내용", "2.1 메모.txt"])

    def test_a_character_no_bundled_font_draws_is_announced(self) -> None:
        self.assertIn("HTML 또는 DOCX", ReadPdf(render_report_pdf("- 파일명: `🙂.txt`\n")).text)
        self.assertNotIn("HTML 또는 DOCX", ReadPdf(render_report_pdf("- 파일명: `메모.txt`\n")).text)


if __name__ == "__main__":
    unittest.main()
