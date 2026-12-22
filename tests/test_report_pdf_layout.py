"""The exported PDF read back from its own bytes: every line fits the page and no character is lost."""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass

from rapidtriage.core.report_pdf import render_report_pdf

SHA256 = "0123456789abcdef" * 4
KOREAN = "".join(chr(0xAC00 + index * 7) for index in range(200))
LONG_PATH = "C:\\증거\\" + "WWWWMMMM\\" * 40 + "끝.docx"


@dataclass(frozen=True)
class Shown:
    page: int
    text: str
    x: float
    y: float
    right: float


class ParsedPdf:
    """The text and boxes of a report PDF, measured with the widths its font dictionary states."""

    def __init__(self, data: bytes) -> None:
        objects = {int(number): body for number, body in re.findall(rb"(?s)\n(\d+) 0 obj\n(.*?)\nendobj", data)}
        for number, body in objects.items():
            offset = data.index(b"\n%d 0 obj\n" % number) + 1
            assert b"%010d 00000 n" % offset in data, number
            assert body
        (font,) = [body for body in objects.values() if b"/CIDFontType0" in body]
        self.default = int(re.search(rb"/DW (\d+)", font)[1])
        first, widths = re.search(rb"/W \[(\d+) \[([\d ]+)\]\]", font).groups()
        self.widths = {int(first) + index: int(width) for index, width in enumerate(widths.split())}
        self.shown: list[Shown] = []
        self.boxes: list[tuple[int, float, float, float, float]] = []
        self.media: list[tuple[float, float]] = []
        for body in objects.values():
            media = re.search(rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]", body)
            if not media:
                continue
            page = len(self.media)
            self.media.append((float(media[1]), float(media[2])))
            content = objects[int(re.search(rb"/Contents (\d+) 0 R", body)[1])]
            for size, x, y, encoded in re.findall(rb"/F1 (\d+) Tf ([\d.-]+) ([\d.-]+) Td <([0-9A-F]*)> Tj", content):
                raw = bytes.fromhex(encoded.decode("ascii"))
                text = raw.decode("utf-16-be")
                width = sum(self.advance(raw[index : index + 2]) for index in range(0, len(raw), 2)) * int(size) / 1000
                self.shown.append(Shown(page, text, float(x), float(y), float(x) + width))
            for box in re.findall(rb"([\d.]+) ([\d.]+) ([\d.]+) ([\d.]+) re", content):
                self.boxes.append((page, *(float(value) for value in box)))

    def advance(self, code: bytes) -> int:
        """UniKS-UTF16-H maps U+0020..U+007E to CID 1..95."""
        value = int.from_bytes(code, "big")
        return self.widths.get(value - 0x1F, self.default) if 0x20 <= value <= 0x7E else self.default


class ReportPdfLayoutTests(unittest.TestCase):
    def assert_fits(self, pdf: ParsedPdf) -> None:
        self.assertTrue(pdf.shown)
        for line in pdf.shown:
            width, height = pdf.media[line.page]
            self.assertGreaterEqual(line.x, 50, line)
            self.assertLessEqual(line.right, width - 50, line)
            self.assertGreater(line.y, 20, line)
            self.assertLess(line.y, height - 40, line)

    def test_a_hash_a_long_korean_line_and_a_path_fit_and_survive_whole(self) -> None:
        pdf = ParsedPdf(render_report_pdf(f"# 보고서\n\n- SHA256: `{SHA256}`\n\n{KOREAN}\n\n- 경로: `{LONG_PATH}`\n"))
        self.assert_fits(pdf)
        joined = "".join(line.text for line in pdf.shown)
        for expected in (SHA256, KOREAN, LONG_PATH):
            self.assertIn(expected, joined)

    def test_the_widest_letters_do_not_leave_the_page(self) -> None:
        self.assert_fits(ParsedPdf(render_report_pdf("# " + "W@M" * 60 + "\n\n" + "@" * 400 + "\n")))

    def test_table_cells_stay_in_their_box_and_no_pipe_is_printed(self) -> None:
        rows = "".join(f"| {number} | `{LONG_PATH}` | `{SHA256}` |\n" for number in range(1, 30))
        pdf = ParsedPdf(render_report_pdf(f"| 순번 | 증거물 | SHA-256 |\n|---|---|---|\n{rows}"))
        self.assert_fits(pdf)
        self.assertGreater(len(pdf.media), 1)
        cells: dict[tuple[int, float, float, float, float], str] = {box: "" for box in pdf.boxes}
        for line in pdf.shown:
            inside = [
                box for box in pdf.boxes
                if box[0] == line.page and box[1] < line.x and line.right <= box[1] + box[3] and box[2] < line.y < box[2] + box[4]
            ]
            if "/" not in line.text:
                self.assertEqual(len(inside), 1, line)
                cells[inside[0]] += line.text
        texts = list(cells.values())
        self.assertEqual(texts.count(SHA256), 29)
        self.assertEqual("".join(texts).count(LONG_PATH), 29)
        self.assertEqual(texts.count("SHA-256"), len(pdf.media))
        self.assertNotIn("|", "".join(texts))

    def test_a_cell_taller_than_a_page_continues_on_the_next_one(self) -> None:
        note = KOREAN * 30
        pdf = ParsedPdf(render_report_pdf(f"| 항목 | 비고 |\n|---|---|\n| 1 | {note} |\n"))
        self.assert_fits(pdf)
        self.assertGreater(len(pdf.media), 1)
        self.assertEqual("".join(line.text for line in pdf.shown if line.text[0] in KOREAN and len(line.text) > 2), note)

    def test_a_character_the_pdf_font_may_lack_is_announced(self) -> None:
        self.assertIn("HTML 또는 DOCX", "".join(line.text for line in ParsedPdf(render_report_pdf("- 파일명: `🙂.txt`\n")).shown))
        self.assertNotIn("HTML 또는 DOCX", "".join(line.text for line in ParsedPdf(render_report_pdf("- 파일명: `메모.txt`\n")).shown))


if __name__ == "__main__":
    unittest.main()
