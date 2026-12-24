"""Every character of a report line lies on the PDF page (ISO 32000-1, 9.4.4 and 9.7.4.3)."""

from __future__ import annotations

import pytest

from rapidtriage.core.report_document import meta_line
from rapidtriage.core.report_pdf import MARGIN, PAGE_WIDTH, render_report_pdf
from tests.report_pdf_reader import ReadPdf, Shown

SHA256 = "0123456789abcdef" * 4
META = meta_line(title="보고서", case_number="", report_id="")


def _lines(markdown: str) -> list[Shown]:
    """The lines of the page body, measured with the widths the fonts declare."""
    return [line for line in ReadPdf(render_report_pdf(f"{META}\n\n{markdown}")).shown if 60 < line.y < 790]


@pytest.mark.parametrize("prefix", ["- ", "# ", "## ", "### ", "> ", ""])
def test_long_lines_stay_on_the_page_and_lose_nothing(prefix: str) -> None:
    value = "가나다라마바사아자차" * 20 + "C:\\Users\\WWWMMM\\" + "iiii.txt" * 20

    lines = _lines(prefix + value)

    assert all(line.right <= PAGE_WIDTH - MARGIN for line in lines)
    assert "".join(line.text for line in lines).removeprefix("•") == value


def test_a_sha256_value_stands_on_one_line_inside_the_page() -> None:
    _mark, line = _lines(f"- SHA256: `{SHA256}`")

    assert line.text == f"SHA256: {SHA256}"
    assert line.right <= PAGE_WIDTH - MARGIN


def test_characters_outside_the_basic_plane_are_encoded_as_the_font_reads_them() -> None:
    pdf = render_report_pdf("- \U0001f600.jpg")

    # WHY: UniKS-UCS2-H reads two-byte codes only; the format's UniKS-UTF16-H reads the surrogate pair as one character.
    assert b"/Encoding /UniKS-UTF16-H" in pdf
    assert "\U0001f600.jpg" in ReadPdf(pdf).text
