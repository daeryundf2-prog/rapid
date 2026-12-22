"""Every character of a report line lies on the PDF page (ISO 32000-1, 9.4.4 and 9.7.4.3)."""

from __future__ import annotations

import re

import pytest

from rapidtriage.core.case_report import (
    build_pdf_document,
    markdown_to_pdf_lines,
    paginate_pdf_lines,
)
from rapidtriage.core.pdf_cid import collection_text

SHA256 = "0123456789abcdef" * 4


def _widths(pdf: bytes) -> dict[int, int]:
    """CID widths the font declares; a CID without one has the default width 1000."""
    declared: dict[int, int] = {}
    array = re.search(rb"/W \[(.*?)\]\s*(?:/|>>)", pdf)
    for first, values, last, width in re.findall(rb"(\d+) (?:\[([\d ]+)\]|(\d+) (\d+))", array[1] if array else b""):
        for offset, value in enumerate(values.split() or [width] * (int(last or first) - int(first) + 1)):
            declared[int(first) + offset] = int(value)
    return declared


def _lines(markdown: str) -> list[tuple[str, float, float]]:
    """``(text, left edge, right edge)`` of every text line, measured with the declared widths."""
    pdf = build_pdf_document(paginate_pdf_lines(markdown_to_pdf_lines(markdown)))
    widths, cids = _widths(pdf), {text: cid for cid, text in reversed(collection_text("Korea1").items())}
    lines = []
    for size, left, code in re.findall(rb"/F1 (\d+) Tf ([\d.]+) [\d.]+ Td <([0-9A-F]*)> Tj", pdf):
        text = bytes.fromhex(code.decode()).decode("utf-16-be")
        advance = sum(widths.get(cids.get(char, 0), 1000) for char in text) * int(size) / 1000
        lines.append((text, float(left), float(left) + advance))
    return lines


@pytest.mark.parametrize("prefix", ["- ", "# ", "## ", "### ", "> ", ""])
def test_long_lines_stay_on_the_page_and_lose_nothing(prefix: str) -> None:
    value = "가나다라마바사아자차" * 20 + "C:\\Users\\WWWMMM\\" + "iiii.txt" * 20

    lines = _lines(prefix + value)

    assert all(right <= 612 - 36 for _, _, right in lines)
    assert "".join(text for text, _, _ in lines).removeprefix("- ").removeprefix("> ") == value


def test_a_sha256_value_stands_on_one_line_inside_the_page() -> None:
    [(text, _, right)] = _lines(f"- SHA256: `{SHA256}`")

    assert text == f"- SHA256: {SHA256}"
    assert right <= 612 - 36


def test_characters_outside_the_basic_plane_are_encoded_as_the_font_reads_them() -> None:
    pdf = build_pdf_document(paginate_pdf_lines(markdown_to_pdf_lines("- \U0001f600.jpg")))

    # WHY: UniKS-UCS2-H reads two-byte codes only; the format's UniKS-UTF16-H reads the surrogate pair as one character.
    assert b"/Encoding /UniKS-UTF16-H" in pdf
    assert b"D83DDE00" in pdf
