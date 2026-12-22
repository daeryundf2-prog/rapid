"""PDF export of the case report markdown, written without a PDF library.

The text uses the predefined ``HYGoThic-Medium`` CID font (Adobe-Korea1), which is named and not
embedded: the viewer draws it with its own Korean font. The font dictionary therefore states every
advance width (``/W`` for ASCII, ``/DW`` for the rest). Viewers place glyphs by those widths, and
lines are wrapped with the same numbers, so no line leaves the printable area whichever font the
viewer substitutes. Wrapping never drops a character: the wrapped lines join back to the text.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass

from .report_markdown import MarkdownTable, inline_segments, markdown_blocks

PAGE_WIDTH = 595.0
PAGE_HEIGHT = 842.0
MARGIN = 56.0
PRINTABLE_WIDTH = PAGE_WIDTH - 2 * MARGIN
PAGE_TOP = PAGE_HEIGHT - MARGIN
PAGE_BOTTOM = MARGIN

BODY_SIZE = 10
TABLE_SIZE = 9
FOOTER_SIZE = 8
CELL_PADDING = 4.0
MIN_COLUMN_WIDTH = 30.0

DEFAULT_WIDTH = 1000
# WHY: PDF format widths (1/1000 em) of U+0020..U+007E, which the UniKS-UTF16-H encoding maps to CID 1..95.
ASCII_WIDTHS = (
    300, 300, 400, 620, 560, 900, 800, 250, 350, 350, 450, 700, 260, 420, 260, 420,
    560, 560, 560, 560, 560, 560, 560, 560, 560, 560, 260, 260, 700, 700, 700, 460,
    980, 680, 600, 650, 720, 530, 510, 710, 740, 290, 390, 610, 490, 930, 780, 780,
    590, 780, 630, 560, 560, 710, 650, 970, 620, 580, 600, 350, 900, 350, 700, 440,
    300, 540, 610, 490, 610, 550, 350, 610, 590, 260, 280, 530, 260, 890, 590, 610,
    610, 610, 380, 450, 370, 590, 510, 760, 510, 520, 480, 350, 280, 350, 700,
)
GLYPH_NOTE = (
    "※ 이 보고서에는 PDF 한글 글꼴에 없을 수 있는 문자가 있습니다. "
    "PDF에서 빈칸이나 네모로 보이면 같은 내용의 HTML 또는 DOCX 파일에서 확인하십시오."
)
# WHY: Adobe-Korea1 has these glyphs although the cp949 encoding lacks them.
_EXTRA_GLYPHS = frozenset("–—•«»")


@dataclass(frozen=True, slots=True)
class PdfLine:
    """One wrapped line of text; ``indent`` is its offset from the left margin."""

    text: str
    size: int
    indent: float = 0.0


@dataclass(frozen=True, slots=True)
class PdfText:
    text: str
    size: int
    x: float
    y: float


@dataclass(frozen=True, slots=True)
class PdfBox:
    """A table cell border (``shaded``: a header cell)."""

    x: float
    y: float
    width: float
    height: float
    shaded: bool = False


PdfPage = list[PdfText | PdfBox]


def render_report_pdf(markdown: str) -> bytes:
    return build_pdf_document(paginate_pdf_blocks(markdown_to_pdf_blocks(markdown)))


def text_width(text: str, size: float) -> float:
    return sum(_advance(char) for char in text) * size / 1000


def _advance(char: str) -> int:
    code = ord(char)
    return ASCII_WIDTHS[code - 0x20] if 0x20 <= code <= 0x7E else DEFAULT_WIDTH


def wrap_pdf_text(text: str, *, size: float, width: float) -> list[str]:
    """Lines no wider than ``width`` that join back to ``text``.

    A line breaks after its last space, or inside the word when that would leave more than half of
    the line empty (hashes, paths, unspaced Korean)."""
    limit = width * 1000 / size
    lines: list[str] = []
    start = 0
    used = 0
    space_end = 0
    space_used = 0
    for index, char in enumerate(text):
        advance = _advance(char)
        if used + advance > limit and index > start:
            if space_end > start and space_used >= limit / 2:
                lines.append(text[start:space_end])
                start = space_end
                used -= space_used
            if used + advance > limit and index > start:
                lines.append(text[start:index])
                start = index
                used = 0
            space_end = start
        used += advance
        if char == " ":
            space_end = index + 1
            space_used = used
    lines.append(text[start:])
    return lines


def markdown_to_pdf_blocks(markdown: str) -> list[PdfLine | MarkdownTable]:
    """The report as wrapped lines and tables, in document order."""
    blocks: list[PdfLine | MarkdownTable] = []
    for block in markdown_blocks(markdown):
        if isinstance(block, MarkdownTable):
            blocks.append(MarkdownTable(_plain(block.header), tuple(_plain(row) for row in block.rows)))
            continue
        line = block.strip()
        size = BODY_SIZE
        prefix = ""
        indent = 0.0
        for marker, heading_size in (("# ", 18), ("## ", 14), ("### ", 12)):
            if line.startswith(marker):
                size = heading_size
                line = line[len(marker) :].strip()
                break
        else:
            if line.startswith(("- ", "> ")):
                prefix = line[:2]
                line = line[2:].strip()
                indent = min(len(block) - len(block.lstrip(" ")), 8) * 5.0
        text = prefix + "".join(part for _kind, part in inline_segments(line)).strip()
        hang = text_width(prefix, size)
        for index, wrapped in enumerate(wrap_pdf_text(text, size=size, width=PRINTABLE_WIDTH - indent - hang)):
            blocks.append(PdfLine(wrapped, size, indent + (hang if index else 0.0)))
    if any(isinstance(block, PdfLine) and not _drawable(block.text) for block in blocks) or any(
        not _drawable(cell)
        for block in blocks
        if isinstance(block, MarkdownTable)
        for row in (block.header, *block.rows)
        for cell in row
    ):
        blocks.append(PdfLine("", BODY_SIZE))
        blocks.extend(
            PdfLine(wrapped, BODY_SIZE) for wrapped in wrap_pdf_text(GLYPH_NOTE, size=BODY_SIZE, width=PRINTABLE_WIDTH)
        )
    return blocks


def _plain(row: Iterable[str]) -> tuple[str, ...]:
    return tuple("".join(part for _kind, part in inline_segments(cell)).strip() for cell in row)


def _drawable(text: str) -> bool:
    if text.isascii():
        return True
    try:
        "".join(char for char in text if char not in _EXTRA_GLYPHS).encode("cp949")
    except UnicodeEncodeError:
        return False
    return True


def paginate_pdf_blocks(blocks: Iterable[PdfLine | MarkdownTable]) -> list[PdfPage]:
    pages: list[PdfPage] = [[]]
    y = PAGE_TOP
    for block in blocks:
        if isinstance(block, MarkdownTable):
            y = _place_table(pages, block, y)
            continue
        if not block.text:
            y -= 8.0
            continue
        height = max(14.0, block.size * 1.55)
        if y - height < PAGE_BOTTOM:
            pages.append([])
            y = PAGE_TOP
        y -= height
        pages[-1].append(PdfText(block.text, block.size, MARGIN + block.indent, y + height * 0.25))
    for number, page in enumerate(pages, start=1):
        label = f"{number} / {len(pages)}"
        page.append(
            PdfText(label, FOOTER_SIZE, (PAGE_WIDTH - text_width(label, FOOTER_SIZE)) / 2, PAGE_BOTTOM - 24)
        )
    return pages


def _place_table(pages: list[PdfPage], table: MarkdownTable, y: float) -> float:
    """Draw ``table`` from ``y`` down, repeating its header on every page; returns the new ``y``."""
    if len(table.header) * MIN_COLUMN_WIDTH > PRINTABLE_WIDTH:
        return _place_wide_table(pages, table, y)
    widths = _column_widths(table)
    leading = TABLE_SIZE * 1.4
    header = _wrap_row(table.header, widths)
    header_height = _row_height(header, leading)
    page_height = PAGE_TOP - PAGE_BOTTOM
    repeat_header = header_height < page_height / 3

    def new_page() -> float:
        pages.append([])
        top = PAGE_TOP
        if repeat_header:
            top = _draw_row(pages[-1], header, widths, top, leading, shaded=True)
        return top

    if y < PAGE_TOP and y - PAGE_BOTTOM < header_height + 3 * leading:
        y = _blank_page(pages)
    page_top = PAGE_TOP - (header_height if repeat_header else 0.0)
    for index, row in enumerate((table.header, *table.rows)):
        lines = _wrap_row(row, widths)
        height = _row_height(lines, leading)
        while True:
            if height <= y - PAGE_BOTTOM:
                y = _draw_row(pages[-1], lines, widths, y, leading, shaded=index == 0)
                break
            # WHY: a row taller than a page (a long evidence path or note) continues on the next page, never cut.
            if height <= page_top - PAGE_BOTTOM or y - PAGE_BOTTOM < 4 * leading:
                y = new_page() if index else _blank_page(pages)
                continue
            fitting = int((y - PAGE_BOTTOM - 2 * CELL_PADDING) // leading)
            _draw_row(pages[-1], [cell[:fitting] for cell in lines], widths, y, leading, shaded=index == 0)
            lines = [cell[fitting:] for cell in lines]
            height = _row_height(lines, leading)
            y = new_page() if index else _blank_page(pages)
    return y - 6.0


def _blank_page(pages: list[PdfPage]) -> float:
    pages.append([])
    return PAGE_TOP


def _place_wide_table(pages: list[PdfPage], table: MarkdownTable, y: float) -> float:
    """More columns than the page can hold: one text line per row, cells separated by a bar."""
    for row in (table.header, *table.rows):
        for text in wrap_pdf_text(" | ".join(row), size=TABLE_SIZE, width=PRINTABLE_WIDTH):
            if y - 14.0 < PAGE_BOTTOM:
                y = _blank_page(pages)
            y -= 14.0
            pages[-1].append(PdfText(text, TABLE_SIZE, MARGIN, y + 4.0))
    return y - 6.0


def _column_widths(table: MarkdownTable) -> list[float]:
    """Columns that fit their content keep it; the others share what is left."""
    natural = [
        max(max(text_width(row[column], TABLE_SIZE) for row in (table.header, *table.rows)) + 2 * CELL_PADDING + 1, MIN_COLUMN_WIDTH)
        for column in range(len(table.header))
    ]
    widths = list(natural)
    pending = set(range(len(natural)))
    remaining = PRINTABLE_WIDTH
    while pending:
        share = remaining / len(pending)
        fitting = {column for column in pending if natural[column] <= share}
        if not fitting:
            for column in pending:
                widths[column] = share
            break
        remaining -= sum(natural[column] for column in fitting)
        pending -= fitting
    return widths


def _wrap_row(row: Sequence[str], widths: Sequence[float]) -> list[list[str]]:
    return [
        wrap_pdf_text(cell, size=TABLE_SIZE, width=width - 2 * CELL_PADDING)
        for cell, width in zip(row, widths, strict=True)
    ]


def _row_height(cells: Sequence[Sequence[str]], leading: float) -> float:
    return max(1, *(len(cell) for cell in cells)) * leading + 2 * CELL_PADDING


def _draw_row(
    page: PdfPage, cells: Sequence[Sequence[str]], widths: Sequence[float], y: float, leading: float, *, shaded: bool
) -> float:
    height = _row_height(cells, leading)
    x = MARGIN
    for cell, width in zip(cells, widths, strict=True):
        page.append(PdfBox(x, y - height, width, height, shaded))
        for index, text in enumerate(cell):
            if text:
                page.append(PdfText(text, TABLE_SIZE, x + CELL_PADDING, y - CELL_PADDING - (index + 0.78) * leading))
        x += width
    return y - height


def build_pdf_document(pages: Sequence[PdfPage]) -> bytes:
    widths = " ".join(str(width) for width in ASCII_WIDTHS)
    objects: list[bytes] = [
        b"",
        b"",
        b"<< /Type /Font /Subtype /Type0 /BaseFont /HYGoThic-Medium /Encoding /UniKS-UTF16-H /DescendantFonts [4 0 R] >>",
        (
            "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HYGoThic-Medium "
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 2 >> "
            f"/FontDescriptor 5 0 R /DW {DEFAULT_WIDTH} /W [1 [{widths}]] >>"
        ).encode("ascii"),
        b"<< /Type /FontDescriptor /FontName /HYGoThic-Medium /Flags 4 /FontBBox [-1000 -1000 1000 1000] /ItalicAngle 0 /Ascent 880 /Descent -120 /CapHeight 700 /StemV 80 >>",
    ]
    page_ids: list[int] = []
    for page in pages:
        content = "\n".join(_page_commands(page)).encode("ascii")
        content_id = len(objects) + 1
        objects.append(b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream")
        page_ids.append(len(objects) + 1)
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH:g} {PAGE_HEIGHT:g}] "
                f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            ).encode("ascii")
        )
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
    return _serialize(objects)


def _page_commands(page: PdfPage) -> Iterator[str]:
    yield "0.5 w"
    for item in page:
        if isinstance(item, PdfBox):
            box = f"{item.x:.2f} {item.y:.2f} {item.width:.2f} {item.height:.2f} re"
            yield f"0.92 g {box} B 0 g" if item.shaded else f"{box} S"
        else:
            encoded = item.text.encode("utf-16-be", errors="replace").hex().upper()
            yield f"BT /F1 {item.size} Tf {item.x:.2f} {item.y:.2f} Td <{encoded}> Tj ET"


def _serialize(objects: Sequence[bytes]) -> bytes:
    output = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for object_id, payload in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{object_id} 0 obj\n".encode("ascii"))
        output.extend(payload)
        output.extend(b"\nendobj\n")
    xref_start = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_start}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(output)
