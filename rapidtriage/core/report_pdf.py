"""PDF export of a report, written without a PDF library.

Two weights of the bundled Korean font are embedded, so the page looks the same on every computer and on
paper. A character the font does not draw (Hanja, Japanese kanji) is set in the predefined
``HYGoThic-Medium`` CID font (Adobe-Korea1), which is named and not embedded: the viewer draws it with its
own font. Lines are wrapped with the widths the font dictionaries state, so no line leaves the printable
area, and wrapping never drops a character: the wrapped lines join back to the text.
"""

from __future__ import annotations

import re
import unicodedata
import zlib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import NamedTuple

from .report_document import (
    BLANK_TEXT,
    Block,
    Bullet,
    Heading,
    Image,
    Paragraph,
    ReportDocument,
    Table,
    fitted_widths,
    plain_text,
    read_report,
)
from .report_pdf_font import PdfFont, pdf_font

PAGE_WIDTH = 595.0
PAGE_HEIGHT = 842.0
MARGIN = 54.0
PRINTABLE_WIDTH = PAGE_WIDTH - 2 * MARGIN
PAGE_TOP = PAGE_HEIGHT - 72.0
PAGE_BOTTOM = 62.0
PAGE_SPACE = PAGE_TOP - PAGE_BOTTOM

BODY_SIZE = 10.0
TABLE_SIZE = 9.0
EDGE_SIZE = 8.0
LEADING = 1.6
CELL_PADDING_X = 6.0
CELL_PADDING_Y = 4.0
MIN_COLUMN_WIDTH = 34.0
LABEL_WIDTH = 96.0
BLANK_HEIGHT = 24.0
IMAGE_WIDTH = 210.0
IMAGE_HEIGHT = 150.0
CAPTION_HEIGHT = 24.0


class HeadingShape(NamedTuple):
    size: float
    above: float
    below: float


HEADINGS = {
    1: HeadingShape(20.0, 0.0, 12.0),
    2: HeadingShape(14.0, 26.0, 10.0),
    3: HeadingShape(11.5, 16.0, 6.0),
    4: HeadingShape(11.0, 14.0, 5.0),
}


INK = (0.10, 0.12, 0.14)
GREY = (0.42, 0.45, 0.49)
RULE = (0.835, 0.855, 0.87)
RULE_DARK = (0.60, 0.64, 0.68)
HEADER_FILL = (0.933, 0.945, 0.953)

FALLBACK_WIDTH = 1000

Color = tuple[float, float, float]


@dataclass(frozen=True, slots=True)
class PdfText:
    text: str
    size: float
    x: float
    y: float
    bold: bool = False
    color: Color = INK

    @property
    def width(self) -> float:
        return text_width(self.text, self.size, bold=self.bold)


@dataclass(frozen=True, slots=True)
class PdfBox:
    """A filled rectangle; a rule is a box less than two points high."""

    x: float
    y: float
    width: float
    height: float
    color: Color


@dataclass(frozen=True, slots=True)
class PdfPicture:
    x: float
    y: float
    width: float
    height: float
    image: Image


@dataclass(slots=True)
class PdfPage:
    items: list[PdfText | PdfBox | PdfPicture] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Bookmark:
    title: str
    level: int
    page: int
    y: float


def render_report_pdf(markdown: str) -> bytes:
    report = read_report(_with_named_characters(markdown))
    layout = lay_out(report)
    return _write_pdf(report, layout.pages, layout.bookmarks)


def lay_out(report: ReportDocument) -> _Layout:
    """The report placed on A4 pages, header and footer included."""
    layout = _Layout()
    blocks = [*report.blocks]
    for index, block in enumerate(blocks):
        layout.place(block, blocks[index + 1 : index + 4])
    layout.finish(report)
    return layout


def text_width(text: str, size: float, *, bold: bool = False) -> float:
    return sum(_advance(char, bold) for char in text) * size / 1000


def _font(bold: bool) -> PdfFont:
    return pdf_font("semibold" if bold else "regular")


@lru_cache(maxsize=1 << 15)
def _advance(char: str, bold: bool) -> float:
    font = _font(bold)
    glyph = font.glyph(char)
    # WHY: a character outside the BMP is two codes in the UTF-16 encoding, so the fallback font advances twice.
    return font.advance(glyph) if glyph else FALLBACK_WIDTH * (2 if ord(char) > 0xFFFF else 1)


def wrap_pdf_text(text: str, *, size: float, width: float, bold: bool = False) -> list[str]:
    """Lines no wider than ``width`` that join back to ``text`` (line breaks apart).

    A line breaks after its last space or path separator or before its last opening bracket, or inside
    the word when that would leave more than half of the line empty (hashes, unspaced Korean)."""
    limit = width * 1000 / size
    return [line for part in text.split("\n") for line in _wrap_line(part, bold, limit)]


def _wrap_line(text: str, bold: bool, limit: float) -> list[str]:
    lines: list[str] = []
    start = 0
    used = 0.0
    space_end = 0
    space_used = 0.0
    for index, char in enumerate(text):
        wide = _advance(char, bold)
        if used + wide > limit and index > start:
            if space_end > start and space_used >= limit / 2:
                lines.append(text[start:space_end])
                start = space_end
                used -= space_used
            if used + wide > limit and index > start:
                lines.append(text[start:index])
                start = index
                used = 0.0
            space_end = start
        if char == "(":
            space_end = index
            space_used = used
        used += wide
        if char in " \\/":
            space_end = index + 1
            space_used = used
    lines.append(text[start:])
    return lines


@dataclass(frozen=True, slots=True)
class _Row:
    """Wrapped cells of one table row."""

    cells: list[list[str]]
    blank: bool = False

    @property
    def lines(self) -> int:
        return max(1, *(len(cell) for cell in self.cells))

    @property
    def height(self) -> float:
        return max(self.lines * TABLE_SIZE * LEADING + 2 * CELL_PADDING_Y, BLANK_HEIGHT if self.blank else 0.0)


class _Layout:
    def __init__(self) -> None:
        self.pages = [PdfPage()]
        self.bookmarks: list[Bookmark] = []
        self.y = PAGE_TOP

    def new_page(self) -> None:
        self.pages.append(PdfPage())
        self.y = PAGE_TOP

    def _need(self, height: float) -> None:
        if self.y - height < PAGE_BOTTOM and self.y < PAGE_TOP:
            self.new_page()

    def _add(self, item: PdfText | PdfBox | PdfPicture) -> None:
        self.pages[-1].items.append(item)

    def place(self, block: Block, following: Sequence[Block]) -> None:
        if isinstance(block, Heading):
            self._place_heading(block, following)
        elif isinstance(block, Table):
            self._place_table(block, _picture_height(following))
        elif isinstance(block, Image):
            self._place_image(block)
        elif isinstance(block, Bullet):
            indent = 12.0 + block.depth * 12.0
            self._place_lines(plain_text(block.text), BODY_SIZE, indent=indent, mark="•" if not block.depth else "-")
            if not following or not isinstance(following[0], Bullet):
                self.y -= 5.0
        else:
            if following and isinstance(following[0], Table):
                self._need(_opening_height([block, *following]))
            text = block.text if block.kind == "code" else plain_text(block.text)
            self._place_lines(text, BODY_SIZE, color=GREY if block.kind == "hint" else INK, after=5.0)

    def _place_lines(
        self, text: str, size: float, *, indent: float = 0.0, mark: str = "", color: Color = INK, bold: bool = False, after: float = 2.0
    ) -> None:
        leading = size * LEADING
        for number, line in enumerate(wrap_pdf_text(text, size=size, width=PRINTABLE_WIDTH - indent, bold=bold)):
            self._need(leading)
            self.y -= leading
            baseline = self.y + leading * 0.3
            if mark and not number:
                self._add(PdfText(mark, size, MARGIN + indent - 10.0, baseline, color=GREY))
            self._add(PdfText(line, size, MARGIN + indent, baseline, bold, color))
        self.y -= after

    def _place_heading(self, block: Heading, following: Sequence[Block]) -> None:
        size, above, below = HEADINGS[block.level]
        # WHY: a heading alone at the foot of a page separates a finding from its evidence.
        self._need(self._heading_height(block) + _opening_height(following))
        if self.y < PAGE_TOP:
            self.y -= above
        text = plain_text(block.text)
        if block.level > 1:
            self.bookmarks.append(Bookmark(text, min(block.level, 3), len(self.pages) - 1, self.y))
        self._place_lines(text, size, bold=True, after=0.0)
        if block.level == 2:
            self.y -= 4.0
            self._add(PdfBox(MARGIN, self.y, PRINTABLE_WIDTH, 1.2, INK))
        self.y -= below

    @staticmethod
    def _heading_height(block: Heading) -> float:
        size, above, below = HEADINGS[block.level]
        lines = wrap_pdf_text(plain_text(block.text), size=size, width=PRINTABLE_WIDTH, bold=True)
        return above + len(lines) * size * LEADING + below + (4.0 if block.level == 2 else 0.0)

    def _place_image(self, image: Image) -> None:
        scale = min(IMAGE_WIDTH / image.width, IMAGE_HEIGHT / image.height)
        width, height = image.width * scale, image.height * scale
        self._need(height + CAPTION_HEIGHT)
        self.y -= height
        self._add(PdfPicture(MARGIN, self.y, width, height, image))
        self._place_lines(image.alt, 8.5, color=GREY, after=8.0)

    def _place_table(self, table: Table, picture: float) -> None:
        widths = _column_widths(table)
        rows = _wrapped_rows(table, widths)
        header = None if table.is_facts else _Row([_wrap_cell(cell, width, bold=True) for cell, width in zip(table.header, widths, strict=True)])
        opening = (header.height if header else 0.0) + sum(row.height for row in rows[:2])
        whole = sum(row.height for row in rows) + 10.0 + picture
        self._need(whole if picture and whole <= PAGE_SPACE else min(opening, PAGE_SPACE))
        self._start_table(header, widths, bold_label=table.is_facts)
        for number, row in enumerate(rows):
            if number and number == len(rows) - 2 and row.height + rows[-1].height > self.y - PAGE_BOTTOM:
                self.new_page()
                self._start_table(header, widths, bold_label=table.is_facts)
            self._place_row(row, header, widths, bold_label=table.is_facts)
        self.y -= 10.0

    def _start_table(self, header: _Row | None, widths: Sequence[float], *, bold_label: bool) -> None:
        self._add(PdfBox(MARGIN, self.y, sum(widths), 0.7, RULE_DARK))
        if header is not None:
            self._draw_row(header.cells, header.height, widths, header=True, bold_label=bold_label)

    def _place_row(self, row: _Row, header: _Row | None, widths: Sequence[float], *, bold_label: bool) -> None:
        cells = row.cells
        height = row.height
        page_space = PAGE_SPACE - (header.height if header else 0.0)
        leading = TABLE_SIZE * LEADING
        while height > self.y - PAGE_BOTTOM:
            # WHY: a row taller than a page (a long evidence path or note) continues on the next page, never cut.
            fitting = int((self.y - PAGE_BOTTOM - 2 * CELL_PADDING_Y) // leading)
            if height > page_space and fitting >= 3:
                self._draw_row([cell[:fitting] for cell in cells], fitting * leading + 2 * CELL_PADDING_Y, widths, bold_label=bold_label)
                cells = [cell[fitting:] for cell in cells]
                height = _Row(cells).height
            self.new_page()
            self._start_table(header, widths, bold_label=bold_label)
        self._draw_row(cells, height, widths, bold_label=bold_label)

    def _draw_row(
        self, cells: Sequence[Sequence[str]], height: float, widths: Sequence[float], *, header: bool = False, bold_label: bool
    ) -> None:
        leading = TABLE_SIZE * LEADING
        if header:
            self._add(PdfBox(MARGIN, self.y - height, sum(widths), height, HEADER_FILL))
        x = MARGIN
        for column, (cell, width) in enumerate(zip(cells, widths, strict=True)):
            label = bold_label and not column
            for number, line in enumerate(cell):
                if line:
                    baseline = self.y - CELL_PADDING_Y - (number + 0.7) * leading
                    self._add(PdfText(line, TABLE_SIZE, x + CELL_PADDING_X, baseline, header or label, GREY if label else INK))
            x += width
        self.y -= height
        self._add(PdfBox(MARGIN, self.y, sum(widths), 0.5, RULE_DARK if header else RULE))

    def finish(self, report: ReportDocument) -> None:
        total = len(self.pages)
        case = f"사건번호 {report.case_number}" if report.case_number else ""
        number = f"보고서 번호 {report.report_id}" if report.report_id else ""
        top, bottom = PAGE_HEIGHT - 44.0, PAGE_BOTTOM - 26.0
        for index, page in enumerate(self.pages, start=1):
            page.items.append(PdfBox(MARGIN, top - 7.0, PRINTABLE_WIDTH, 0.5, RULE))
            for left, right, y in ((report.title, case, top), (number, f"{index} / {total}", bottom)):
                right = _shortened(right, PRINTABLE_WIDTH * 0.45)
                space = PRINTABLE_WIDTH - text_width(right, EDGE_SIZE) - 16.0
                if left:
                    page.items.append(PdfText(_shortened(left, space), EDGE_SIZE, MARGIN, y, color=GREY))
                if right:
                    page.items.append(PdfText(right, EDGE_SIZE, PAGE_WIDTH - MARGIN - text_width(right, EDGE_SIZE), y, color=GREY))


def _shortened(text: str, width: float) -> str:
    """``text`` on one line of ``width``; the whole title and case number are on the first page."""
    line = text.replace("\n", " ")
    if text_width(line, EDGE_SIZE) <= width:
        return line
    return _wrap_line(line, False, (width - 10.0) * 1000 / EDGE_SIZE)[0].rstrip() + "…"


def _opening_height(blocks: Sequence[Block]) -> float:
    """What must stay on the page of a heading: the headings below it and the start of the first content."""
    height = 0.0
    for index, block in enumerate(blocks):
        if isinstance(block, Heading):
            height += _Layout._heading_height(block)
            continue
        if isinstance(block, Table):
            picture = _picture_height(blocks[index + 1 :])
            shown = block if picture else Table(block.header, block.rows[:8])
            whole = sum(row.height for row in _wrapped_rows(shown, _column_widths(block))) + 24.0 + picture
            return height + (whole if picture and whole <= PAGE_SPACE * 0.9 else min(whole, PAGE_SPACE * (0.4 if block.is_facts else 0.2)))
        if isinstance(block, Image):
            return height + IMAGE_HEIGHT
        if not isinstance(block, Paragraph) or not isinstance(blocks[index + 1] if index + 1 < len(blocks) else None, Table):
            return height + 2 * BODY_SIZE * LEADING
        height += len(wrap_pdf_text(plain_text(block.text), size=BODY_SIZE, width=PRINTABLE_WIDTH)) * BODY_SIZE * LEADING + 5.0
    return height


def _picture_height(blocks: Sequence[Block]) -> float:
    """Height of the picture that belongs to the table before ``blocks``; 0 without one."""
    if not blocks or not isinstance(blocks[0], Image):
        return 0.0
    image = blocks[0]
    return image.height * min(IMAGE_WIDTH / image.width, IMAGE_HEIGHT / image.height) + CAPTION_HEIGHT


def _column_widths(table: Table) -> list[float]:
    if table.is_facts:
        return [LABEL_WIDTH, PRINTABLE_WIDTH - LABEL_WIDTH]
    natural = [
        max(max(_cell_width(cell, bold=not number) for number, cell in enumerate(column)) + 2 * CELL_PADDING_X + 1, MIN_COLUMN_WIDTH)
        for column in zip(table.header, *table.rows, strict=True)
    ]
    return fitted_widths(natural, PRINTABLE_WIDTH)


def _cell_width(cell: str, *, bold: bool) -> float:
    return max(text_width(line, TABLE_SIZE, bold=bold) for line in plain_text(cell).split("\n"))


def _wrapped_rows(table: Table, widths: Sequence[float]) -> list[_Row]:
    rows = []
    for row in table.rows:
        blank = any(plain_text(cell) == BLANK_TEXT for cell in row)
        cells = [
            [""] if plain_text(cell) == BLANK_TEXT else _wrap_cell(cell, width, bold=table.is_facts and not column)
            for column, (cell, width) in enumerate(zip(row, widths, strict=True))
        ]
        rows.append(_Row(cells, blank))
    return rows


def _wrap_cell(cell: str, width: float, *, bold: bool = False) -> list[str]:
    return wrap_pdf_text(plain_text(cell), size=TABLE_SIZE, width=width - 2 * CELL_PADDING_X, bold=bold)


_LETTERS_OF_HANGUL = re.compile(r"[\u1100-\u11ff]+")


def _with_named_characters(text: str) -> str:
    """``text`` with ``[U+1F4F7]`` for each character that the fonts of the PDF cannot show."""
    # WHY: format: macOS writes Korean file names in single letters, which the fonts lack; put together they are the same name.
    text = _LETTERS_OF_HANGUL.sub(lambda match: unicodedata.normalize("NFC", match[0]), text)
    # WHY: evidence: a file name with a blank where its emoji was reads as another name.
    return re.sub(r"[^\n\x20-\x7e\uac00-\ud7a3]", lambda match: match[0] if _drawable(match[0]) else f"[U+{ord(match[0]):04X}]", text)


@lru_cache(maxsize=1 << 12)
def _drawable(char: str) -> bool:
    if ord(char) in _font(False).glyphs or not plain_text(char):
        return True
    try:
        char.encode("cp949")
    except UnicodeEncodeError:
        return False
    return True


_FONT_KEYS = {False: "F1", True: "F2"}


class _Objects:
    """Numbered PDF objects; a number can be reserved before its content is known."""

    def __init__(self) -> None:
        self.bodies: list[bytes] = []

    def add(self, body: bytes | str = b"") -> int:
        self.bodies.append(body.encode("ascii") if isinstance(body, str) else body)
        return len(self.bodies)

    def stream(self, data: bytes, entries: str = "", *, packed: bool = False) -> int:
        body = data if packed else zlib.compress(data, 9)
        encoding = "" if packed else " /Filter /FlateDecode"
        return self.add(f"<< /Length {len(body)}{encoding}{entries} >>\nstream\n".encode("ascii") + body + b"\nendstream")

    def put(self, number: int, body: str) -> None:
        self.bodies[number - 1] = body.encode("ascii")


def _write_pdf(report: ReportDocument, pages: Sequence[PdfPage], bookmarks: Sequence[Bookmark]) -> bytes:
    objects = _Objects()
    catalog, tree, info = objects.add(), objects.add(), objects.add()
    used: dict[bool, dict[int, str]] = {False: {}, True: {}}
    contents = [objects.stream("\n".join(_page_commands(page, used)).encode("ascii")) for page in pages]
    fonts = {key: _embed_font(objects, _font(bold), used[bold]) for bold, key in _FONT_KEYS.items()}
    fonts["F3"] = _fallback_font(objects)
    font_entries = " ".join(f"/{key} {number} 0 R" for key, number in fonts.items())
    page_numbers = []
    for page, content in zip(pages, contents, strict=True):
        pictures = [item for item in page.items if isinstance(item, PdfPicture)]
        names = " ".join(f"/I{index} {_embed_image(objects, item.image)} 0 R" for index, item in enumerate(pictures, start=1))
        page_numbers.append(
            objects.add(
                f"<< /Type /Page /Parent {tree} 0 R /MediaBox [0 0 {PAGE_WIDTH:g} {PAGE_HEIGHT:g}] "
                f"/Resources << /Font << {font_entries} >>{f' /XObject << {names} >>' if names else ''} >> /Contents {content} 0 R >>"
            )
        )
    outline = _outline(objects, bookmarks, page_numbers)
    objects.put(tree, f"<< /Type /Pages /Kids [{' '.join(f'{number} 0 R' for number in page_numbers)}] /Count {len(page_numbers)} >>")
    objects.put(info, f"<< /Title {_text_string(report.title)} /Producer (Rapid) >>")
    objects.put(
        catalog,
        f"<< /Type /Catalog /Pages {tree} 0 R /Lang (ko-KR) /ViewerPreferences << /DisplayDocTitle true >>"
        f"{f' /Outlines {outline} 0 R' if outline else ''} >>",
    )
    return _serialize(objects.bodies, catalog, info)


def _page_commands(page: PdfPage, used: dict[bool, dict[int, str]]) -> Iterator[str]:
    pictures = 0
    for item in page.items:
        if isinstance(item, PdfBox):
            yield f"{_color(item.color)} rg {item.x:.2f} {item.y:.2f} {item.width:.2f} {item.height:.2f} re f"
        elif isinstance(item, PdfPicture):
            pictures += 1
            yield f"q {item.width:.2f} 0 0 {item.height:.2f} {item.x:.2f} {item.y:.2f} cm /I{pictures} Do Q"
        else:
            shown = " ".join(_show(item, used[item.bold]))
            yield f"BT {_color(item.color)} rg {item.x:.2f} {item.y:.2f} Td {shown} ET"


def _show(item: PdfText, used: dict[int, str]) -> Iterator[str]:
    """Text operators of one line, switching to the fallback font for characters the report font lacks."""
    font = _font(item.bold)
    run: list[str] = []
    embedded = True

    def operator() -> str:
        return f"/{_FONT_KEYS[item.bold] if embedded else 'F3'} {item.size:g} Tf <{''.join(run)}> Tj"

    for char in item.text:
        glyph = font.glyph(char)
        if run and bool(glyph) != embedded:
            yield operator()
            run.clear()
        embedded = bool(glyph)
        if glyph:
            used.setdefault(glyph, char)
            run.append(f"{glyph:04X}")
        else:
            run.append(char.encode("utf-16-be", errors="replace").hex().upper())
    if run:
        yield operator()


def _color(color: Color) -> str:
    return " ".join(f"{part:g}" for part in color)


def _embed_font(objects: _Objects, font: PdfFont, used: dict[int, str]) -> int:
    data = font.subset(used)
    file = objects.stream(data, f" /Length1 {len(data)}")
    descriptor = objects.add(
        f"<< /Type /FontDescriptor /FontName /{font.name} /Flags 4 /FontBBox [-300 {font.descent} 1300 {font.ascent}] /ItalicAngle 0 "
        f"/Ascent {font.ascent} /Descent {font.descent} /CapHeight 710 /StemV 80 /FontFile2 {file} 0 R >>"
    )
    widths = " ".join(f"{glyph} [{font.advance(glyph):g}]" for glyph in sorted(used))
    descendant = objects.add(
        f"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /{font.name} /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) "
        f"/Supplement 0 >> /FontDescriptor {descriptor} 0 R /DW {FALLBACK_WIDTH} /W [{widths}] /CIDToGIDMap /Identity >>"
    )
    unicode_map = objects.stream(_to_unicode(used).encode("ascii"))
    return objects.add(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /{font.name} /Encoding /Identity-H /DescendantFonts [{descendant} 0 R] "
        f"/ToUnicode {unicode_map} 0 R >>"
    )


def _to_unicode(used: dict[int, str]) -> str:
    rows = [f"<{glyph:04X}> <{char.encode('utf-16-be').hex().upper()}>" for glyph, char in sorted(used.items())]
    parts = [rows[index : index + 100] for index in range(0, len(rows), 100)]
    return "\n".join(
        [
            "/CIDInit /ProcSet findresource begin 12 dict begin begincmap",
            "/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
            "/CMapName /Adobe-Identity-UCS def /CMapType 2 def",
            "1 begincodespacerange <0000> <FFFF> endcodespacerange",
            *(line for part in parts for line in (f"{len(part)} beginbfchar", *part, "endbfchar")),
            "endcmap CMapName currentdict /CMap defineresource pop end end",
        ]
    )


def _fallback_font(objects: _Objects) -> int:
    descriptor = objects.add(
        "<< /Type /FontDescriptor /FontName /HYGoThic-Medium /Flags 4 /FontBBox [-1000 -1000 1000 1000] /ItalicAngle 0 "
        "/Ascent 880 /Descent -120 /CapHeight 700 /StemV 80 >>"
    )
    descendant = objects.add(
        "<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HYGoThic-Medium /CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) "
        f"/Supplement 2 >> /FontDescriptor {descriptor} 0 R /DW {FALLBACK_WIDTH} >>"
    )
    return objects.add(
        f"<< /Type /Font /Subtype /Type0 /BaseFont /HYGoThic-Medium /Encoding /UniKS-UTF16-H /DescendantFonts [{descendant} 0 R] >>"
    )


def _embed_image(objects: _Objects, image: Image) -> int:
    return objects.stream(
        image.jpeg,
        f" /Type /XObject /Subtype /Image /Width {image.width} /Height {image.height} /ColorSpace /DeviceRGB "
        "/BitsPerComponent 8 /Filter /DCTDecode",
        packed=True,
    )


def _outline(objects: _Objects, bookmarks: Sequence[Bookmark], pages: Sequence[int]) -> int:
    """The bookmark tree: chapters, with their sections and findings below them. 0 without bookmarks."""
    if not bookmarks:
        return 0
    root = objects.add()
    numbers = [objects.add() for _bookmark in bookmarks]
    parents: list[int] = []
    children: dict[int, list[int]] = {root: []}
    chapter = root
    for number, bookmark in zip(numbers, bookmarks, strict=True):
        parent = root if bookmark.level == 2 else chapter
        if bookmark.level == 2:
            chapter = number
            children[number] = []
        parents.append(parent)
        children[parent].append(number)
    for number, bookmark, parent in zip(numbers, bookmarks, parents, strict=True):
        siblings = children[parent]
        place = siblings.index(number)
        links = f" /Prev {siblings[place - 1]} 0 R" if place else ""
        links += f" /Next {siblings[place + 1]} 0 R" if place + 1 < len(siblings) else ""
        below = children.get(number)
        links += f" /First {below[0]} 0 R /Last {below[-1]} 0 R /Count -{len(below)}" if below else ""
        objects.put(
            number,
            f"<< /Title {_text_string(bookmark.title)} /Parent {parent} 0 R /Dest [{pages[bookmark.page]} 0 R /XYZ 0 {bookmark.y:.0f} 0]{links} >>",
        )
    top = children[root]
    objects.put(root, f"<< /Type /Outlines /First {top[0]} 0 R /Last {top[-1]} 0 R /Count {len(top)} >>")
    return root


def _text_string(text: str) -> str:
    return f"<FEFF{text.encode('utf-16-be', errors='replace').hex().upper()}>"


def _serialize(bodies: Sequence[bytes], catalog: int, info: int) -> bytes:
    output = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for number, body in enumerate(bodies, start=1):
        offsets.append(len(output))
        output += f"{number} 0 obj\n".encode("ascii") + body + b"\nendobj\n"
    start = len(output)
    output += f"xref\n0 {len(bodies) + 1}\n0000000000 65535 f \n".encode("ascii")
    for offset in offsets:
        output += f"{offset:010d} 00000 n \n".encode("ascii")
    output += f"trailer\n<< /Size {len(bodies) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{start}\n%%EOF\n".encode("ascii")
    return bytes(output)
