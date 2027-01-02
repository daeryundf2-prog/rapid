"""The first pages of a Hancom document: HWPX (KS X 6101) and the binary HWP 5.0."""

from __future__ import annotations

import re
import struct
import zipfile
import zlib
from pathlib import Path
from xml.etree import ElementTree as ET

from ..doc_text.hwp import (
    HWPTAG_BEGIN,
    HWPTAG_PARA_TEXT,
    HwpxSections,
    hwp_para_text,
    iter_hwp_records,
)
from ..doc_text.inflate import _inflate
from ..doc_text.ole import OleError, open_ole
from ..docs.formats import MAX_EXTRACT_TEXT_BYTES
from .layout import (
    ASIDE,
    COMMENT,
    DELETED,
    FORMULA,
    NUMBERS,
    Blocks,
    Layout,
    Paragraph,
    Table,
    marks,
)
from .page import MAX_STYLE_BYTES, local_name, read_part

# WHY: format: what stands in the margin, below the page or nowhere on it is not part of its running text.
_ASIDE = {"endNote": ASIDE, "footNote": ASIDE, "footer": ASIDE, "header": ASIDE, "hiddenComment": COMMENT, "equation": FORMULA}
_ASIDE_CONTROLS = {b"daeh": ASIDE, b"toof": ASIDE, b"  nf": ASIDE, b"  ne": ASIDE, b"tmct": COMMENT}
_SPACES = {"tab": "\t", "lineBreak": "\n", "hyphen": "-", "nbSpace": " ", "fwSpace": " "}


def _by_number(names: list[str]) -> list[str]:
    return sorted(names, key=lambda name: int(re.sub(r"\D", "", name.rpartition("/")[2]) or 0))


def draw_hwpx(archive: zipfile.ZipFile, layout: Layout) -> None:
    sections = HwpxSections(archive, MAX_EXTRACT_TEXT_BYTES)
    if not sections.parts:
        raise KeyError("no section")
    header = next((name for name in archive.namelist() if name.lower() == "contents/header.xml"), None)
    reader = _Hwpx(layout, None if header is None or header.lower() in sections.locked else read_part(archive, header, MAX_STYLE_BYTES))
    try:
        for root in sections.read(archive, MAX_EXTRACT_TEXT_BYTES):
            reader.blocks(root, layout.blocks)
    finally:
        if sections.note:
            layout.notes[sections.note] = None


class _Hwpx:
    def __init__(self, layout: Layout, header: ET.Element | None) -> None:
        self._layout = layout
        self._marks: dict[str, str] = {}
        self._aligned: dict[str, str] = {}
        self._listed: set[str] = set()
        for shape in () if header is None else header.iter():
            layout.tick()
            name = shape.get("id", "")
            match local_name(shape):
                case "charPr":
                    line = shape.find("./{*}underline")
                    under = line is not None and line.get("type", "NONE") != "NONE"
                    self._marks[name] = marks(shape.find("./{*}bold") is not None, shape.find("./{*}italic") is not None, under)
                case "paraPr":
                    if (align := shape.find("./{*}align")) is not None:
                        self._aligned[name] = align.get("horizontal", "")
                    if (heading := shape.find("./{*}heading")) is not None and heading.get("type", "NONE") != "NONE":
                        self._listed.add(name)

    def blocks(self, node: ET.Element, into: Blocks) -> None:
        for paragraph in node.iterfind("./{*}p"):
            shape = paragraph.get("paraPrIDRef", "")
            if shape in self._listed:
                self._layout.notes[NUMBERS] = None
            drawn = self._layout.paragraph(into, self._aligned.get(shape, ""))
            ends = _deletions(paragraph)
            deleted: set[str | None] = set()
            for run in paragraph.iterfind("./{*}run"):
                self._run(run, drawn, self._marks.get(run.get("charPrIDRef", ""), ""), into, ends, deleted)

    def _run(self, node: ET.Element, paragraph: Paragraph, drawn: str, into: Blocks, ends: set[ET.Element], deleted: set[str | None]) -> None:
        for child in node:
            self._layout.tick()
            name = local_name(child)
            if name == "fieldBegin":
                if child.get("type") == "MEMO":
                    self._layout.notes[COMMENT] = None
            elif name in _ASIDE:
                self._layout.notes[_ASIDE[name]] = None
            elif name == "t":
                self._text(child, paragraph, drawn, ends, deleted)
            elif deleted:
                continue
            elif name == "tbl":
                self._table(child, into)
            elif name in ("pic", "ole", "chart"):
                self._layout.picture(paragraph)
                self._captions(child, into)
            elif name == "subList":
                self.blocks(child, into)
            else:
                self._run(child, paragraph, drawn, into, ends, deleted)

    def _captions(self, node: ET.Element, into: Blocks) -> None:
        for part in node.iterfind("./{*}caption/{*}subList"):
            self.blocks(part, into)

    def _text(self, node: ET.Element, paragraph: Paragraph, drawn: str, ends: set[ET.Element], deleted: set[str | None]) -> None:
        if not deleted:
            self._layout.write(paragraph, node.text or "", drawn)
        for child in node:
            self._layout.tick()
            name = local_name(child)
            if child in ends:
                deleted.add(child.get("Id"))
                self._layout.notes[DELETED] = None
            elif name == "deleteEnd":
                deleted.discard(child.get("Id"))
            if not deleted:
                self._layout.write(paragraph, _SPACES.get(name, "") + (child.tail or ""), drawn)

    def _table(self, node: ET.Element, into: Blocks) -> None:
        caption = node.find("./{*}caption")
        above = caption is not None and caption.get("side") == "TOP"
        if above:
            self._captions(node, into)
        table = self._layout.table(into)
        for line in node.iterfind("./{*}tr"):
            row = table.row()
            for cell in line.iterfind("./{*}tc"):
                span = cell.find("./{*}cellSpan")
                spans = [_whole(None if span is None else span.get(name)) for name in ("colSpan", "rowSpan")]
                blocks = table.cell(row, *spans)
                for part in cell.iterfind("./{*}subList"):
                    self.blocks(part, blocks)
        if not above:
            self._captions(node, into)


def _deletions(paragraph: ET.Element) -> set[ET.Element]:
    """Where a deletion begins. WHY: format: one without its end behind it in the paragraph deletes nothing, as in the text of the document."""
    found = [node for node in paragraph.iterfind("./{*}run/{*}t/*") if local_name(node) in ("deleteBegin", "deleteEnd")]
    last = {node.get("Id"): at for at, node in enumerate(found) if local_name(node) == "deleteEnd"}
    return {node for at, node in enumerate(found) if local_name(node) == "deleteBegin" and last.get(node.get("Id"), -1) > at}


def _whole(value: str | None) -> int:
    return int(value) if value is not None and value.isdecimal() and len(value) < 6 else 1


# WHY: format: HWP 5.0 document file format 4.2 and 4.3, the numbers of the records counted from HWPTAG_BEGIN.
_CHAR_SHAPE, _PARA_SHAPE = HWPTAG_BEGIN + 5, HWPTAG_BEGIN + 9
_PARA_HEADER, _PARA_CHAR_SHAPE, _CTRL_HEADER, _LIST_HEADER = HWPTAG_BEGIN + 50, HWPTAG_BEGIN + 52, HWPTAG_BEGIN + 55, HWPTAG_BEGIN + 56
_TABLE, _OLE, _PICTURE, _EQUATION = HWPTAG_BEGIN + 61, HWPTAG_BEGIN + 68, HWPTAG_BEGIN + 69, HWPTAG_BEGIN + 72
_ALIGNED = {2: "right", 3: "center"}


def draw_hwp(path: Path, layout: Layout) -> None:
    ole = open_ole(path)
    flags = struct.unpack_from("<I", ole.read("FileHeader"), 36)[0]
    if flags & 0x6:
        raise OleError("encrypted")
    sections = _by_number([name for name in ole.list_streams() if name.startswith("bodytext/section")])
    if not sections:
        raise OleError("no section")
    reader = _Hwp(layout, _unpacked(ole.read("DocInfo"), flags))
    for name in sections:
        reader.section(_unpacked(ole.read(name), flags))


def _unpacked(stream: bytes, flags: int) -> bytes:
    if not flags & 0x1:
        return stream
    try:
        return _inflate(stream, raw=True)
    except zlib.error:
        return _inflate(stream, raw=False)


class _Around:
    """A control: the level of its record, where its paragraphs go (None: nowhere) and, of a table, its cells."""

    def __init__(self, level: int, into: Blocks | None, table: Table | None = None) -> None:
        self.level, self.into, self.table, self.in_cells = level, into, table, False


class _Hwp:
    def __init__(self, layout: Layout, info: bytes) -> None:
        self._layout = layout
        self._marks: list[str] = []
        self._shapes: list[int] = []
        for tag, _level, data in iter_hwp_records(info):
            layout.tick()
            if tag == _CHAR_SHAPE:
                look = struct.unpack_from("<I", data, 46)[0]
                self._marks.append(marks(look & 2, look & 1, look >> 2 & 3))
            elif tag == _PARA_SHAPE:
                self._shapes.append(struct.unpack_from("<I", data)[0])
        self._paragraph: Paragraph | None = None
        self._text = b""

    def section(self, data: bytes) -> None:
        around = [_Around(-1, self._layout.blocks)]
        for tag, level, record in iter_hwp_records(data):
            self._layout.tick()
            if tag == _PARA_CHAR_SHAPE:
                self._write(record)
                continue
            self._write(b"")
            while len(around) > 1 and around[-1].level >= level:
                around.pop()
            here = around[-1]
            if tag == _PARA_HEADER:
                self._paragraph = None if here.into is None else self._begin(record, here.into)
            elif tag == HWPTAG_PARA_TEXT:
                self._text = record if self._paragraph is not None else b""
            elif tag in (_OLE, _PICTURE) and here.into is not None:
                self._layout.picture(self._paragraph or self._layout.paragraph(here.into))
            elif tag == _EQUATION:
                self._layout.notes[FORMULA] = None
            elif tag == _CTRL_HEADER:
                kind = record[:4]
                aside = here.into is None or kind in _ASIDE_CONTROLS
                if aside:
                    self._layout.notes[_ASIDE_CONTROLS.get(kind, ASIDE)] = None
                table = self._layout.table(here.into) if kind == b" lbt" and here.into is not None else None
                around.append(_Around(level, None if aside else here.into, table))
            elif tag == _TABLE:
                here.in_cells = True
            elif tag == _LIST_HEADER and here.table is not None and here.in_cells:
                here.into = self._cell(record, here.table)
        self._write(b"")

    def _begin(self, record: bytes, into: Blocks) -> Paragraph:
        number = struct.unpack_from("<H", record, 8)[0]
        look = self._shapes[number] if number < len(self._shapes) else 0
        if look >> 23 & 3:
            self._layout.notes[NUMBERS] = None
        return self._layout.paragraph(into, _ALIGNED.get(look >> 2 & 7, ""))

    def _write(self, shapes: bytes) -> None:
        """The waiting text of a paragraph, in the character shapes that begin at the given places of it."""
        text, self._text = self._text, b""
        if not text or self._paragraph is None:
            return
        length, begin, shape = len(text) // 2, 0, len(self._marks)
        for at in range(0, len(shapes) - 7, 8):
            start, following = struct.unpack_from("<II", shapes, at)
            if start >= length:
                break
            self._layout.tick()
            # WHY: format: the places only grow; one that goes back would have the same text decoded again for every entry.
            if start > begin:
                self._part(text[2 * begin : 2 * start], shape)
                begin = start
            shape = following if start == begin else shape
        self._part(text[2 * begin :], shape, ends=True)

    def _part(self, text: bytes, shape: int, ends: bool = False) -> None:
        assert self._paragraph is not None
        shown = hwp_para_text(text)
        self._layout.write(self._paragraph, shown.rstrip("\n") if ends else shown, self._marks[shape] if shape < len(self._marks) else "")

    def _cell(self, record: bytes, table: Table) -> Blocks:
        _column, line, width, height = struct.unpack_from("<4H", record, 8)
        while len(table.rows) <= line:
            table.row()
        return table.cell(table.rows[line], width, height)
