"""The first pages of a Word file: ``word/document.xml`` with the formatting of its paragraphs, characters and styles."""

from __future__ import annotations

import zipfile
from collections.abc import Iterator
from typing import NamedTuple
from xml.etree import ElementTree as ET

from ..docs.office_text import docx_deleted_row
from .layout import (
    ASIDE,
    COMMENT,
    DELETED,
    FORMULA,
    HIDDEN,
    NUMBERS,
    SYMBOLS,
    Blocks,
    Layout,
    Paragraph,
    marks,
)
from .page import MAX_STYLE_BYTES, local_name, read_part

_OFF = frozenset({"0", "false", "none", "off"})
_SPACES = {"tab": "\t", "br": "\n", "cr": "\n", "noBreakHyphen": "-"}
_SAID = {
    "headerReference": ASIDE, "footerReference": ASIDE, "footnoteReference": ASIDE, "endnoteReference": ASIDE, "commentReference": COMMENT,
    "oMath": FORMULA, "del": DELETED, "moveFrom": DELETED, "sym": SYMBOLS,
}  # fmt: skip
# WHY: format: what stands in these is a property, was deleted, or is drawn only by programs that do not know the element beside it.
_NOT_TEXT = frozenset({"Fallback", "del", "moveFrom", "oMath", "oMathPara", "pPr", "rPr", "rt", "sdtEndPr", "sdtPr", "sectPr", "tblGrid", "tblPr", "tcPr", "trPr"})
_DRAWINGS = frozenset({"drawing", "object", "pict"})
_MAX_BASES = 12


class _Style(NamedTuple):
    base: str = ""
    align: str | None = None
    heading: int | None = None
    listed: bool | None = None
    bold: bool | None = None
    italic: bool | None = None
    underline: bool | None = None
    hidden: bool | None = None


def draw_docx(archive: zipfile.ZipFile, layout: Layout) -> None:
    body = read_part(archive, "word/document.xml").find("./{*}body")
    if body is None:
        raise KeyError("no body")
    word = _Word(layout, read_part(archive, "word/styles.xml", MAX_STYLE_BYTES) if "word/styles.xml" in archive.namelist() else None)
    # WHY: evidence: what the whole document hides or leaves aside is said, also when it stands behind the drawn pages.
    for node in body.iter():
        name = local_name(node)
        if name in _SAID and (name != "del" or len(node)):
            layout.notes[_SAID[name]] = None
        elif name == "r" and _on(node.find("./{*}rPr"), "vanish"):
            layout.notes[HIDDEN] = None
    word.blocks(body, layout.blocks)


def _value(node: ET.Element | None, name: str) -> str | None:
    found = None if node is None else node.find(f"./{{*}}{name}")
    return None if found is None else next((value for key, value in found.attrib.items() if key.endswith("}val")), "")


def _on(node: ET.Element | None, name: str) -> bool | None:
    value = _value(node, name)
    return None if value is None else value not in _OFF


def _whole(value: str | None, otherwise: int) -> int:
    return min(int(value), 100) if value is not None and value.isdecimal() and len(value) < 6 else otherwise


def _stated(paragraph: ET.Element | None, run: ET.Element | None, base: str = "") -> _Style:
    level = _value(paragraph, "outlineLvl")
    return _Style(
        base, _value(paragraph, "jc"), None if level is None else _whole(level, 9) + 1,
        None if paragraph is None or paragraph.find("./{*}numPr") is None else True,
        _on(run, "b"), _on(run, "i"), _on(run, "u"), _on(run, "vanish"),
    )  # fmt: skip


def _over(first: _Style, second: _Style) -> _Style:
    return _Style("", *(mine if mine is not None else theirs for mine, theirs in zip(first[1:], second[1:], strict=True)))


def _turned(own: bool | None, around: bool | None) -> bool | None:
    """WHY: format: ECMA-376 17.7.3, bold and italic of a character style turn those of the paragraph style off again."""
    return around if own is None else own if around is None else own != around


class _Word:
    def __init__(self, layout: Layout, styles: ET.Element | None) -> None:
        self._layout = layout
        self._styles: dict[str, _Style] = {}
        self._usual = ""
        for style in () if styles is None else styles.iterfind("./{*}style"):
            layout.tick()
            attributes = {key.rpartition("}")[2]: value for key, value in style.attrib.items()}
            name = attributes.get("styleId", "")
            self._styles[name] = _stated(style.find("./{*}pPr"), style.find("./{*}rPr"), _value(style, "basedOn") or "")
            if attributes.get("type") == "paragraph" and attributes.get("default") in ("1", "true"):
                self._usual = name

    def _under(self, name: str) -> _Style:
        """What the style ``name`` states, with what it leaves open taken from those it is based on."""
        stated = _Style()
        for _step in range(_MAX_BASES):
            if (style := self._styles.get(name)) is None:
                break
            stated = _over(stated, style)
            name = style.base
        return stated

    def blocks(self, node: ET.Element, into: Blocks) -> None:
        for child in node:
            self._layout.tick()
            match local_name(child):
                case "p":
                    self._paragraph(child, into)
                case "tbl":
                    self._table(child, into)
                case name if name not in _NOT_TEXT:
                    self.blocks(child, into)

    def _paragraph(self, node: ET.Element, into: Blocks) -> None:
        properties = node.find("./{*}pPr")
        style = _over(_stated(properties, None), self._under(_value(properties, "pStyle") or self._usual))
        if style.listed:
            self._layout.notes[NUMBERS] = None
        paragraph = self._layout.paragraph(into, style.align or "", style.heading or 0)
        self._inline(node, paragraph, style, "", into)

    def _inline(self, node: ET.Element, paragraph: Paragraph, style: _Style, drawn: str, into: Blocks) -> None:
        for child in node:
            self._layout.tick()
            name = local_name(child)
            if name == "r":
                run = self._run(child.find("./{*}rPr"), style)
                if run.hidden:
                    self._layout.notes[HIDDEN] = None
                else:
                    self._inline(child, paragraph, style, marks(run.bold, run.italic, run.underline), into)
            elif name == "t":
                self._layout.write(paragraph, child.text or "", drawn)
            elif name in _SPACES:
                self._layout.write(paragraph, _SPACES[name], drawn)
            elif name in _DRAWINGS:
                parts = _outermost(child, ("txbxContent", "pic", "imagedata"))
                boxes = [part for part in parts if local_name(part) == "txbxContent"]
                if len(boxes) < len(parts) or not parts:
                    self._layout.picture(paragraph)
                for box in boxes:
                    self.blocks(box, into)
            elif name not in _NOT_TEXT:
                self._inline(child, paragraph, style, drawn, into)

    def _run(self, properties: ET.Element | None, style: _Style) -> _Style:
        stated = _stated(None, properties)
        if properties is None or (name := _value(properties, "rStyle")) is None:
            return _over(stated, style)
        own = self._under(name)
        return _over(stated, own._replace(bold=_turned(own.bold, style.bold), italic=_turned(own.italic, style.italic), hidden=own.hidden or style.hidden))

    def _table(self, node: ET.Element, into: Blocks) -> None:
        table = self._layout.table(into)
        # WHY: format: a cell that goes on from the row above says so itself, so the one it continues is found by its column.
        open_cells: dict[int, dict[str, object]] = {}
        for line in _parts(node, "tr"):
            if docx_deleted_row(line):
                self._layout.notes[DELETED] = None
                continue
            state = line.find("./{*}trPr")
            row = table.row()
            column = _whole(_value(state, "gridBefore"), 0)
            if column:
                table.cell(row, column)
            for cell in _parts(line, "tc"):
                properties = cell.find("./{*}tcPr")
                width = _whole(_value(properties, "gridSpan"), 1)
                merge = _value(properties, "vMerge")
                if merge in ("", "continue") and column in open_cells:
                    open_cells[column]["rowspan"] = int(str(open_cells[column]["rowspan"])) + 1
                else:
                    blocks = table.cell(row, width)
                    open_cells.pop(column, None)
                    if merge is not None and row:
                        open_cells[column] = row[-1]
                    self.blocks(cell, blocks)
                column += width


def _parts(node: ET.Element, name: str) -> Iterator[ET.Element]:
    """The rows of a table or the cells of a row, also those inside a content control."""
    waiting = list(reversed(node))
    while waiting:
        child = waiting.pop()
        found = local_name(child)
        if found == name:
            yield child
        elif found not in _NOT_TEXT and found not in ("tr", "tc", "p", "tbl"):
            waiting += reversed(child)


def _outermost(node: ET.Element, names: tuple[str, ...]) -> list[ET.Element]:
    """The elements with one of the ``names`` below ``node`` that stand in no other one, without what only older programs draw."""
    found = []
    waiting = list(reversed(node))
    while waiting:
        child = waiting.pop()
        match local_name(child):
            case "Fallback":
                continue
            case name if name in names:
                found.append(child)
            case _:
                waiting += reversed(child)
    return found
