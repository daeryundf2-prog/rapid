"""The first pages of an OpenDocument text: ``content.xml`` with the styles that it and ``styles.xml`` name."""

from __future__ import annotations

import zipfile
from collections.abc import Iterator
from typing import NamedTuple
from xml.etree import ElementTree as ET

from .layout import (
    ASIDE,
    COMMENT,
    DELETED,
    HIDDEN,
    NUMBERS,
    Blocks,
    Layout,
    Paragraph,
    marks,
)
from .page import MAX_STYLE_BYTES, local_name, read_part

_MAX_BASES = 12
_MAX_REPEATED = 100
_SAID = {"tracked-changes": DELETED, "note": ASIDE, "annotation": COMMENT}
# WHY: format: these hold what the document was made from or what stands beside its text, not what its page shows.
_NOT_TEXT = frozenset({*_SAID, "dde-connection-decls", "forms", "ruby-text", "script", "sequence-decls", "user-field-decls", "variable-decls", "image", "object", "object-ole", "plugin"})
_SHAPES = frozenset({"caption", "circle", "connector", "custom-shape", "ellipse", "g", "line", "measure", "path", "polygon", "polyline", "rect", "regular-polygon"})


class _Style(NamedTuple):
    base: str = ""
    align: str | None = None
    weight: str | None = None
    slant: str | None = None
    underline: str | None = None
    display: str | None = None


def attribute(node: ET.Element | None, name: str) -> str | None:
    return None if node is None else next((value for key, value in node.attrib.items() if key.rpartition("}")[2] == name), None)


def draw_odt(archive: zipfile.ZipFile, layout: Layout) -> None:
    content = read_part(archive, "content.xml")
    text = content.find("./{*}body/{*}text")
    if text is None:
        raise KeyError("no text")
    common = read_part(archive, "styles.xml", MAX_STYLE_BYTES) if "styles.xml" in archive.namelist() else None
    if common is not None and any(local_name(part) in ("header", "footer") for page in common.iterfind("./{*}master-styles/{*}master-page") for part in page):
        layout.notes[ASIDE] = None
    styles: dict[str, _Style] = {}
    for root in filter(lambda part: part is not None, (common, content)):
        assert root is not None
        for group in ("styles", "automatic-styles"):
            for style in root.iterfind(f"./{{*}}{group}/{{*}}style"):
                layout.tick()
                paragraph, run = style.find("./{*}paragraph-properties"), style.find("./{*}text-properties")
                styles[f"{attribute(style, 'family')} {attribute(style, 'name')}"] = _Style(
                    attribute(style, "parent-style-name") or "", attribute(paragraph, "text-align"), attribute(run, "font-weight"),
                    attribute(run, "font-style"), attribute(run, "text-underline-style"), attribute(run, "display"),
                )  # fmt: skip
    _Text(layout, styles).blocks(text, layout.blocks)


def _count(node: ET.Element, name: str, most: int) -> int:
    value = attribute(node, name) or "1"
    return min(int(value), most) if value.isdecimal() and len(value) < 6 else 1


class _Text:
    def __init__(self, layout: Layout, styles: dict[str, _Style]) -> None:
        self._layout = layout
        self._styles = styles

    def _style(self, family: str, node: ET.Element, over: _Style) -> _Style:
        found, name = _Style(), attribute(node, "style-name") or ""
        for _step in range(_MAX_BASES):
            if (style := self._styles.get(f"{family} {name}")) is None:
                break
            found = _over(found, style)
            name = style.base
        return _over(found, over)

    def _left_out(self, node: ET.Element, name: str) -> bool:
        """Whether the page does not show ``node``, and what is said about that."""
        self._layout.tick()
        if name in _SAID:
            self._layout.notes[_SAID[name]] = None
        if self._is_hidden(node, name):
            self._layout.notes[HIDDEN] = None
            return True
        return name in _NOT_TEXT or name.endswith("-source")

    @staticmethod
    def _is_hidden(node: ET.Element, name: str) -> bool:
        # WHY: format: ODF 1.3, a section shown on a condition says in is-hidden how that came out when it was saved last.
        mark = node.find("./{*}hidden-paragraph") if name in ("p", "h") else node
        return attribute(node, "display") == "none" or attribute(mark, "is-hidden") == "true"

    def blocks(self, node: ET.Element, into: Blocks) -> None:
        for child in node:
            name = local_name(child)
            if self._left_out(child, name):
                continue
            if name in ("p", "h"):
                style = self._style("paragraph", child, _Style())
                paragraph = self._layout.paragraph(into, style.align or "", _count(child, "outline-level", 9) if name == "h" else 0)
                self._inline(child, paragraph, style, into)
            elif name == "table":
                self._table(child, into)
            elif name == "frame":
                self._frame(child, None, into)
            else:
                if name == "list":
                    self._layout.notes[NUMBERS] = None
                self.blocks(child, into)

    def _inline(self, node: ET.Element, paragraph: Paragraph, style: _Style, into: Blocks) -> None:
        drawn = marks(_is_bold(style.weight), style.slant in ("italic", "oblique"), style.underline not in (None, "none"))
        hidden = style.display == "none"
        if hidden:
            self._layout.notes[HIDDEN] = None
        else:
            self._layout.write(paragraph, node.text or "", drawn)
        for child in node:
            name = local_name(child)
            if self._left_out(child, name) or hidden:
                pass
            elif name == "span":
                self._inline(child, paragraph, self._style("text", child, style), into)
            elif name == "s":
                self._layout.write(paragraph, " " * _count(child, "c", 200), drawn)
            elif name in ("tab", "line-break"):
                self._layout.write(paragraph, "\t" if name == "tab" else "\n", drawn)
            elif name == "frame":
                self._frame(child, paragraph, into)
            elif name in _SHAPES:
                self.blocks(child, into)
            else:
                self._inline(child, paragraph, style, into)
            if not hidden:
                self._layout.write(paragraph, child.tail or "", drawn)

    def _frame(self, node: ET.Element, paragraph: Paragraph | None, into: Blocks) -> None:
        boxes = list(node.iterfind("./{*}text-box"))
        if not boxes:
            self._layout.picture(paragraph or self._layout.paragraph(into))
        for box in boxes:
            self.blocks(box, into)

    def _table(self, node: ET.Element, into: Blocks) -> None:
        table = self._layout.table(into)
        for line in _rows(node):
            if attribute(line, "visibility") in ("collapse", "filter"):
                self._layout.notes[HIDDEN] = None
                continue
            row = table.row()
            for cell in line.iterfind("./{*}table-cell"):
                for _time in range(_count(cell, "number-columns-repeated", _MAX_REPEATED)):
                    self.blocks(cell, table.cell(row, _count(cell, "number-columns-spanned", 100), _count(cell, "number-rows-spanned", 1_000)))


def _rows(table: ET.Element) -> Iterator[ET.Element]:
    """The rows of the table itself, not those of a table in one of its cells."""
    waiting = list(reversed(table))
    while waiting:
        child = waiting.pop()
        name = local_name(child)
        if name == "table-row":
            yield child
        elif name in ("table-header-rows", "table-rows", "table-row-group"):
            waiting += reversed(child)


def _over(first: _Style, second: _Style) -> _Style:
    return _Style("", *(mine if mine is not None else theirs for mine, theirs in zip(first[1:], second[1:], strict=True)))


def _is_bold(weight: str | None) -> bool:
    return weight == "bold" or (weight or "").isdecimal() and len(weight or "") == 3 and int(weight or 0) >= 600
