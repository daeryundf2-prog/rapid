"""The first pages of an RTF document, read by the reader of its text."""

from __future__ import annotations

from typing import NamedTuple

from ..docs.pdf_rtf_text import _RtfReader
from .layout import (
    ASIDE,
    BOXES,
    COMMENT,
    DELETED,
    HIDDEN,
    NUMBERS,
    Blocks,
    Layout,
    Paragraph,
    Table,
)

_MARKS = {b"b": "b", b"i": "i", b"ul": "u", b"uldb": "u", b"ulw": "u", b"v": "v", b"deleted": "d"}
_ALIGNED = {b"qc": "center", b"qr": "right", b"ql": "", b"qj": ""}
_SAID = {
    **dict.fromkeys((b"header", b"headerl", b"headerr", b"headerf", b"footer", b"footerl", b"footerr", b"footerf", b"footnote"), ASIDE),
    b"annotation": COMMENT, b"shptxt": BOXES,
}  # fmt: skip
_MERGED = {b"clmrg": "across", b"clvmgf": "first", b"clvmrg": "down"}


class _Defined(NamedTuple):
    """A cell as the definition of its row has it: the place of its left edge and how it is merged."""

    left: int
    merged: frozenset[str]


def draw_rtf(data: bytes, layout: Layout) -> None:
    reader = _Rtf(data, layout)
    reader.text()
    reader.finish()


class _Body(list[str]):
    """Where the running text goes: onto the page instead of into a list."""

    def __init__(self, reader: _Rtf) -> None:
        super().__init__()
        self._reader = reader

    def append(self, text: str) -> None:
        self._reader.write(text)


class _Rtf(_RtfReader):
    def __init__(self, data: bytes, layout: Layout) -> None:
        super().__init__(data)
        self._layout = layout
        self._body = self.destinations[0] = _Body(self)
        self.group = self.group._replace(out=self._body)
        self._listed = self._numbered = False
        self._paragraph: Paragraph | None = None
        self._table: Table | None = None
        self._row: list[dict[str, object]] | None = None
        self._cell: Blocks | None = None
        self._defined: list[_Defined] = []
        self._left = 0
        self._merged: frozenset[str] = frozenset()
        self._open_cells: dict[int, dict[str, object]] = {}
        self._half = ""

    def finish(self) -> None:
        # WHY: format: a writer stores the number of an item as text beside it, which is drawn; without that there is none.
        if self._listed and not self._numbered:
            self._layout.notes[NUMBERS] = None

    def write(self, text: str) -> None:
        # WHY: format: \\uN is a signed 16-bit value, so a character above U+FFFF comes as two of them.
        if len(text) == 1 and "\ud800" <= text < "\udc00":
            self._half = text
            return
        text, self._half = self._half + text, ""
        if not text or (text.isspace() and self._paragraph is None):
            return
        if "v" in self.group.marks or "d" in self.group.marks:
            self._layout.notes[HIDDEN if "v" in self.group.marks else DELETED] = None
            return
        self._layout.write(self._open(), text, self.group.marks)

    def _open(self) -> Paragraph:
        if self._paragraph is None:
            align, heading, in_table = self.group.paragraph
            if in_table:
                into = self._open_cell()
            else:
                into, self._table = self._layout.blocks, None
            self._paragraph = self._layout.paragraph(into, align, heading)
        return self._paragraph

    def _open_cell(self) -> Blocks:
        if self._cell is None:
            if self._table is None:
                self._table = self._layout.table(self._layout.blocks)
                self._open_cells = {}
            if self._row is None:
                self._row = self._table.row()
            self._cell = self._table.cell(self._row)
        return self._cell

    def _symbol(self, symbol: bytes) -> None:
        # WHY: format: a line end behind a backslash is a \\par, by the RTF specification.
        if symbol in b"\r\n" and self.group.out is self._body:
            self._end_paragraph()
        else:
            super()._symbol(symbol)

    def _end_paragraph(self) -> None:
        self.flush()
        self._open()
        self._paragraph = None

    def _end_row(self) -> None:
        """Join the cells of the row that its definition merges with the one before or above, and their text with it."""
        row = self._row or []
        if len(row) == len(self._defined):
            kept: list[dict[str, object]] = []
            into: dict[str, object] | None = None
            for cell, (left, merged) in zip(row, self._defined, strict=True):
                if "across" in merged and into is not None:
                    if kept and into is kept[-1]:
                        into["colspan"] = int(str(into["colspan"])) + 1
                elif "down" in merged and left in self._open_cells:
                    into = self._open_cells[left]
                    into["rowspan"] = int(str(into["rowspan"])) + 1
                else:
                    kept.append(cell)
                    into = cell
                    self._open_cells.pop(left, None)
                    if "first" in merged:
                        self._open_cells[left] = cell
                    continue
                into["blocks"] += [block for block in cell["blocks"] if block.get("runs") or "rows" in block]  # type: ignore[operator,union-attr]
            row[:] = kept
        self._cell = self._paragraph = self._row = None

    def _property(self, word: bytes, value: int) -> None:
        if word != b"deleted":  # The pane sees the deleted runs to report what it omitted.
            super()._property(word, value)
        self._layout.tick()
        align, heading, in_table = self.group.paragraph
        if word in _MARKS:
            kept = self.group.marks.replace(_MARKS[word], "")
            self.group = self.group._replace(marks=kept if value == 0 else "".join(sorted(kept + _MARKS[word])))
        elif word == b"ulnone":
            self.group = self.group._replace(marks=self.group.marks.replace("u", ""))
        elif word == b"plain":
            self.group = self.group._replace(marks="")
        elif word in _SAID:
            self._layout.notes[_SAID[word]] = None
        elif word in (b"listtext", b"pntext"):
            self._numbered = True
        elif word in (b"pict", b"shppict") and self.stack and self.stack[-1].out is self._body:
            self._layout.picture(self._open())
        elif self.group.out is not self._body:
            return
        elif word in _ALIGNED:
            self.group = self.group._replace(paragraph=(_ALIGNED[word], heading, in_table))
        elif word == b"pard":
            self.group = self.group._replace(paragraph=("", 0, False))
        elif word == b"outlinelevel":
            self.group = self.group._replace(paragraph=(align, value + 1, in_table))
        elif word == b"intbl":
            self.group = self.group._replace(paragraph=(align, heading, True))
        elif word == b"ls":
            self._listed = True
        elif word == b"line":
            self._layout.write(self._open(), "\n", self.group.marks)
        elif word in (b"par", b"sect"):
            self._end_paragraph()
        elif word == b"trowd":
            self._defined, self._left, self._merged = [], 0, frozenset()
        elif word in _MERGED:
            self._merged |= {_MERGED[word]}
        elif word == b"cellx":
            self._defined.append(_Defined(self._left, self._merged))
            self._left, self._merged = value, frozenset()
        elif word == b"cell":
            self._open_cell()
            self._cell = self._paragraph = None
        elif word == b"row":
            self._end_row()
