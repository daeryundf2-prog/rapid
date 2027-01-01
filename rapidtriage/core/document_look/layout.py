"""The first pages of a document as paragraphs, tables and marks for pictures, with only the formatting that the file states.

A paragraph is ``{"runs": [[text, marks]], "align", "heading"}``, where ``marks`` is made of ``b``, ``i``, ``u`` and ``g`` (a picture
stands here); a table is ``{"rows": [[{"blocks", "colspan", "rowspan"}]]}``."""

from __future__ import annotations

import time

from ..client_waiting import raise_if_client_gone
from .sheet import MAX_SECONDS, in_time

MAX_CHARS, MAX_ITEMS = 12_000, 1_500
"""About the first six pages of running text, or as many paragraphs, rows and cells as a browser draws at once."""
_BEYOND = 400
_MAX_DEPTH = 8
PICTURE = "그림 있음"
HIDDEN, DELETED = "숨긴 글자가 있음", "변경 추적으로 지운 글자는 그리지 않음"
ASIDE, COMMENT, FORMULA = "머리말, 꼬리말, 각주는 그리지 않음", "메모나 숨은 설명이 있음", "수식은 그리지 않음"
NUMBERS, BOXES, SYMBOLS = "목록의 번호와 글머리표는 그리지 않음", "글상자의 글은 그리지 않음", "기호 글꼴의 글자는 그리지 않음"
_ALIGNMENTS = {"center": "center", "right": "right", "end": "right"}

Paragraph = dict[str, object]


class PageIsFull(Exception):
    """Enough of the document is drawn."""


class Blocks(list[dict[str, object]]):
    """The paragraphs and tables of the page or of one cell, ``depth`` tables deep."""

    depth = 0


class Table:
    def __init__(self, layout: Layout, into: Blocks) -> None:
        self._layout, self._into = layout, into
        self.rows: list[list[dict[str, object]]] = []
        # WHY: format: a page of tables inside tables beyond any real one is drawn as the paragraphs that they hold.
        self._flat = into.depth >= _MAX_DEPTH
        if not self._flat:
            into.append({"rows": self.rows})

    def row(self) -> list[dict[str, object]]:
        self._layout.take()
        self.rows.append([])
        return self.rows[-1]

    def cell(self, row: list[dict[str, object]], colspan: int = 1, rowspan: int = 1) -> Blocks:
        self._layout.take()
        if self._flat:
            return self._into
        blocks = Blocks()
        blocks.depth = self._into.depth + 1
        row.append({"blocks": blocks, "colspan": min(max(colspan, 1), 100), "rowspan": min(max(rowspan, 1), 1_000)})
        return blocks


class Layout:
    def __init__(self) -> None:
        self.blocks = Blocks()
        self.notes: dict[str, None] = {}
        """What is said about the page, each once and in the order it was found."""
        self.cut = False
        self.beyond = ""
        """WHY: evidence: the words right behind the drawn ones, so that a secret that the end cuts in two is still known for one."""
        self.has_picture = False
        self._chars, self._items = MAX_CHARS, MAX_ITEMS
        self._deadline = time.monotonic() + MAX_SECONDS

    def paragraph(self, into: Blocks, align: str = "", heading: int = 0) -> Paragraph:
        """``align`` as the file names it; what is not centre or right is drawn from the left."""
        self.take()
        block: Paragraph = {"runs": [], "align": _ALIGNMENTS.get(align.lower(), ""), "heading": heading if 0 < heading < 7 else 0}
        if self._chars:
            into.append(block)
        else:
            self.beyond += "\n"
        return block

    def write(self, paragraph: Paragraph, text: str, marks: str = "") -> None:
        if not text:
            return
        # WHY: format: HWP and RTF store UTF-16, and a damaged file can hold half a character, which no answer can carry.
        text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        runs = paragraph["runs"]
        assert isinstance(runs, list)
        shown = text[: self._chars]
        if shown and runs and runs[-1][1] == marks != "g":
            runs[-1][0] += shown
        elif shown:
            runs.append([shown, marks])
        self._chars -= len(shown)
        self.beyond += text[len(shown) :][:_BEYOND]
        if len(self.beyond) >= _BEYOND:
            raise PageIsFull

    def picture(self, paragraph: Paragraph) -> None:
        self.has_picture = True
        self.write(paragraph, PICTURE, "g")

    def table(self, into: Blocks) -> Table:
        self.take()
        return Table(self, into if self._chars else Blocks())

    def text(self) -> str:
        """Everything that is drawn, a paragraph a line."""
        lines: list[str] = []
        waiting = list(reversed(self.blocks))
        while waiting:
            block = waiting.pop()
            if "rows" in block:
                waiting += [part for row in reversed(block["rows"]) for cell in reversed(row) for part in reversed(cell["blocks"])]  # type: ignore[call-overload]
            else:
                lines.append("".join(text for text, marks in block["runs"] if "g" not in marks))  # type: ignore[attr-defined]
        return "\n".join(lines)

    def take(self) -> None:
        self.tick()
        self._items -= 1
        if self._items < 0:
            raise PageIsFull

    def tick(self) -> None:
        """WHY: evidence: called for every element that is read, since a small file can hold millions that draw nothing."""
        in_time(self._deadline)
        raise_if_client_gone()


def marks(bold: object, italic: object, underline: object) -> str:
    return ("b" if bold else "") + ("i" if italic else "") + ("u" if underline else "")


def plain_layout(text: str, layout: Layout) -> None:
    """The lines of a format of which only the text is read."""
    for line in text.splitlines():
        layout.write(layout.paragraph(layout.blocks), line)
