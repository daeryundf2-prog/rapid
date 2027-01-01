"""How a document looks beside its text: its first pages with their formatting, every slide, or one of its sheets."""

from __future__ import annotations

import zipfile
from collections.abc import Callable
from functools import partial
from pathlib import Path

from .. import collection_index
from ..doc_text import read_document_bytes
from ..docs.extraction import NATIVE_BINARY_EXTRACTORS, extract_redacted_text
from .hancom_layout import draw_hwp, draw_hwpx
from .layout import Layout, PageIsFull, plain_layout
from .look import (
    EMPTY,
    ENCRYPTED,
    MAX_INPUT_BYTES,
    NOT_DRAWN,
    NOTHING,
    TOO_LARGE,
    WITHHELD,
    answered,
    binary_text,
    csv_sheet,
    holds_secret,
    sheet_holds_secret,
    sheet_look,
    stored_kind,
)
from .open_layout import draw_odt
from .page import open_document_slides
from .rtf_layout import draw_rtf
from .sheet import Sheet
from .slide import MAX_SLIDES, Slide, ppt_slides, pptx_slides
from .word_layout import draw_docx
from .xls import xls_sheet
from .xlsx import xlsx_sheet

CELL_CHARS = 400
ROWS_BEYOND = 20
"""WHY: evidence: rows read behind the drawn ones, so that a secret written down a column is known also where the drawing ends inside it."""
SLIDE_LINES, SLIDE_CHARS = 80, 4_000
_ZIPPED: dict[str, Callable[[zipfile.ZipFile, Layout], None]] = {"docx": draw_docx, "hwpx": draw_hwpx, "odt": draw_odt}
_TEXT_ONLY = "이 형식은 글자만 읽음(굵기, 맞춤, 표 없음)"


def document_pane(path: Path, *, sheet: int | None, rows: int, columns: int) -> dict[str, object]:
    """Like :func:`document_look`, with ``blocks`` for a page, ``slides``, or a ``sheet`` with the names of all ``sheets``.

    ``more`` says that the document goes on behind what is drawn."""
    return answered(path, lambda named, kind: _drawn(path, named, kind, sheet, rows, columns))


def _drawn(path: Path, named: str, kind: str, sheet: int | None, rows: int, columns: int) -> dict[str, object]:
    size = path.stat().st_size
    if size == 0:
        return {"reason": NOTHING}
    kind = stored_kind(path, named, kind)
    if size > MAX_INPUT_BYTES and kind not in ("csv", "tsv", "xlsx"):
        return {"reason": TOO_LARGE}
    match kind:
        case "xlsx" | "xls":
            read = partial(xlsx_sheet if kind == "xlsx" else xls_sheet, path, rows=rows + ROWS_BEYOND, columns=columns)
            try:
                found = read(wanted=sheet)
            except KeyError:
                if sheet is not None:
                    raise
                # WHY: evidence: a workbook can hide every sheet; the first is drawn then, and marked as hidden.
                found = read(wanted=0)
            return _sheet(path, found, rows)
        case "csv" | "tsv":
            return _sheet(path, csv_sheet(path, kind, rows + ROWS_BEYOND, columns), rows)
        case "pptx" | "ppt":
            slides, count = (pptx_slides if kind == "pptx" else ppt_slides)(path)
            return _slides(path, slides, count)
        case "odp":
            pages, count = open_document_slides(path, MAX_SLIDES)
            return _slides(path, [Slide(page.title, page.text, hidden=hidden, picture=picture) for page, hidden, picture in pages], count)
        case "docx" | "hwpx" | "odt" | "rtf" | "hwp" | "doc":
            return _page(path, kind)
    return {"reason": NOT_DRAWN}


def _sheet(path: Path, sheet: Sheet, rows: int) -> dict[str, object]:
    more = sheet.goes_on or len(sheet.rows) > rows
    withheld = more and sheet_holds_secret(path, sheet)
    del sheet.rows[rows:]
    look = {"reason": WITHHELD} if withheld else sheet_look(path, sheet, CELL_CHARS, "…")
    if "note" in look:
        others = f"차트나 매크로 시트 {sheet.others}개는 그리지 않음" if sheet.others else ""
        cut = f"긴 칸은 앞 {CELL_CHARS}자만 보임(… 표시)" if any(len(cell) > CELL_CHARS for _number, cells in sheet.rows for cell in cells) else ""
        look["note"] = ", ".join(filter(None, [str(look["note"]), others, cut]))
    return {**look, "more": more, "at": sheet.at, "sheets": [{"name": name, "hidden": hidden} for name, hidden in sheet.listed]}


def _slides(path: Path, slides: list[Slide], count: int) -> dict[str, object]:
    if any(slide.encrypted for slide in slides):
        return {"reason": ENCRYPTED}
    if not slides:
        return {"reason": EMPTY}
    if holds_secret(path, "\n".join(f"{slide.title}\n{slide.text}" for slide in slides)):
        return {"reason": WITHHELD}
    shown = []
    for slide in slides:
        lines = [line.strip() for line in slide.text.splitlines() if line.strip()]
        kept = "\n".join(lines[:SLIDE_LINES])[:SLIDE_CHARS]
        shown.append({"title": slide.title[:SLIDE_CHARS], "lines": kept.split("\n") if kept else [], "hidden": slide.hidden, "picture": slide.picture, "cut": kept != "\n".join(lines)})
    return {"shape": "slides", "slides": shown, "count": count, "more": count > len(slides)}


def _page(path: Path, kind: str) -> dict[str, object]:
    layout = Layout()
    if kind in NATIVE_BINARY_EXTRACTORS:
        text, reason, note = binary_text(path, kind)
        withheld = holds_secret(path, text)
    else:
        text, withheld = extract_redacted_text(path, kind, max_input_bytes=MAX_INPUT_BYTES)
        reason, note = EMPTY, ""
    said = ""
    if withheld:
        return {"reason": WITHHELD}
    try:
        if reason == ENCRYPTED:
            said, layout.cut = note, True
            plain_layout(text, layout)
        elif draw := _ZIPPED.get(kind):
            with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
                draw(archive, layout)
        elif kind == "rtf":
            draw_rtf(read_document_bytes(path), layout)
        elif kind == "hwp":
            draw_hwp(path, layout)
        else:
            said = note
            layout.notes[_TEXT_ONLY] = None
            plain_layout(text, layout)
    except PageIsFull:
        layout.cut = True
    layout.cut = layout.cut or bool(layout.beyond.strip())
    drawn = layout.text()
    # WHY: evidence: here the parts of a word stand together, in the text they can be apart.
    if holds_secret(path, drawn + layout.beyond):
        return {"reason": WITHHELD}
    if not drawn.strip() and not layout.has_picture:
        return {"reason": f"{reason}({', '.join(layout.notes)})" if layout.notes and reason == EMPTY else reason}
    return {"shape": "page", "blocks": layout.blocks, "more": layout.cut, "note": ", ".join(filter(None, [said, *layout.notes]))}
