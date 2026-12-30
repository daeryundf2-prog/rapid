"""How a document begins, for a small picture of it: its first sheet as cells, its first page as lines, or the picture stored in the file.

Nothing is calculated, no macro runs and nothing that the document links to is read."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from pathlib import Path

from .. import collection_index
from ..doc_text import OLE_SIGNATURE, decode_text_bytes
from ..doc_text.inflate import ZIP_MEMBER_ERRORS
from ..doc_text.ole import OleError
from ..docs.content_kind import content_kind
from ..docs.extraction import extract_document_text
from ..docs.formats import HANCOM_OOXML_KINDS, SAME_FORMAT_KINDS, TextExtractionTooLarge
from ..docs.redaction import redact_document_text
from .sheet import Sheet, column_name
from .slide import first_ppt_slide, first_slide
from .stored_picture import stored_picture
from .xls import xls_first_sheet
from .xlsx import xlsx_first_sheet

__all__ = ["DOCUMENT_LOOK_EXTENSIONS", "MAX_INPUT_BYTES", "Sheet", "document_look", "stored_picture"]

MAX_INPUT_BYTES = 30_000_000
PAGE_LINES, PAGE_CHARS, LINE_CHARS = 48, 2_400, 160
CELL_CHARS = 80
_SHEET_KINDS = frozenset({"csv", "tsv", "xls", "xlsx"})
_SLIDE_KINDS = frozenset({"odp", "ppt", "pptx"})
_PAGE_KINDS = frozenset({"doc", "docx", "hwp", "hwpx", "odt", "rtf", "txt", "html"})
_DRAWN = _SHEET_KINDS | _SLIDE_KINDS | _PAGE_KINDS | {"ods", "pdf"}
# WHY: evidence: the cookies and logs of a Windows PC are thousands of plain text files, among which no document would be seen.
_NOT_ASKED = frozenset({"html", "txt"})
DOCUMENT_LOOK_EXTENSIONS = frozenset((_DRAWN - _NOT_ASKED) | set(HANCOM_OOXML_KINDS) | {name for name, kind in SAME_FORMAT_KINDS.items() if kind in _DRAWN})
"""The names whose files are drawn; a web page is drawn only when it has the name of a document."""
_NAMES = {
    "csv": "CSV", "doc": "워드", "docx": "워드", "eml": "메일", "html": "웹 페이지", "hwp": "한글", "hwpx": "한글", "msg": "메일",
    "odp": "슬라이드(ODP)", "ods": "표(ODS)", "odt": "문서(ODT)", "pdf": "PDF", "ppt": "파워포인트", "pptx": "파워포인트", "rtf": "RTF",
    "tsv": "TSV", "txt": "글", "xls": "엑셀", "xlsb": "엑셀(XLSB)", "xlsx": "엑셀", "7z": "압축 파일", "rar": "압축 파일", "zip": "압축 파일",
}  # fmt: skip
WITHHELD = "비밀값으로 보이는 내용이 있어 그리지 않음"
TOO_LARGE = "파일이 너무 큼"
UNREADABLE = "파일이 깨졌거나 읽을 수 없는 형식"
ENCRYPTED = "암호가 걸린 문서"
EMPTY = "보여 줄 글자가 없음"


def document_look(path: Path, *, rows: int, columns: int) -> dict[str, object]:
    """``shape`` (``sheet``, ``page``, ``slide``, ``pdf`` or ``none`` with a ``reason``) and what is drawn in it.

    ``kind`` is the format the content has, and ``mismatch`` whether the name says another one."""
    named = path.suffix.lower().lstrip(".")
    said = _known(named)
    kind = _known(content_kind(path, named))
    look: dict[str, object] = {"kind": kind, "kind_name": _NAMES.get(kind, kind.upper()), "mismatch": kind != said, "named": named, "shape": "none", "reason": ""}
    try:
        look.update(_drawn(path, kind, rows, columns))
    except (TextExtractionTooLarge, MemoryError):
        look["reason"] = TOO_LARGE
    except (*ZIP_MEMBER_ERRORS, OleError, zipfile.LargeZipFile, SyntaxError, RecursionError):
        # WHY: evidence: an Office file that is an OLE container is one with a password.
        look["reason"] = ENCRYPTED if kind in ("docx", "pptx", "xlsx") and collection_index.read_head(path, 8) == OLE_SIGNATURE else UNREADABLE
    return look


def _known(kind: str) -> str:
    kind = SAME_FORMAT_KINDS.get(kind, kind)
    return HANCOM_OOXML_KINDS.get(kind, kind)


def _drawn(path: Path, kind: str, rows: int, columns: int) -> dict[str, object]:
    if kind == "pdf":
        return {"shape": "pdf"}
    if kind not in _DRAWN:
        return {"reason": "이 형식은 그리지 못함"}
    if kind == "xlsx":
        return _sheet(path, xlsx_first_sheet(path, rows=rows, columns=columns))
    if path.stat().st_size > MAX_INPUT_BYTES and kind not in ("csv", "tsv"):
        return {"reason": TOO_LARGE}
    if kind == "xls":
        return _sheet(path, xls_first_sheet(path, rows=rows, columns=columns))
    if kind in ("csv", "tsv"):
        return _sheet(path, _csv_sheet(path, kind, rows, columns))
    picture = stored_picture(path, kind) is not None
    shape = "slide" if kind in _SLIDE_KINDS else "page"
    if kind in ("ppt", "pptx"):
        slide = first_slide(path) if kind == "pptx" else first_ppt_slide(path)
        text, title, reason, note = slide.text, slide.title, ENCRYPTED if slide.encrypted else "", slide.note
    else:
        found = extract_document_text(path, kind, max_input_bytes=MAX_INPUT_BYTES)
        text, title, note = found.text, "", ""
        reason = ENCRYPTED if found.encrypted else "" if text.strip() else found.reason or EMPTY
    if redact_document_text(path, f"{title}\n{text}") != f"{title}\n{text}":
        return {"reason": WITHHELD}
    lines = _lines(text)
    if not lines and not title and not picture:
        return {"reason": reason or EMPTY}
    return {"shape": shape, "title": title[:LINE_CHARS], "lines": lines, "picture": picture, "note": note}


def _lines(text: str) -> list[str]:
    lines: list[str] = []
    left = PAGE_CHARS
    for line in re.split(r"[\r\n\f\v]+", text[: 20 * PAGE_CHARS]):
        shown = re.sub(r"\s+", " ", line).strip()[:LINE_CHARS]
        if shown:
            lines.append(shown)
            left -= len(shown)
        if left <= 0 or len(lines) >= PAGE_LINES:
            break
    return lines


def _sheet(path: Path, sheet: Sheet) -> dict[str, object]:
    if sheet.encrypted:
        return {"reason": ENCRYPTED}
    shown = "\n".join("\t".join(cells) for _number, cells in sheet.rows)
    if redact_document_text(path, shown) != shown:
        return {"reason": WITHHELD}
    return {
        "shape": "sheet",
        "sheet": sheet.name,
        "columns": [column_name(at) for at in sheet.columns],
        "rows": [{"number": number, "cells": [cell[:CELL_CHARS] for cell in cells]} for number, cells in sheet.rows],
        "note": sheet.note(),
    }


def _csv_sheet(path: Path, kind: str, rows: int, columns: int) -> Sheet:
    with collection_index.open_content(path) as stream:
        head = stream.read(262_144)
        cut = bool(stream.read(1))
    text = decode_text_bytes(head[: head.rfind(b"\n") + 1] if cut and b"\n" in head else head)
    try:
        dialect: type[csv.Dialect] | csv.Dialect = csv.excel_tab if kind == "tsv" else csv.Sniffer().sniff(text[:8_192], ",;\t|")
    except csv.Error:
        dialect = csv.excel
    found = []
    for number, cells in enumerate(csv.reader(io.StringIO(text), dialect), start=1):
        if number > rows:
            break
        found.append((number, [*cells[:columns], *[""] * (columns - len(cells))]))
    return Sheet("", list(range(columns)), found)
