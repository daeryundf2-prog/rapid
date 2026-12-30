"""How a document begins, for a small picture of it: its first sheet as cells, its first page as lines, or the picture stored in the file.

Nothing is calculated, no macro runs and nothing that the document links to is read."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from itertools import islice
from pathlib import Path

from .. import collection_index
from ..doc_text import OLE_SIGNATURE, decode_text_bytes
from ..doc_text.inflate import ZIP_MEMBER_ERRORS
from ..doc_text.ole import OleError, open_ole
from ..docs.content_kind import content_kind
from ..docs.extraction import (
    NATIVE_BINARY_EXTRACTORS,
    _extract_document_text,
    extract_redacted_text,
)
from ..docs.formats import HANCOM_OOXML_KINDS, SAME_FORMAT_KINDS, TextExtractionTooLarge
from ..docs.redaction import redact_document_text
from .page import docx_page, open_document_page
from .sheet import Sheet, TookTooLong, column_name
from .slide import first_ppt_slide, first_slide
from .stored_picture import stored_picture
from .xls import xls_first_sheet
from .xlsx import xlsx_first_sheet

__all__ = ["DOCUMENT_LOOK_EXTENSIONS", "TOOK_TOO_LONG", "Sheet", "document_look", "stored_picture"]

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
TOOK_TOO_LONG = "읽는 데 너무 오래 걸림"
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
        look.update(_drawn(path, named, kind, rows, columns))
    except TookTooLong:
        look["reason"] = TOOK_TOO_LONG
    except (TextExtractionTooLarge, MemoryError):
        look["reason"] = TOO_LARGE
    except (*ZIP_MEMBER_ERRORS, OleError, zipfile.LargeZipFile, LookupError, csv.Error, SyntaxError, RecursionError):
        look["reason"] = ENCRYPTED if _has_password(path) else UNREADABLE
    return look


def _is_ole(path: Path) -> bool:
    return collection_index.read_head(path, 8) == OLE_SIGNATURE


def _has_password(path: Path) -> bool:
    """WHY: format: [MS-OFFCRYPTO] an Office file with a password is an OLE container around the encrypted one, whatever its name."""
    try:
        return _is_ole(path) and open_ole(path).exists("EncryptedPackage")
    except (*ZIP_MEMBER_ERRORS, OleError):
        return False


def _known(kind: str) -> str:
    kind = SAME_FORMAT_KINDS.get(kind, kind)
    return HANCOM_OOXML_KINDS.get(kind, kind)


def _drawn(path: Path, named: str, kind: str, rows: int, columns: int) -> dict[str, object]:
    if kind == "pdf":
        return {"shape": "pdf"}
    if kind not in _DRAWN:
        return {"reason": "이 형식은 그리지 못함"}
    if path.stat().st_size == 0:
        return {"reason": "빈 파일"}
    if named in HANCOM_OOXML_KINDS and _is_ole(path) and not _has_password(path):
        # WHY: format: Hancom programs before 2014 wrote the binary format of Excel and PowerPoint under these names.
        kind = {"xlsx": "xls", "pptx": "ppt"}.get(kind, kind)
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
        withheld = _holds_secret(path, f"{title}\n{text}")
    elif kind in NATIVE_BINARY_EXTRACTORS:
        found = _extract_document_text(path, kind, max_input_bytes=MAX_INPUT_BYTES)
        text, title, withheld = found.text, "", _holds_secret(path, found.text)
        reason = ENCRYPTED if found.encrypted or _has_password(path) else EMPTY if found.status in ("ok", "no-text") else UNREADABLE
        note = "암호가 걸려 있어 따로 저장된 앞부분만 보임" if found.encrypted else found.reason
    else:
        text, withheld = extract_redacted_text(path, kind, max_input_bytes=MAX_INPUT_BYTES)
        title = reason = note = ""
        if not withheld and kind in ("docx", "odp", "odt"):
            text, title, note = docx_page(path) if kind == "docx" else open_document_page(path)
            # WHY: evidence: here the parts of a word stand together, in the text above they can be apart.
            withheld = _holds_secret(path, f"{title}\n{text}")
    if withheld:
        # WHY: evidence: the picture that the file has of itself would show the secret too.
        return {"reason": WITHHELD}
    lines = _lines(text)
    if not lines and not title and not picture:
        return {"reason": reason or EMPTY}
    return {"shape": shape, "title": title[:LINE_CHARS], "lines": lines, "picture": picture, "note": note}


def _holds_secret(path: Path, text: str) -> bool:
    return redact_document_text(path, text) != text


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
    if _holds_secret(path, shown):
        return {"reason": WITHHELD}
    return {
        "shape": "sheet",
        "sheet": sheet.name,
        "columns": [column_name(at) for at in sheet.columns],
        "rows": [{"number": number, "cells": [cell[:CELL_CHARS] for cell in cells]} for number, cells in sheet.rows],
        "note": sheet.note(),
    }


def _divider(text: str) -> str:
    """WHY: format: the text does not say what parts its columns. It is what parts the first row, and then most rows into as many;
    of two that do, a semicolon goes before a comma only where every comma stands inside a number."""
    best, kept = ",", (False, 0)
    for mark in "\t|,;" if re.search(r"(?<!\d),|,(?!\d)", text[:8_192]) else "\t|;,":
        sample = [len(cells) for cells in islice(csv.reader(io.StringIO(text[:8_192], newline=None), delimiter=mark), 20) if cells]
        width = sample[0] if sample else 0
        score = (width > 1, sum(found == width for found in sample) if width > 1 else sum(found > 1 for found in sample))
        if score > kept:
            best, kept = mark, score
    return best


def _csv_sheet(path: Path, kind: str, rows: int, columns: int) -> Sheet:
    with collection_index.open_content(path) as stream:
        head = stream.read(262_144)
        cut = bool(stream.read(1))
    text = decode_text_bytes(head[: head.rfind(b"\n") + 1] if cut and b"\n" in head else head)
    divider = "\t" if kind == "tsv" else _divider(text)
    if (said := re.match(r"\ufeff?sep=([^\r\n])[\r\n]+", text)) is not None:
        # WHY: format: Excel takes the divider from such a first line and does not show the line.
        divider, text = said[1], text[said.end() :]
    found = []
    for number, cells in enumerate(csv.reader(io.StringIO(text, newline=None), delimiter=divider), start=1):
        if number > rows:
            break
        found.append((number, [*cells[:columns], *[""] * (columns - len(cells))]))
    return Sheet("", list(range(columns)), found)
