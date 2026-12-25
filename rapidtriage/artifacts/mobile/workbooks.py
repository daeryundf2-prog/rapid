"""Sheets of the XLSX reports that phone tools write, and which tool wrote a workbook."""

from __future__ import annotations

import datetime as dt
import re
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from ...core.safe_xml import safe_xml_fromstring
from .._shared import normalize_key, optional_text
from .constants import MAX_ROWS_PER_SOURCE

# WHY: format of the reports of Cellebrite Physical Analyzer: every sheet of evidence rows ends with these columns
# (SMS-Messages.xlsx of the public Digital Corpora Android 10 image).
_CELLEBRITE_COLUMNS = frozenset({"sourcefileinformation", "manuallydecoded"})
# WHY: format of the reports of MD-RED 3: one sheet lists the counts of all the others (present4n6.tistory.com/134).
_MD_RED_SHEET = "증거물 분석 정보"
# WHY: format: Excel counts days from this date, for every day after 1900-02-28.
_EXCEL_EPOCH = dt.datetime.fromisoformat("1899-12-30")
_WORKBOOK_INDEX = "xl/workbook.xml"
_HEADER_SEARCH_ROWS = 20
_MAX_WORKBOOK_INDEX_BYTES = 4 * 1024 * 1024


@dataclass
class ExportTable:
    """One table of an export: a whole CSV or JSON file, or a sheet with the row numbers the workbook shows."""

    name: str = ""
    columns: list[str] = field(default_factory=list)
    rows: list[dict[str, object]] = field(default_factory=list)
    row_numbers: list[int] = field(default_factory=list)
    row_count: int = 0


def _cell(column: str, value: object) -> object:
    if value is None:
        return ""
    if isinstance(value, dt.datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, (dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        seconds = int(value.total_seconds())
        return f"{seconds // 3600}:{seconds // 60 % 60:02}:{seconds % 60:02}"
    if isinstance(value, float):
        # WHY: format: Cellebrite stores a date as the bare day count of Excel, without a date style.
        if normalize_key(column).endswith("date") and 20_000 <= value < 80_000:
            return (_EXCEL_EPOCH + dt.timedelta(seconds=round(value * 86_400))).isoformat(sep=" ")
        return int(value) if value.is_integer() else value
    return value


def _header(cells: Sequence[object]) -> list[str]:
    names: list[str] = []
    for number, cell in enumerate(cells, 1):
        name = optional_text(cell).strip() or f"column {number}"
        names.append(f"{name} ({number})" if name in names else name)
    return names


def _is_header(cells: Iterable[object]) -> bool:
    written = [cell for cell in cells if cell not in (None, "")]
    return len(written) >= 2 and all(isinstance(cell, str) for cell in written)


def read_sheets(stream: BinaryIO, errors: list[str]) -> list[ExportTable]:
    """The tables of a workbook, below their title rows; a sheet that breaks keeps the rows before the break."""
    # WHY: importing openpyxl is slow, and most evidence has no workbook of a phone tool.
    from openpyxl import load_workbook

    tables: list[ExportTable] = []
    try:
        book = load_workbook(stream, read_only=True, data_only=True)
        for sheet in book.worksheets:
            table = ExportTable(sheet.title)
            tables.append(table)
            try:
                # WHY: format: the size a producer writes into the sheet may be smaller than the sheet.
                sheet.reset_dimensions()
                for number, cells in enumerate(sheet.iter_rows(values_only=True), 1):
                    if not table.columns:
                        if _is_header(cells):
                            table.columns = _header(cells)
                        elif number >= _HEADER_SEARCH_ROWS:
                            break
                        continue
                    if all(cell in (None, "") for cell in cells):
                        continue
                    table.row_count += 1
                    if len(table.rows) < MAX_ROWS_PER_SOURCE:
                        names = table.columns if len(cells) <= len(table.columns) else _header([*table.columns, *[""] * (len(cells) - len(table.columns))])
                        table.rows.append({name: _cell(name, cell) for name, cell in zip(names, cells, strict=False)})
                        table.row_numbers.append(number)
            except OSError:
                raise
            except Exception as exc:
                # WHY: openpyxl raises whatever a damaged sheet of the evidence makes it raise.
                errors.append(f"xlsx {sheet.title}: {type(exc).__name__}: {exc}")
    except OSError:
        raise
    except Exception as exc:
        errors.append(f"xlsx: {type(exc).__name__}: {exc}")
    return tables


def workbook_tool(path: Path) -> str:
    """``cellebrite`` or ``md-red`` when the workbook is a report of that tool; any other workbook is no phone export."""
    try:
        with zipfile.ZipFile(path) as archive:
            if archive.getinfo(_WORKBOOK_INDEX).file_size > _MAX_WORKBOOK_INDEX_BYTES:
                return ""
            index = safe_xml_fromstring(archive.read(_WORKBOOK_INDEX))
            names = {sheet.get("name") or "" for sheet in index.iterfind("./{*}sheets/{*}sheet")}
            if _MD_RED_SHEET in names:
                return "md-red"
            return "cellebrite" if _has_cellebrite_strings(archive) else ""
    except (OSError, KeyError, ValueError, RuntimeError, SyntaxError, zipfile.BadZipFile, NotImplementedError):
        return ""


def _has_cellebrite_strings(archive: zipfile.ZipFile) -> bool:
    parts = [name for name in archive.namelist() if name == "xl/sharedStrings.xml" or re.fullmatch(r"xl/worksheets/[^/]+\.xml", name)]
    # WHY: format: the column names stand at the start of the shared strings, or of a sheet that holds its own strings.
    for name in parts[:64]:
        with archive.open(name) as part:
            if is_cellebrite_header(part.read(256 * 1024).decode("utf-8", errors="replace")):
                return True
    return False


def is_cellebrite_header(text: str) -> bool:
    """Whether ``text`` holds the column names every evidence table of a Cellebrite report ends with."""
    compact = normalize_key(text)
    return all(column in compact for column in _CELLEBRITE_COLUMNS)
