"""Read flat worksheets and HTML tables without executing formulas or following links."""

from __future__ import annotations

import csv
import datetime as dt
import zipfile
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing
from html.parser import HTMLParser
from itertools import chain
from typing import BinaryIO, TextIO

from ._export_columns import column, header_like
from ._shared import CSV_EXTRA_FIELDS_KEY, normalize_key

TABLE_SUFFIXES = {".xlsx", ".htm", ".html"}
_MAX_EXPANDED = 128 * 1024 * 1024
_TITLE_ROWS = 10


def _table(rows: Iterator[list[str]]) -> tuple[list[str], Iterator[list[str]]]:
    """The header, which can stand below a title, the name of the tool or the period, and the rows under it."""
    above: list[list[str]] = []
    widest = 0
    for cells in rows:
        filled = [cell for cell in cells if cell.strip()]
        if not filled:
            continue
        # WHY: evidence: a row of an ordinary table is as wide as its header, so only a wider row of known column names is the header.
        if len(filled) > widest and (not above or header_like(cells)):
            if header_like(cells):
                return cells, rows
        elif len(above) == 1 and len(filled) == 1 and column(filled[0]) and not any(map(column, above[0])):
            return cells, rows
        above.append(cells)
        widest = max(widest, len(filled))
        if len(above) > _TITLE_ROWS:
            break
    return (above[0], chain(above[1:], rows)) if above else ([], rows)


def csv_table(lines: Iterable[str]) -> tuple[list[str], Iterator[Mapping[str, object]]]:
    header, rows = _table(csv.reader(lines))
    return header, _records(header, rows)


def _records(header: list[str], rows: Iterable[list[str]]) -> Iterator[Mapping[str, object]]:
    names, repeated = _distinct_headers(header)
    for cells in rows:
        if not cells:
            continue
        row: dict[str, object] = dict.fromkeys(names)
        row.update(zip(names, cells, strict=False))
        if len(cells) > len(names):
            row[CSV_EXTRA_FIELDS_KEY] = cells[len(names):]
        for name, columns in repeated:
            row[name] = next((value for key in reversed(columns) if isinstance(value := row.get(key), str) and value.strip()), "")
        yield row


def _text(cell) -> str:
    value = cell.value
    if isinstance(value, dt.datetime) and value.time() == dt.time():
        from openpyxl.styles.numbers import is_datetime

        if is_datetime(cell.number_format.lower()) == "date":
            return value.date().isoformat()
    if isinstance(value, dt.timedelta):
        seconds = value.total_seconds()
        return str(int(seconds)) if seconds.is_integer() else str(seconds)
    return "" if value is None else str(value)


def worksheet_rows(stream: BinaryIO, errors: list[str]) -> Iterator[Mapping[str, object]]:
    from openpyxl import load_workbook

    try:
        with zipfile.ZipFile(stream) as archive:
            if sum(part.file_size for part in archive.infolist()) > _MAX_EXPANDED:
                errors.append("xlsx: expanded workbook exceeds 128 MiB")
                return
        with closing(load_workbook(stream, read_only=True, data_only=True, keep_links=False)) as book:
            for sheet in book.worksheets:
                sheet.reset_dimensions()
                header, rows = _table([_text(cell) for cell in cells] for cells in sheet.iter_rows())
                yield from _records(header, rows)
    except Exception as exc:
        errors.append(f"xlsx: {type(exc).__name__}: {exc}")


class _Tables(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[list[list[str]]] = []
        self.depth = 0
        self.row: list[str] | None = None
        self.cell: list[str] | None = None
        self.span = self.height = 1
        self.carried: dict[int, tuple[int, str]] = {}

    def _carry(self, *, finish: bool = False) -> None:
        if self.row is None:
            return
        last = max(self.carried, default=-1) if finish else -1
        while self.carried:
            index = len(self.row)
            if index not in self.carried:
                if index > last:
                    break
                self.row.append("")
                continue
            remaining, text = self.carried.pop(index)
            self.row.append(text)
            if remaining != 1:
                self.carried[index] = remaining - 1, text

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.tables.append([])
                self.carried.clear()
        if self.depth != 1:
            return
        if tag == "tr":
            self.handle_endtag("tr")
            self.row = []
            self.tables[-1].append(self.row)
        elif tag in {"th", "td"} and self.row is not None:
            self.handle_endtag("td")
            self.cell = []
            attributes = dict(attrs)
            width = attributes.get("colspan") or "1"
            height = attributes.get("rowspan") or "1"
            self.span = max(1, int(width)) if width.isdecimal() and len(width) <= 3 else 1
            self.height = int(height) if height.isdecimal() and len(height) <= 5 else 1
        elif tag == "br" and self.cell is not None:
            self.cell.append("\n")

    def handle_data(self, data):
        if self.depth == 1 and self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if self.depth == 1 and tag in {"td", "th", "tr", "table"}:
            if self.cell is not None and self.row is not None:
                self._carry()
                text = "".join(self.cell)
                for offset in range(self.span):
                    value = text if not offset else ""
                    if self.height != 1:
                        self.carried[len(self.row)] = self.height - 1, value
                    self.row.append(value)
            self.cell = None
            if tag in {"tr", "table"}:
                self._carry(finish=True)
                self.row = None
        if self.depth == 1 and tag in {"tbody", "thead", "tfoot"}:
            self.handle_endtag("tr")
            self.carried.clear()
        if tag == "table" and self.depth:
            self.depth -= 1


def html_rows(handle: TextIO) -> Iterator[Mapping[str, object]]:
    parser = _Tables()
    for block in iter(lambda: handle.read(65536), ""):
        parser.feed(block)
    parser.close()
    for table in parser.tables:
        header, rows = _table(iter(table))
        yield from _records(header, rows)


def _distinct_headers(headers: list[str]) -> tuple[list[str], list[tuple[str, list[str]]]]:
    """``headers`` with ``<name> column <number>`` for each header of a repeated name, and ``(name, its columns)``.

    Names repeat when the collector reads them as one: ``Phone,Phone``, ``E-mail,Email``.
    """
    places: dict[str, list[int]] = {}
    for index, name in enumerate(headers):
        places.setdefault(normalize_key(name), []).append(index)
    distinct, repeated = list(headers), []
    for key, indexes in places.items():
        own = [f"{headers[index]} column {index + 1}".strip() for index in indexes]
        if len(indexes) > 1:
            if key:
                repeated.append((headers[indexes[0]], own))
        elif headers[indexes[0]] != CSV_EXTRA_FIELDS_KEY:
            continue
        for index, name in zip(indexes, own, strict=True):
            while normalize_key(name) in places:
                name += " again"
            own[indexes.index(index)] = distinct[index] = name
    return distinct, repeated
