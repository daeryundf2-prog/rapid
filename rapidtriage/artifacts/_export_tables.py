"""Read flat worksheets and HTML tables without executing formulas or following links."""

from __future__ import annotations

import csv
import datetime as dt
import zipfile
from collections import Counter, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from html.parser import HTMLParser
from itertools import chain
from typing import BinaryIO, TextIO

from ._export_columns import column, header_like
from ._shared import CSV_EXTRA_FIELDS_KEY, normalize_key

TABLE_SUFFIXES = {".xlsx", ".htm", ".html"}
_MAX_EXPANDED = 128 * 1024 * 1024
_TITLE_ROWS = 10


def _table(rows: Iterator[list[str | None]]) -> tuple[list[str], Iterator[list[str | None]]]:
    """The header, which can stand below a title, the name of the tool or the period, and the rows under it."""
    above: list[list[str]] = []
    widest = 0
    for cells in rows:
        filled = [cell for cell in cells if cell and cell.strip()]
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


def csv_table(
    lines: Iterable[str], errors: list[str] | None = None, *, keep_joined: bool = True
) -> tuple[list[str], Iterator[Mapping[str, object]]]:
    """The header and the rows under it. With ``errors``, a quote that never closes costs only its own record and is named there.

    Without ``keep_joined``, lines that a stray quote may have joined give a row without values and with their text beyond the header."""
    header, rows = _table(csv.reader(lines) if errors is None else _csv_records(iter(lines), errors, keep_joined))
    return header, _records(header, rows)


def _csv_records(handle: Iterator[str], errors: list[str], keep_joined: bool) -> Iterator[list[str | None]]:
    """The records of a CSV file. A cell whose quote never closes ends before the next line that is a record of its own.

    WHY: a lenient CSV reader puts every message after an unclosed quote into the cell of the sender before it, and a
    strict one stops at the first quote an export left unescaped inside a text (``"he said "hi" to me"``), which loses
    the rest of the evidence. The records such a quote does not cross are read as the lenient reader reads them.
    """
    pending: deque[str] = deque()
    taken: list[str] = []
    number = 1
    widths: Counter[int] = Counter()

    unreadable = False

    def lines() -> Iterator[str]:
        nonlocal unreadable
        while True:
            try:
                line = pending.popleft() if pending else next(handle, None)
            except csv.Error:
                unreadable = True
                raise
            if line is None:
                return
            taken.append(line)
            yield line

    reader = csv.reader(lines(), strict=True)
    while True:
        try:
            cells = next(reader, None)
        except csv.Error as exc:
            if unreadable:
                # WHY: evidence completeness: header discovery may still hold complete rows when the next line fails.
                errors.append(f"csv: {exc}")
                return
            unclosed = str(exc) == "unexpected end of data"
            pending.extendleft(reversed(taken))
            taken.clear()
            failure: csv.Error | None = None
            try:
                cells = next(csv.reader(lines()), [])
            except csv.Error as lenient:
                failure = lenient
            # WHY: evidence: the title above a table is narrower than its records.
            width = widths.most_common(1)[0][0] if widths else 0
            end = next((index for index in range(1, len(taken)) if _is_whole_record(taken[index], width)), 0)
            if end:
                pending.extendleft(reversed(taken[end:]))
                del taken[end:]
                cells = next(csv.reader([*taken[:-1], taken[-1].rstrip("\r\n")]))
                errors.append(f"csv: line {number}: a quoted cell never closes, line {number + end} is read as the next record")
            elif failure:
                errors.append(f"csv: line {number}: {failure}")
                return
            elif unclosed:
                errors.append(f"csv: line {number}: a quoted cell does not close before the end of the file")
            if not keep_joined and len(taken) > 1:
                # WHY: cells of two records under the names of one would attribute the evidence of one account to another.
                cells = [None] * width + ["".join(taken)]
            reader = csv.reader(lines(), strict=True)
        if cells is None:
            return
        if len(cells) > 1:
            widths[len(cells)] += 1
        number += len(taken)
        taken.clear()
        yield cells


def _is_whole_record(line: str, width: int) -> bool:
    if width < 2 or line.count('"') % 2:
        return False
    try:
        return len(next(csv.reader([line], strict=True), [])) == width
    except csv.Error:
        return False


def _records(header: list[str], rows: Iterable[Sequence[object]]) -> Iterator[Mapping[str, object]]:
    names, repeated = _distinct_headers(header)
    for cells in rows:
        if not cells:
            continue
        row: dict[str, object] = dict.fromkeys(names)
        row.update(zip(names, cells, strict=False))
        if len(cells) > len(names):
            row[CSV_EXTRA_FIELDS_KEY] = cells[len(names):]
        for name, columns in repeated:
            row[name] = next((value for key in reversed(columns) if (value := row.get(key)) is not None and str(value).strip()), "")
        yield row


def distinct_columns(row: Mapping[str, object]) -> Mapping[str, object]:
    """``row`` with a column of its own for each of the names that read as one."""
    return next(_records(list(row), [list(row.values())]))


def _text(value: object) -> str:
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
                header, rows = _table([_text(value) for value in cells] for cells in sheet.values)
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
        self.span = 1

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.depth += 1
            if self.depth == 1:
                self.tables.append([])
        if self.depth != 1:
            return
        if tag == "tr":
            self.row = []
            self.tables[-1].append(self.row)
        elif tag in {"th", "td"} and self.row is not None:
            self.handle_endtag("td")
            self.cell = []
            span = dict(attrs).get("colspan") or "1"
            self.span = int(span) if span.isdecimal() and len(span) <= 3 else 1
        elif tag == "br" and self.cell is not None:
            self.cell.append("\n")

    def handle_data(self, data):
        if self.depth == 1 and self.cell is not None:
            self.cell.append(data)

    def handle_endtag(self, tag):
        if self.depth == 1 and tag in {"td", "th", "tr", "table"}:
            if self.cell is not None and self.row is not None:
                self.row.append("".join(self.cell))
                self.row.extend([""] * (self.span - 1))
            self.cell = None
            if tag in {"tr", "table"}:
                self.row = None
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
