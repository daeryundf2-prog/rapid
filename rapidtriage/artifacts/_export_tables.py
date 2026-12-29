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
    """The header and the rows under it. Text that breaks the reading raises ``csv.Error`` only after the rows before it, also
    while the header is sought. With ``errors``, a quote that never closes costs only its own record and is named there.

    Without ``keep_joined``, lines that a stray quote may have joined give a row without values and with their text beyond the header."""
    broken: list[csv.Error] = []

    def readable() -> Iterator[list[str | None]]:
        try:
            yield from csv.reader(lines) if errors is None else _csv_records(iter(lines), errors, keep_joined)
        except csv.Error as exc:
            broken.append(exc)

    def then_broken(rows: Iterator[list[str | None]]) -> Iterator[list[str | None]]:
        yield from rows
        if broken:
            raise broken[0]

    header, rows = _table(readable())
    return header, _records(header, then_broken(rows))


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


class _Table:
    """One table while it is read: its rows, the open row and cell, and the cells that reach into later rows."""

    def __init__(self) -> None:
        self.rows: list[list[str]] = []
        self.groups: list[tuple[int, list[str]]] = []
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

    def open_row(self) -> None:
        self.close_row()
        self.row = []
        self.rows.append(self.row)
        self.groups.append((1, []))

    def open_cell(self, attributes: Mapping[str, str | None]) -> None:
        self.close_cell()
        if self.row is None:
            # WHY: format: the HTML specification (13.2.6.4.13) opens a row for a cell that stands outside one.
            self.open_row()
        self.cell = []
        width = attributes.get("colspan") or "1"
        height = attributes.get("rowspan") or "1"
        self.span = max(1, int(width)) if width.isdecimal() and len(width) <= 3 else 1
        self.height = int(height) if height.isdecimal() and len(height) <= 5 else 1

    def close_cell(self) -> None:
        if self.cell is not None and self.row is not None:
            self._carry()
            text = "".join(self.cell).strip()
            deepest, labels = self.groups[-1]
            labels.extend([""] * (len(self.row) - len(labels)) + [text] * self.span)
            self.groups[-1] = max(deepest, self.height), labels
            for offset in range(self.span):
                value = text if not offset else ""
                if self.height != 1:
                    self.carried[len(self.row)] = self.height - 1, value
                self.row.append(value)
        self.cell = None

    def close_row(self) -> None:
        self.close_cell()
        self._carry(finish=True)
        self.row = None

    def close_section(self) -> None:
        self.close_row()
        self.carried.clear()

    def finished(self) -> list[list[str]]:
        """The rows, with a header that spans several rows as one: its lowest labels, each with its group where that names a column."""
        self.close_section()
        for index, (depth, labels) in enumerate(self.groups[:_TITLE_ROWS]):
            below = self.rows[index + 1 : index + depth]
            if depth == 1 and header_like(self.rows[index]):
                break
            if depth == 1 or not below or not header_like([*self.rows[index], *chain.from_iterable(below)]):
                continue
            header = list(self.rows[index])
            for cells in below:
                for place, label in enumerate(cells):
                    group = labels[place].strip() if place < len(labels) else ""
                    if not label.strip() or label.strip() == group:
                        continue
                    header.extend([""] * (place + 1 - len(header)))
                    header[place] = f"{group} {label.strip()}" if column(f"{group} {label}") else label
            return [*self.rows[:index], header, *self.rows[index + depth :]]
        return self.rows


class _Tables(HTMLParser):
    """The tables of a page. One inside a cell of another is read by itself and is also text of that cell."""

    def __init__(self) -> None:
        super().__init__()
        self.tables: list[_Table] = []
        self.open: list[_Table] = []
        self.unshown = 0

    def _break(self, separator: str = "\n") -> None:
        for table in self.open:
            if table.cell and not table.cell[-1].endswith("\n"):
                table.cell.append(separator)

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.unshown = 1
        if tag == "table":
            if self.open and self.open[-1].cell is None:
                self.open.pop().close_section()
            self.open.append(_Table())
            self.tables.append(self.open[-1])
        if not self.open:
            return
        table = self.open[-1]
        if tag == "tr":
            table.open_row()
        elif tag in {"th", "td"}:
            table.open_cell(dict(attrs))
        elif tag in {"tbody", "thead", "tfoot"}:
            table.close_section()
        if tag == "br":
            for outer in self.open:
                if outer.cell is not None:
                    outer.cell.append("\n")
        elif tag in {"p", "div", "li", "tr"}:
            self._break()
        elif tag in {"td", "th"}:
            self._break(" ")

    def handle_data(self, data):
        for table in () if self.unshown else self.open:
            if table.cell is not None:
                table.cell.append(data)

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.unshown = 0
        if not self.open:
            return
        if tag in {"p", "div", "li"}:
            self._break()
        table = self.open[-1]
        if tag in {"td", "th"}:
            table.close_cell()
        elif tag == "tr":
            table.close_row()
        elif tag in {"tbody", "thead", "tfoot"}:
            table.close_section()
        elif tag == "table":
            self.open.pop().close_section()


def html_rows(handle: TextIO) -> Iterator[Mapping[str, object]]:
    parser = _Tables()
    for block in iter(lambda: handle.read(65536), ""):
        parser.feed(block)
    parser.close()
    for table in parser.tables:
        header, rows = _table(iter(table.finished()))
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
