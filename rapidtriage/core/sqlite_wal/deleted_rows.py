"""Rows deleted from a SQLite database whose bytes are still in the file.

SQLite removes a row by unlinking its cell. The bytes stay in the page (a freeblock, or the unallocated space between the
cell pointers and the cells) or on a page of the freelist until something else is stored there (SQLite file format, 1.5
"The Freelist", 1.6 "B-tree Pages", 2.1 "Record Format"). A freed cell can lose its first four bytes to the freeblock
header; its values are often still whole and the row is then given as a partial one.

WHY: evidence: free space also holds remains of other tables, of indexes and of rows that still exist. A row is given
only when its bytes form exactly one record of the table: lengths that add up, the shortest form of every number and
length, a type each column can hold, valid text, and a neighbour or page structure that shows where the cell starts.
Whatever leaves a choice is counted and not shown, and so is a copy of a row that still exists.
"""

from __future__ import annotations

import math
import mmap
import re
import sqlite3
import struct
import unicodedata
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path

from ..sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from .btree import read_sqlite_varint, sqlite_local_payload_size, sqlite_signed_rowid
from .schema import sqlite_header_fields, sqlite_header_text_encoding

DELETED_ROWS_PARSER_VERSION = "sqlite-deleted-rows-v1"

MAX_DATABASE_BYTES = 1 << 30
MAX_ROWS = 20_000
MAX_COMPARED_ROWS = 2_000_000
"""Rows of one table read to tell whether the content of a deleted row still exists under another number."""
MAX_COLUMNS = 100
MAX_SHOWN_TEXT = 2_000
_TYPE_SAMPLE_ROWS = 5_000

DELETED, OLDER_VERSION, DELETED_OR_CHANGED = "deleted", "older-version", "deleted-or-changed"
IN_FREEBLOCK, IN_UNALLOCATED, ON_FREE_PAGE = "freeblock", "unallocated", "free-page"
ROWID = "rowid"

_LEAF, _INTERIOR = 0x0D, 0x05
_INTEGER_BYTES = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}
_INTEGER_TYPES = {size: serial for serial, size in _INTEGER_BYTES.items()}
_NULL, _INTEGER, _REAL, _TEXT, _BLOB = "null", "integer", "real", "text", "blob"
_CLASS_PATTERNS = {
    _NULL: rb"\x00",
    _INTEGER: rb"[\x01-\x06\x08\x09]",
    _REAL: rb"\x07",
    _TEXT: rb"(?:[\x0d\x0f-\x7f]|[\x81-\xff][\x00-\x7f]|[\x81-\xff][\x80-\xff][\x00-\x7f]|[\x81-\xff][\x80-\xff]{2}[\x00-\x7f])",
    _BLOB: rb"(?:[\x0c\x0e-\x7e]|[\x81-\xff][\x00-\x7f]|[\x81-\xff][\x80-\xff][\x00-\x7f]|[\x81-\xff][\x80-\xff]{2}[\x00-\x7f])",
}
_NUMBER_TEXT = re.compile(r"\s*[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\s*\Z")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_BINARY = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
# WHY: format: SQLite has no type for a time; columns declared so hold text or numbers.
_TIME_TYPE = re.compile(r"date|time", re.IGNORECASE)

Value = None | int | float | str | bytes


@dataclass(frozen=True)
class DeletedRow:
    """One row, or what is left of it."""

    tables: tuple[str, ...]
    """The table it is of; several when the row fits more than one and nothing tells which."""
    by_page: bool
    """The page still belongs to the table; else the table is the one whose columns fit."""
    rowid: int | None
    values: Mapping[str, Value]
    lost: tuple[str, ...]
    """Columns, or ``rowid``, whose value is overwritten or on a page that cannot be tied to the row."""
    page: int
    offset: int
    """Where the cell starts in the database file."""
    place: str
    state: str = DELETED
    same_content_rowid: int | None = None
    """A present row of the table with the same values under another number."""

    @property
    def partial(self) -> bool:
        return bool(self.lost)

    def facts(self) -> dict[str, object]:
        """Everything but the values, for a result row."""
        return {
            "table_name": self.tables[0] if len(self.tables) == 1 else "",
            "possible_tables": list(self.tables) if len(self.tables) > 1 else [],
            "table_basis": "page-owner" if self.by_page else "structure",
            "deleted_row_state": self.state,
            "row_complete": not self.lost,
            "lost_columns": list(self.lost),
            "rowid": self.rowid,
            "same_content_rowid": self.same_content_rowid,
            "found_in": self.place,
            "page_number": self.page,
            "source_offset": self.offset,
        }


@dataclass
class DeletedRows:
    rows: list[DeletedRow] = field(default_factory=list)
    status: str = "read"
    still_present: int = 0
    """Remains of rows that exist unchanged."""
    unclear: int = 0
    """Remains that look like a row but leave a choice."""
    limits_ko: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class _Column:
    name: str
    classes: frozenset[str]
    affinity: str
    alias: bool


@dataclass(frozen=True)
class _Table:
    name: str
    columns: tuple[_Column, ...]
    lengths: tuple[int, ...]
    """Column counts of stored rows: fewer than the table has when columns were added later."""
    index_like: bool
    """An index of the database has records of the same column count."""
    headers: tuple[tuple[int, re.Pattern[bytes]], ...]
    keys: tuple[int, ...]
    """Indexes of the primary key columns when that is not the row number."""
    first_sizes: Counter[int]
    """How many bytes the first value takes in the present rows."""


@dataclass(frozen=True)
class _Cell:
    start: int
    end: int
    rowid: int | None
    payload: int
    values: tuple[Value, ...]
    lost: tuple[int, ...] = ()
    """Indexes of lost values; -1 for the row number."""
    partial_header: bool = False
    first_size: int | None = None
    """Bytes of the first value when its type is lost and this follows from the length of the freeblock alone."""


@dataclass(frozen=True)
class _File:
    data: mmap.mmap
    page_size: int
    usable: int
    pages: int
    encoding: str
    short_flags: bool
    """Schema format 4 and later stores 0 and 1 without bytes."""
    scripts: frozenset[str] | None = None
    """For UTF-16, in which almost any bytes are text: the scripts of the present rows. ``None`` for UTF-8."""

    def page(self, number: int) -> bytes:
        return self.data[(number - 1) * self.page_size : number * self.page_size]


def _affinity(declared: str) -> str:
    """The column affinity rules of "Datatypes In SQLite", 3.1."""
    text = declared.upper()
    if "INT" in text:
        return "INTEGER"
    if any(part in text for part in ("CHAR", "CLOB", "TEXT")):
        return "TEXT"
    if "BLOB" in text or not text:
        return "BLOB"
    if any(part in text for part in ("REAL", "FLOA", "DOUB")):
        return "REAL"
    return "NUMERIC"


_AFFINITY_CLASSES = {
    # WHY: evidence: what a declared type is for; a present row with another type in the column allows that one too.
    "INTEGER": {_INTEGER, _REAL},
    "TEXT": {_TEXT},
    "BLOB": {_BLOB},
    "REAL": {_INTEGER, _REAL},
    "NUMERIC": {_INTEGER, _REAL},
}


@cache
def _script(character: str) -> str:
    return unicodedata.name(character, "UNNAMED").partition(" ")[0]


def _scripts(text: str) -> set[str]:
    """The scripts of the characters beyond ASCII, by the first word of their Unicode names."""
    return {_script(character) for character in set(text) if not character.isascii()}


def _varint(value: int) -> bytes:
    """The shortest form, the only one SQLite writes."""
    out = [value & 0x7F]
    value >>= 7
    while value:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    return bytes(reversed(out))


def _serial_class(serial: int) -> str:
    if serial == 0:
        return _NULL
    if serial == 7:
        return _REAL
    if serial < 10:
        return _INTEGER
    return _TEXT if serial % 2 else _BLOB


def _serial_bytes(serial: int) -> int:
    if serial >= 12:
        return (serial - 12) // 2
    return 8 if serial == 7 else _INTEGER_BYTES.get(serial, 0)


def _value_size(value: Value, encoding: str) -> int:
    """Bytes of ``value`` in a record."""
    if isinstance(value, (str, bytes)):
        return len(value.encode(encoding, "surrogatepass")) if isinstance(value, str) else len(value)
    if value is None or value in (0, 1):
        return 0
    if isinstance(value, float):
        return 8
    return next(size for size in _INTEGER_TYPES if -(1 << 8 * size - 1) <= value < 1 << 8 * size - 1)


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


class _Decoder:
    """Turns stored bytes into values, refusing what SQLite would not have written."""

    def __init__(self, file: _File) -> None:
        self._file = file

    def value(self, serial: int, raw: bytes, column: _Column) -> tuple[bool, Value]:
        """``(whether SQLite writes it so, value)``."""
        kind = _serial_class(serial)
        if kind == _NULL:
            return True, None
        if kind == _REAL:
            number = struct.unpack(">d", raw)[0]
            # WHY: format: a NaN is stored as NULL, and a whole number of a column with REAL affinity as an integer.
            return not math.isnan(number), number
        if kind == _INTEGER:
            if serial in (8, 9):
                return self._file.short_flags, self._number(serial - 8, column)
            number = int.from_bytes(raw, "big", signed=True)
            shortest = number not in (0, 1) or not self._file.short_flags
            if len(raw) > 1:
                shorter = {2: 1, 3: 2, 4: 3, 6: 4, 8: 6}[len(raw)] * 8 - 1
                shortest = not -(1 << shorter) <= number < 1 << shorter
            return shortest, self._number(number, column)
        if kind == _BLOB:
            return True, raw
        try:
            text = raw.decode(self._file.encoding)
        except UnicodeDecodeError:
            return False, None
        if "\x00" in text or (self._file.scripts is not None and not _scripts(text) <= self._file.scripts):
            return False, None
        # WHY: format: a column with numeric affinity stores text that reads as a number as that number.
        numeric = column.affinity in ("INTEGER", "REAL", "NUMERIC") and _NUMBER_TEXT.match(text)
        return not numeric, text

    @staticmethod
    def _number(number: int, column: _Column) -> int | float:
        return float(number) if column.affinity == "REAL" else number


class _CellReader:
    """Finds the cells of one table in a stretch of a page."""

    def __init__(self, file: _File, table: _Table) -> None:
        self._file, self.table, self._decoder = file, table, _Decoder(file)

    def at(self, page: bytes, start: int, limit: int) -> _Cell | None:
        """The whole cell that starts at ``start`` and ends at or before ``limit``."""
        try:
            payload = read_sqlite_varint(page, start, limit)
            rowid = read_sqlite_varint(page, payload.next_offset, limit)
            header = read_sqlite_varint(page, rowid.next_offset, limit)
        except ValueError:
            return None
        if page[start : payload.next_offset] != _varint(payload.value) or header.value < 2 or header.value > 127:
            return None
        if rowid.size_bytes < 9 and page[payload.next_offset : rowid.next_offset] != _varint(rowid.value):
            return None
        serials = self._serials(page, header.next_offset, min(rowid.next_offset + header.value, limit))
        if serials is None or len(serials) not in self.table.lengths:
            return None
        return self._cell(page, start, rowid.next_offset, sqlite_signed_rowid(rowid.value), payload.value, serials, limit)

    def _serials(self, page: bytes, start: int, end: int) -> list[int] | None:
        serials = []
        while start < end:
            try:
                serial = read_sqlite_varint(page, start, end)
            except ValueError:
                return None
            if page[start : serial.next_offset] != _varint(serial.value) or len(serials) == len(self.table.columns):
                return None
            if serial.value in (10, 11) or _serial_class(serial.value) not in self.table.columns[len(serials)].classes:
                return None
            serials.append(serial.value)
            start = serial.next_offset
        return serials

    def _cell(
        self, page: bytes, start: int, body: int, rowid: int, payload: int, serials: Sequence[int], limit: int
    ) -> _Cell | None:
        header = page[body]
        if payload != header + sum(map(_serial_bytes, serials)):
            return None
        local = sqlite_local_payload_size(payload, self._file.usable)
        overflow = local < payload
        end = max(body + local + (4 if overflow else 0), start + 4)
        if end > limit or local < header:
            return None
        if overflow and not 1 < int.from_bytes(page[body + local : body + local + 4], "big") <= self._file.pages:
            return None
        values = self._values(page, body + header, body + local, serials)
        if values is None:
            return None
        found, lost = values
        return _Cell(start, end, rowid, payload, found, lost)

    def _values(self, page: bytes, at: int, end: int, serials: Sequence[int]) -> tuple[tuple[Value, ...], tuple[int, ...]] | None:
        values: list[Value] = []
        lost = []
        for index, serial in enumerate(serials):
            size = _serial_bytes(serial)
            if at + size > end:
                # WHY: evidence: the rest is on overflow pages, which are freed as well and may hold another row's bytes.
                lost.append(index)
                values.append(None)
            else:
                sound, value = self._decoder.value(serial, page[at : at + size], self.table.columns[index])
                if not sound:
                    return None
                values.append(value)
            at += size
        return tuple(values), tuple(lost)

    def scan(self, page: bytes, low: int, high: int) -> list[_Cell]:
        """Everything in ``low``..``high`` that reads as a whole cell, also when two overlap."""
        starts = set()
        for _length, pattern in self.table.headers:
            for match in pattern.finditer(page, low, high):
                body = match.start()
                if body - low < 2 or match.end(1) - body != page[body]:
                    continue
                starts.update(self._starts(page, low, body))
        return [cell for start in sorted(starts) if (cell := self.at(page, start, high)) is not None]

    @staticmethod
    def _starts(page: bytes, low: int, body: int) -> Iterator[int]:
        """Where a cell can start whose record starts at ``body``: before the row number and the length."""
        rowid = body - 1
        if page[rowid] < 0x80:
            while rowid - 1 >= low and page[rowid - 1] >= 0x80 and body - rowid < 9:
                rowid -= 1
            yield from (rowid - size for size in (1, 2, 3) if rowid - size >= low)
        if body - 10 >= low and all(byte >= 0x80 for byte in page[body - 9 : body - 1]):
            yield from (body - 9 - size for size in (1, 2, 3) if body - 9 - size >= low)

    def without_start(self, page: bytes, start: int, end: int) -> _Cell | None:
        """The cell ``start``..``end`` whose first four bytes the header of a freeblock replaced; ``None`` unless one reading fits."""
        found: dict[tuple[object, ...], _Cell] = {}
        for length in self.table.lengths:
            for before_body in range(2, 13):
                cell = self._beheaded(page, start, end, before_body, length)
                if cell is not None:
                    found[tuple(map(repr, cell.values)), cell.lost] = cell
        return next(iter(found.values())) if len(found) == 1 else None

    def _beheaded(self, page: bytes, start: int, end: int, before_body: int, length: int) -> _Cell | None:
        """``before_body``: bytes of the lengths and the row number before the record."""
        payload = end - start - before_body
        columns = self.table.columns
        # WHY: evidence: with its length overwritten, a record is told from other bytes only by what its columns can hold.
        if sum(_BLOB not in column.classes for column in columns[:length]) < 2:
            return None
        rowid_bytes = before_body - len(_varint(max(payload, 1)))
        if payload < 2 or not 1 <= rowid_bytes <= 9 or sqlite_local_payload_size(payload, self._file.usable) != payload:
            return None
        body = start + before_body
        if before_body > 4 and (page[body - 1] >= 0x80 and rowid_bytes < 9 or any(byte < 0x80 for byte in page[start + 4 : body - 1])):
            return None
        types_at = max(body + 1, start + 4)
        serials: list[int] = []
        at = types_at
        if types_at > body + 1:
            # WHY: format: only with a length and a row number of one byte each is a part of the first type overwritten.
            for size in range(1, 5):
                cell = self._first_type_lost(page, start, end, body, length, size)
                if cell is not None:
                    return cell
            return None
        while len(serials) < length and at < end:
            try:
                serial = read_sqlite_varint(page, at, end)
            except ValueError:
                return None
            if page[at : serial.next_offset] != _varint(serial.value) or serial.value in (10, 11):
                return None
            if _serial_class(serial.value) not in columns[len(serials)].classes:
                return None
            serials.append(serial.value)
            at = serial.next_offset
        header = at - body
        if len(serials) != length or header > 127 or (before_body >= 4 and page[body] != header):
            return None
        if payload != header + sum(map(_serial_bytes, serials)):
            return None
        values = self._values(page, at, end, serials)
        if values is None or any(isinstance(value, str) and _BINARY.search(value) for value in values[0]):
            return None
        return _Cell(start, end, None, payload, values[0], (-1, *values[1]), partial_header=True)

    def _first_type_lost(self, page: bytes, start: int, end: int, body: int, length: int, size: int) -> _Cell | None:
        """The cell when the type of the first value, ``size`` bytes long, starts in the last overwritten byte."""
        columns = self.table.columns
        rest = start + 4 + size - 1
        if rest >= end:
            return None
        if size > 1 and (page[rest - 1] >= 0x80 or any(byte < 0x80 for byte in page[start + 4 : rest - 1])):
            return None
        serials: list[int] = []
        at = rest
        while len(serials) < length - 1 and at < end:
            try:
                serial = read_sqlite_varint(page, at, end)
            except ValueError:
                return None
            if page[at : serial.next_offset] != _varint(serial.value) or serial.value in (10, 11):
                return None
            if _serial_class(serial.value) not in columns[len(serials) + 1].classes:
                return None
            serials.append(serial.value)
            at = serial.next_offset
        header = at - body
        first_bytes = end - at - sum(map(_serial_bytes, serials))
        if len(serials) != length - 1 or header > 127 or first_bytes < 0:
            return None
        first = self._lost_type(page[at : at + first_bytes], columns[0], length, page[start + 4 : rest], size)
        if first is None:
            return None
        values = self._shifted_values(page, at + first_bytes, end, serials)
        if values is None or any(isinstance(value, str) and _BINARY.search(value) for value in values):
            return None
        known, value = first
        lost = (-1,) if known else (-1, 0)
        return _Cell(start, end, None, end - body, (value, *values), lost, partial_header=True, first_size=None if columns[0].alias else first_bytes)

    def _shifted_values(self, page: bytes, at: int, end: int, serials: Sequence[int]) -> tuple[Value, ...] | None:
        values: list[Value] = []
        for column, serial in zip(self.table.columns[1:], serials):
            size = _serial_bytes(serial)
            sound, value = self._decoder.value(serial, page[at : at + size], column)
            if not sound or at + size > end:
                return None
            values.append(value)
            at += size
        return tuple(values)

    def _lost_type(self, raw: bytes, column: _Column, length: int, tail: bytes, size: int) -> tuple[bool, Value] | None:
        """``(whether the value is certain, value)`` of the first column from its bytes alone.

        WHY: evidence: the length of the freeblock may cover a second cell. Its lengths and types are control characters in
        a text and make a number of six or eight bytes, so neither is accepted here."""
        if column.alias:
            return (True, None) if not raw and size == 1 else None
        if not raw:
            return (False, None) if size == 1 else None
        fits: list[Value] = []
        if _TEXT in column.classes and length <= 30 and self._type_fits(2 * len(raw) + 13, tail, size):
            sound, value = self._decoder.value(2 * len(raw) + 13, raw, column)
            if sound and not _CONTROL.search(str(value)):
                fits.append(value)
        if _BLOB in column.classes:
            return None
        if _INTEGER in column.classes and size == 1 and len(raw) <= 4:
            sound, value = self._decoder.value(_INTEGER_TYPES[len(raw)], raw, column)
            if sound:
                fits.append(value)
        return (True, fits[0]) if len(fits) == 1 else None

    @staticmethod
    def _type_fits(serial: int, tail: bytes, size: int) -> bool:
        encoded = _varint(serial)
        return len(encoded) == size and encoded[1:] == tail


@dataclass(frozen=True)
class _Region:
    low: int
    high: int
    place: str


@cache
def _freeblock_headers(most: int) -> re.Pattern[bytes]:
    """Finds two 16-bit numbers that are both at most ``most`` in their first byte."""
    first = rb"[\x00-" + re.escape(bytes([min(most, 0xFF)])) + rb"]"
    return re.compile(rb"(?=" + first + rb"." + first + rb".)", re.DOTALL)


class _DeletedRowReader:
    def __init__(self, file: _File, tables: Mapping[str, _Table], result: DeletedRows) -> None:
        self._file, self._tables, self._result = file, tables, result
        self._readers = {name: _CellReader(file, table) for name, table in tables.items()}
        self._found: list[tuple[DeletedRow, int | None]] = []

    def table_page(self, number: int, name: str) -> None:
        """The free space of a page that belongs to the table ``name``."""
        page = self._file.page(number)
        for region in self._free_space(page, number, None):
            self._keep(number, page, region, [name], by_page=True)

    def free_page(self, number: int) -> None:
        """A page of the freelist that keeps the cells it had when it was freed."""
        page = self._file.page(number)
        if page[0] != _LEAF:
            return
        names = list(self._readers)
        cells = self._pointed_cells(page)
        if cells is None:
            return
        # WHY: format: all cells of a page are of one table, so a table one of them does not fit is not the one.
        readings = {name: [self._readers[name].at(page, start, self._file.usable) for start in cells] for name in names}
        fitting = {name: found for name, found in readings.items() if found and all(found)}
        if cells and not fitting:
            self._result.unclear += len(cells)
            return
        if cells:
            names = list(fitting)
            for position in range(len(cells)):
                self._add(number, names, [fitting[name][position] for name in names], ON_FREE_PAGE, by_page=False)  # type: ignore[misc]
        for region in self._free_space(page, number, ON_FREE_PAGE):
            self._keep(number, page, region, names, by_page=False)

    def trunk_page(self, number: int, used: int) -> None:
        """A page of the freelist whose start, ``used`` bytes, holds the list itself."""
        page = self._file.page(number)
        self._keep(number, page, _Region(used, self._file.usable, ON_FREE_PAGE), list(self._readers), by_page=False, pairs_only=True)

    def _pointed_cells(self, page: bytes) -> list[int] | None:
        count = int.from_bytes(page[3:5], "big")
        if 8 + 2 * count > self._file.usable:
            return None
        starts = [int.from_bytes(page[8 + 2 * index : 10 + 2 * index], "big") for index in range(count)]
        return starts if all(8 + 2 * count <= start < self._file.usable for start in starts) and len(set(starts)) == count else None

    def _free_space(self, page: bytes, number: int, place: str | None) -> Iterator[_Region]:
        header = 100 if number == 1 else 0
        count = int.from_bytes(page[header + 3 : header + 5], "big")
        content = int.from_bytes(page[header + 5 : header + 7], "big") or 65536
        pointers_end = header + 8 + 2 * count
        content = min(content, self._file.usable)
        if pointers_end > content:
            return
        yield _Region(pointers_end, content, place or IN_UNALLOCATED)
        block, last = int.from_bytes(page[header + 1 : header + 3], "big"), 0
        while block:
            following, size = struct.unpack_from(">HH", page, block) if block + 4 <= self._file.usable else (0, 0)
            if block <= last or block < content or size < 4 or block + size > self._file.usable:
                return
            yield _Region(block, block + size, place or IN_FREEBLOCK)
            last, block = block, following

    def _keep(
        self, number: int, page: bytes, region: _Region, names: Sequence[str], *, by_page: bool, pairs_only: bool = False
    ) -> None:
        if region.high - region.low < 4 or not any(page[region.low : region.high]):
            return
        readings: dict[tuple[int, int], dict[str, _Cell]] = {}
        for name in names:
            for cell in self._region_cells(page, region, self._readers[name], pairs_only=pairs_only):
                readings.setdefault((cell.start, cell.end), {})[name] = cell
        spans = sorted(readings)
        for index, (start, end) in enumerate(spans):
            if (index and spans[index - 1][1] > start) or (index + 1 < len(spans) and spans[index + 1][0] < end):
                # WHY: evidence: two tables read the same bytes as different rows.
                self._result.unclear += 1
                continue
            found = readings[start, end]
            if not by_page and not all(map(self._says_enough, found.values())):
                self._result.unclear += 1
                continue
            self._add(number, list(found), list(found.values()), region.place, by_page=by_page)

    def _region_cells(self, page: bytes, region: _Region, reader: _CellReader, *, pairs_only: bool) -> list[_Cell]:
        whole = reader.scan(page, region.low, region.high)
        beheaded = self._beheaded_cells(page, region, reader, [cell.start for cell in whole])
        cells = sorted([*whole, *beheaded], key=lambda cell: (cell.start, cell.end))
        starts, ends = {cell.start for cell in cells}, {cell.end for cell in cells}
        kept = []
        for index, cell in enumerate(cells):
            anchored = cell.end in starts or (cell.end == region.high and (not pairs_only or cell.start in ends))
            anchored = anchored or self._freeblock_at(page, cell.end, region, starts)
            # WHY: format: an index record read one byte too early gives a cell whose row number equals its length.
            if reader.table.index_like and cell.rowid == cell.payload:
                anchored = anchored and cell.start in ends
            # WHY: evidence: a few bytes read as a row of small numbers by chance, so its start needs a neighbour as well.
            if not self._says_enough(cell):
                anchored = anchored and cell.start in ends
            if anchored and not self._overwritten(cell, cells, index):
                kept.append(cell)
            else:
                self._result.unclear += 1
        return kept

    @staticmethod
    def _overwritten(cell: _Cell, cells: Sequence[_Cell], index: int) -> bool:
        """Whether another cell was written over the end of ``cell``, or ``cell`` is a part of the value of another one.

        WHY: format: SQLite stores a new cell at the end of the free space, so of two that overlap the later start is newer."""
        if any(other.start < cell.end for other in cells[index + 1 :]):
            return True
        return any(cell.end < other.end for other in cells[:index])

    def _freeblock_at(self, page: bytes, at: int, region: _Region, starts: set[int]) -> bool:
        """Whether the header of a former freeblock is at ``at``: the cell there cannot be read, but it starts there."""
        if at + 4 > region.high:
            return False
        following, size = struct.unpack_from(">HH", page, at)
        end = at + size
        return size >= 4 and (following == 0 or end + 3 < following < self._file.usable) and (end == region.high or end in starts)

    def _beheaded_cells(self, page: bytes, region: _Region, reader: _CellReader, whole_starts: Sequence[int]) -> list[_Cell]:
        """Cells that lost their first bytes when they became freeblocks.

        From the last to the first: a freeblock takes in the free one behind it, and its length then covers both cells."""
        cells: list[_Cell] = []
        starts = set(whole_starts)
        places = [match.start() for match in _freeblock_headers(self._file.usable >> 8).finditer(page, region.low, region.high - 2)]
        for at in reversed(places):
            following, size = struct.unpack_from(">HH", page, at)
            end = at + size
            if size < 6 or end > region.high or not (following == 0 or end + 3 < following < self._file.usable):
                continue
            ends = {end, *(start for start in starts if at + 6 <= start < end)}
            found = [cell for stop in ends if (cell := reader.without_start(page, at, stop)) is not None and self._says_enough(cell)]
            if len(found) == 1:
                cells.append(found[0])
                starts.add(at)
            else:
                self._result.unclear += len(found)
        return cells

    @staticmethod
    def _says_enough(cell: _Cell) -> bool:
        """Whether the values are more than a few bytes that fit by chance."""
        known = [value for value in cell.values if value is not None]
        # WHY: evidence: zeros and other fillers read as a blob, never as a text.
        return any(isinstance(value, str) and len(value) >= 3 for value in known) or len(known) >= 4

    def _add(self, number: int, names: Sequence[str], cells: Sequence[_Cell], place: str, *, by_page: bool) -> None:
        cell = cells[0]
        columns = [[column.name for column in self._tables[name].columns[: len(cell.values)]] for name in names]
        shared = columns[0] if all(item == columns[0] for item in columns) else [f"열 {index + 1}" for index in range(len(cell.values))]
        alias = {index for name in names for index, column in enumerate(self._tables[name].columns) if column.alias}
        values: dict[str, Value] = {}
        for index, (name, value) in enumerate(zip(shared, cell.values)):
            values[name] = cell.rowid if index in alias and len(names) == 1 else value
        lost = [ROWID if index < 0 else shared[index] for index in cell.lost]
        if cell.rowid is None and len(names) == 1:
            lost += [shared[index] for index in sorted(alias) if index < len(shared) and shared[index] not in lost]
        row = DeletedRow(
            tables=tuple(names), by_page=by_page, rowid=cell.rowid, values=values, lost=tuple(lost), page=number,
            offset=(number - 1) * self._file.page_size + cell.start, place=place,
        )
        self._found.append((row, cell.first_size))

    def found(self) -> list[DeletedRow]:
        """The rows of all pages read.

        WHY: evidence: a freeblock shrinks when a new cell takes its end. The rest still has a length, and a record without
        its first type fits any length, with all values shifted. It is accepted only where the first value has the size
        that at least half of the whole rows have, such as an identifier of fixed length."""
        sizes = {name: Counter(table.first_sizes) for name, table in self._tables.items()}
        for row, _size in self._found:
            if len(row.tables) == 1 and not row.lost:
                sizes[row.tables[0]][_value_size(next(iter(row.values.values())), self._file.encoding)] += 1
        kept = []
        for row, size in self._found:
            if size is None or all(2 * sizes[name][size] >= sizes[name].total() > 0 for name in row.tables):
                kept.append(row)
            else:
                self._result.unclear += 1
        return kept


def _child_pages(page: bytes, header: int) -> list[int]:
    count = int.from_bytes(page[header + 3 : header + 5], "big")
    starts = [int.from_bytes(page[header + 12 + 2 * i : header + 14 + 2 * i], "big") for i in range(count)]
    return [int.from_bytes(page[at : at + 4], "big") for at in (*starts, header + 8) if at + 4 <= len(page)]


def _table_pages(file: _File, root: int, seen: set[int]) -> tuple[list[int], set[int]] | None:
    """The leaf pages of the table b-tree at ``root`` and the column counts of its stored rows; ``None`` for another kind of tree."""
    pages: list[int] = []
    lengths: set[int] = set()
    stack = [root]
    while stack:
        number = stack.pop()
        if not 0 < number <= file.pages or number in seen:
            continue
        page = file.page(number)
        header = 100 if number == 1 else 0
        if page[header] not in (_LEAF, _INTERIOR):
            if number == root:
                return None
            continue
        seen.add(number)
        if page[header] == _INTERIOR:
            # WHY: format: its own free space is not searched: a page that was a leaf before is overwritten by page numbers.
            stack += _child_pages(page, header)
            continue
        pages.append(number)
        if int.from_bytes(page[header + 3 : header + 5], "big"):
            lengths |= _record_lengths(page, header, file.usable)
    return pages, lengths


def _record_lengths(page: bytes, header: int, usable: int) -> set[int]:
    found = set()
    count = int.from_bytes(page[header + 3 : header + 5], "big")
    for index in {0, count // 2, count - 1}:
        try:
            at = int.from_bytes(page[header + 8 + 2 * index : header + 10 + 2 * index], "big")
            rowid = read_sqlite_varint(page, read_sqlite_varint(page, at, usable).next_offset, usable)
            size = read_sqlite_varint(page, rowid.next_offset, usable)
            at, end, length = size.next_offset, rowid.next_offset + size.value, 0
            while at < end:
                at, length = read_sqlite_varint(page, at, min(end, usable)).next_offset, length + 1
            found.add(length)
        except ValueError:
            continue
    return found


def _free_pages(file: _File, first: int, used: set[int], limits: list[str]) -> Iterator[tuple[int, int]]:
    """``(page, bytes of the list on it)`` of the freelist; 0 bytes for a page that only is on the list."""
    seen: set[int] = set()
    trunk = first
    while trunk:
        if trunk in seen or trunk in used or not 1 < trunk <= file.pages:
            limits.append("빈 페이지 목록이 손상되어 그 뒤의 빈 페이지는 보지 못했습니다")
            return
        seen.add(trunk)
        page = file.page(trunk)
        following, count = struct.unpack_from(">II", page)
        if count > (file.usable - 8) // 4:
            limits.append("빈 페이지 목록이 손상되어 그 뒤의 빈 페이지는 보지 못했습니다")
            return
        yield trunk, 8 + 4 * count
        for leaf in struct.unpack_from(f">{count}I", page, 8):
            if 1 < leaf <= file.pages and leaf not in seen and leaf not in used:
                seen.add(leaf)
                yield leaf, 0
        trunk = following


def _load_tables(connection: sqlite3.Connection, lengths: Mapping[str, set[int]], encoding: str) -> dict[str, _Table]:
    """The ordinary tables of the present schema; ``lengths``: the column counts of the rows each has stored."""
    index_lengths = set()
    names = []
    for kind, name in connection.execute("SELECT type, name FROM sqlite_master WHERE rootpage > 0").fetchall():
        if kind == "index":
            index_lengths.add(1 + len(connection.execute(f"PRAGMA index_info({_quoted(name)})").fetchall()))
        elif not str(name).startswith("sqlite_"):
            names.append(str(name))
    tables = {}
    for name in names:
        rows = [row for row in connection.execute(f"PRAGMA table_xinfo({_quoted(name)})").fetchall() if row[6] != 2]
        if not rows or len(rows) > MAX_COLUMNS or name not in lengths:
            continue
        keys = [row for row in rows if row[5]]
        alias = keys[0][0] if len(keys) == 1 and str(keys[0][2]).upper() == "INTEGER" else None
        columns = [str(row[1]) for row in rows]
        stored = connection.execute(
            f"SELECT {', '.join(f'typeof({_quoted(column)})' for column in columns)} FROM {_quoted(name)} LIMIT {_TYPE_SAMPLE_ROWS}"
        ).fetchall()
        first = connection.execute(f"SELECT {_quoted(columns[0])} FROM {_quoted(name)} LIMIT {_TYPE_SAMPLE_ROWS}")
        specs = []
        for position, row in enumerate(rows):
            affinity = _affinity(str(row[2] or ""))
            if row[0] == alias:
                specs.append(_Column(columns[position], frozenset({_NULL}), affinity, True))
                continue
            classes = set(_AFFINITY_CLASSES[affinity]) | {str(item[position]) for item in stored}
            if not row[2]:
                classes |= {_INTEGER, _REAL, _TEXT}
            if _TIME_TYPE.search(str(row[2] or "")):
                classes.add(_TEXT)
            classes = classes - {_NULL} if row[3] else classes | {_NULL}
            specs.append(_Column(columns[position], frozenset(classes), affinity, False))
        accepted = tuple(sorted({len(specs), *(n for n in lengths[name] if 0 < n < len(specs))}))
        tables[name] = _Table(
            name, tuple(specs), accepted, bool(index_lengths.intersection(accepted)),
            tuple((length, _header_pattern(specs[:length])) for length in accepted),
            () if alias is not None else tuple(position for position, row in enumerate(rows) if row[5]),
            Counter(_value_size(value, encoding) for (value,) in first),
        )
    return tables


def _present_scripts(connection: sqlite3.Connection, tables: Mapping[str, _Table]) -> frozenset[str]:
    found: set[str] = set()
    for name, table in tables.items():
        columns = ", ".join(_quoted(column.name) for column in table.columns)
        for row in connection.execute(f"SELECT {columns} FROM {_quoted(name)} LIMIT {_TYPE_SAMPLE_ROWS}"):
            found.update(*(_scripts(value) for value in row if isinstance(value, str)))
    return frozenset(found)


def _header_pattern(columns: Iterable[_Column]) -> re.Pattern[bytes]:
    """Finds every place where the header of a record with these columns can start."""
    parts = [b"(?:" + b"|".join(_CLASS_PATTERNS[kind] for kind in sorted(column.classes)) + b")" for column in columns]
    return re.compile(rb"(?=[\x02-\x7f](" + b"".join(parts) + b"))", re.DOTALL)


def _rowid_name(table: _Table) -> str | None:
    names = {column.name.casefold() for column in table.columns if not column.alias}
    return next((name for name in ("rowid", "_rowid_", "oid") if name not in names), None)


class _PresentRows:
    """What the database holds now, its write-ahead log included."""

    def __init__(self, connection: sqlite3.Connection, tables: Mapping[str, _Table], limits: list[str]) -> None:
        self._connection, self._tables, self._limits = connection, tables, limits
        self._content: dict[str, dict[int, int]] = {}

    @staticmethod
    def _key(values: Iterable[Value]) -> int:
        return hash(tuple((isinstance(value, (str, bytes)) and type(value).__name__, value) for value in values))

    def _columns(self, table: _Table) -> str:
        return ", ".join(_quoted(column.name) for column in table.columns)

    def row(self, name: str, rowid: int) -> tuple[Value, ...] | None:
        table = self._tables[name]
        number = _rowid_name(table)
        if number is None:
            return None
        query = f"SELECT {self._columns(table)} FROM {_quoted(name)} WHERE {number} = ?"
        return self._connection.execute(query, (rowid,)).fetchone()

    def lacks_key(self, name: str, row: DeletedRow) -> bool:
        """Whether no present row has the primary key of ``row``, so that it was deleted and not changed."""
        table = self._tables[name]
        keys = {table.columns[index].name: row.values.get(table.columns[index].name) for index in table.keys}
        if not keys or None in keys.values() or any(key in row.lost for key in keys):
            return False
        where = " AND ".join(f"{_quoted(key)} = ?" for key in keys)
        return self._connection.execute(f"SELECT 1 FROM {_quoted(name)} WHERE {where} LIMIT 1", tuple(keys.values())).fetchone() is None

    def same_content(self, name: str, row: DeletedRow) -> int | None:
        """The number of a present row with the same values, the row number and lost columns left out."""
        table = self._tables[name]
        kept = [i for i, column in enumerate(table.columns) if not column.alias and column.name not in row.lost]
        if not kept or len(row.values) != len(table.columns):
            return None
        cache = f"{name}\0{kept}"
        if cache not in self._content:
            number = _rowid_name(table) or "NULL"
            present: dict[int, int] = {}
            rows = self._connection.execute(f"SELECT {number}, {self._columns(table)} FROM {_quoted(name)} LIMIT {MAX_COMPARED_ROWS + 1}")
            for count, item in enumerate(rows):
                if count == MAX_COMPARED_ROWS:
                    self._limits.append(f"표 {name}은 행이 많아 앞 {MAX_COMPARED_ROWS:,}개와만 내용을 비교했습니다")
                    break
                present.setdefault(self._key(item[1 + index] for index in kept), item[0] or 0)
            self._content[cache] = present
        values = list(row.values.values())
        return self._content[cache].get(self._key(values[index] for index in kept))


def _compared(row: DeletedRow, present: _PresentRows, tables: Mapping[str, _Table]) -> DeletedRow | None:
    """``row`` with what became of it; ``None`` when it still exists as it is."""
    for name in row.tables:
        table = tables[name]
        values = list(row.values.values())
        if row.rowid is not None and (now := present.row(name, row.rowid)) is not None:
            lost = {index for index, key in enumerate(row.values) if key in row.lost}
            pairs = [(old, new) for i, (old, new) in enumerate(zip(values, now)) if i not in lost and not table.columns[i].alias]
            if all(old == new and isinstance(old, (str, bytes)) == isinstance(new, (str, bytes)) for old, new in pairs):
                return None
            if len(row.tables) == 1:
                row = replace(row, state=OLDER_VERSION)
    if len(row.tables) == 1:
        elsewhere = present.same_content(row.tables[0], row)
        if elsewhere is not None:
            if row.rowid is None:
                return None
            row = replace(row, same_content_rowid=elsewhere)
        if row.rowid is None and not present.lacks_key(row.tables[0], row):
            row = replace(row, state=DELETED_OR_CHANGED)
    elif row.rowid is None and any(present.same_content(name, row) is not None for name in row.tables):
        return None
    return row


def shown_value(value: Value) -> object:
    """``value`` for a result row: long text is cut, other bytes are given as their number and their start."""
    if isinstance(value, bytes):
        return {"blob_bytes": len(value), "hex": value[:32].hex()}
    if isinstance(value, str) and len(value) > MAX_SHOWN_TEXT:
        return f"{value[:MAX_SHOWN_TEXT]}… (전체 {len(value):,}자)"
    return value


def read_deleted_rows(path: Path, *, max_rows: int = MAX_ROWS) -> DeletedRows:
    """The deleted rows of the database at ``path`` and the earlier versions of changed ones, in the order of the file."""
    result = DeletedRows()
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            header = sqlite_header_fields(handle.read(100))
    except OSError as exc:
        return DeletedRows(status="unreadable", limits_ko=[f"파일을 읽지 못했습니다({exc})"])
    if header["status"] != "parsed":
        return DeletedRows(status="not-sqlite")
    if size > MAX_DATABASE_BYTES:
        return DeletedRows(status="too-large", limits_ko=[f"크기 상한({MAX_DATABASE_BYTES >> 30} GiB)을 넘어 지운 행을 찾지 않았습니다"])
    copy = DatabaseCopy()
    try:
        with open_sqlite_snapshot(path, database_copy=copy) as connection:
            assert copy.path is not None
            with copy.path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                _read(copy.path, data, connection, result, max_rows)
    except (OSError, ValueError, sqlite3.Error) as exc:
        return DeletedRows(status="unreadable", limits_ko=[f"데이터베이스를 열지 못해 지운 행을 찾지 못했습니다({exc})"])
    return result


def _read(path: Path, data: mmap.mmap, connection: sqlite3.Connection, result: DeletedRows, max_rows: int) -> None:
    header = sqlite_header_fields(data[:100])
    page_size = int(str(header["page_size"]))
    file = _File(
        data, page_size, page_size - int(str(header["reserved_space_bytes"])), len(data) // page_size,
        sqlite_header_text_encoding(header), int(str(header["schema_format_number"])) >= 4,
    )
    stored = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        # WHY: provenance: page numbers of the file itself; a write-ahead log can have moved a table.
        roots = dict(stored.execute("SELECT name, rootpage FROM sqlite_master WHERE type = 'table' AND rootpage > 0").fetchall())
    finally:
        stored.close()
    used: set[int] = set()
    pages: dict[str, list[int]] = {}
    lengths: dict[str, set[int]] = {}
    for name, root in roots.items():
        tree = _table_pages(file, root, used)
        if tree is not None:
            pages[name], lengths[name] = tree
    tables = _load_tables(connection, lengths, file.encoding)
    if file.encoding != "utf-8":
        file = replace(file, scripts=_present_scripts(connection, tables))
    reader = _DeletedRowReader(file, tables, result)
    for name in tables:
        for number in pages[name]:
            reader.table_page(number, name)
    for number, list_bytes in _free_pages(file, int(str(header["first_freelist_trunk_page"])), used, result.limits_ko):
        if list_bytes:
            reader.trunk_page(number, list_bytes)
        else:
            reader.free_page(number)
    present = _PresentRows(connection, tables, result.limits_ko)
    kept: dict[tuple[object, ...], DeletedRow] = {}
    whole = _Whole()
    for row in sorted(reader.found(), key=lambda item: (item.partial, item.offset)):
        key = (row.tables, row.rowid, tuple((name, repr(value)) for name, value in row.values.items()))
        if key in kept:
            continue
        compared = _compared(row, present, tables)
        if compared is None:
            result.still_present += 1
        elif not (row.partial and whole.covers(row)):
            kept[key] = compared
            whole.add(compared)
    rows = sorted(kept.values(), key=lambda item: item.offset)
    if len(rows) > max_rows:
        result.limits_ko.append(f"지운 행 {len(rows):,}개 가운데 파일 앞쪽 {max_rows:,}개만 냈습니다")
    result.rows = rows[:max_rows]


class _Whole:
    """The rows kept so far, to leave out a second copy that has less."""

    def __init__(self) -> None:
        self._rows: dict[tuple[object, ...], list[DeletedRow]] = {}

    @staticmethod
    def _keys(row: DeletedRow) -> list[tuple[object, ...]]:
        return [(row.tables, name, repr(value)) for name, value in row.values.items() if name not in row.lost]

    def add(self, row: DeletedRow) -> None:
        for key in self._keys(row):
            self._rows.setdefault(key, []).append(row)

    def covers(self, row: DeletedRow) -> bool:
        """Whether another copy of ``row`` has everything this one has."""
        keys = self._keys(row)
        shared = min((self._rows.get(key, []) for key in keys), key=len, default=[])
        return any(
            (row.rowid is None or other.rowid == row.rowid)
            and len(other.lost) < len(row.lost)
            and all(name not in other.lost and repr(other.values.get(name)) == value for _tables, name, value in keys)
            for other in shared
        )
