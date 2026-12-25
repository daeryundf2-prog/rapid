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
import time
import unicodedata
from bisect import bisect_left, insort
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path

from ..sqlite_salvage import find_damage, source_damage_sink
from ..sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from .btree import read_sqlite_varint, sqlite_local_payload_size, sqlite_signed_rowid
from .schema import sqlite_header_fields, sqlite_header_text_encoding

DELETED_ROWS_PARSER_VERSION = "sqlite-deleted-rows-v2"

MAX_DATABASE_BYTES = 256 << 20
MAX_ROWS = 2_000
MAX_FOUND_ROWS = 20_000
MAX_FOUND_BYTES = 32 << 20
"""Both bound what is kept in memory: remains are found first and then compared with the present rows."""
MAX_SECONDS = 30.0
MAX_COLUMNS = 100
MAX_SHOWN_TEXT = 2_000
_TYPE_SAMPLE_ROWS = 5_000

DELETED, OLDER_VERSION, DELETED_OR_CHANGED, UNKNOWN_ORIGIN = "deleted", "older-version", "deleted-or-changed", "unknown-origin"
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

    table: str
    """The table it is of; empty when that is not certain."""
    fitting_tables: tuple[str, ...]
    """The present tables whose columns can hold the values."""
    fitting_columns: tuple[str, ...]
    """The columns of the first of them, in the order of ``values``."""
    order_kept: bool
    """The table is not certain, but none was ever dropped or changed, so the columns of a fitting one are in their order."""
    rowid: int | None
    values: Mapping[str, Value]
    """By column name, or by position (:func:`position_name`) when the table is not certain."""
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
            "table_name": self.table,
            "fitting_tables": list(self.fitting_tables),
            "table_certain": bool(self.table),
            "columns_if_table": list(self.fitting_columns) if self.order_kept and len(self.fitting_tables) == 1 else [],
            "deleted_row_state": self.state,
            "values_missing": bool(self.lost),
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
    values_at: int
    """Where the header of the record ends."""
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
        # WHY: evidence: eight or six printable characters in the place of a number are a piece of a text, read at a wrong place.
        if kind in (_REAL, _INTEGER) and len(raw) >= 6 and all(0x20 <= byte < 0x7F for byte in raw):
            return False, None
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
        if values is None or any(isinstance(value, str) and _BINARY.search(value) for value in values[0]):
            return None
        found, lost = values
        return _Cell(start, end, rowid, payload, found, body + header, lost)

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
        doubted = self._doubted(page, end, serials) if not lost else None
        if doubted is not None:
            values[doubted] = None
            lost.append(doubted)
        return tuple(values), tuple(lost)

    def _doubted(self, page: bytes, end: int, serials: Sequence[int]) -> int | None:
        """The last number of a row of numbers when its end can be the start of a later cell.

        WHY: evidence: rows of a table of numbers have few sizes, so a later cell can start one to four bytes before the end
        of an old one, and its length and row number are then the end of the old number. In a table with texts, whose rows
        have all sizes, the rest of that cell does not end where the old one did."""
        columns = self.table.columns
        stored = [index for index, serial in enumerate(serials) if _serial_bytes(serial)]
        if not stored or any(kind in column.classes for column in columns for kind in (_TEXT, _BLOB)):
            return None
        shortest, longest = len(columns) + 1, len(columns) + 1 + 8 * len(columns)
        for back in (1, 2, 3, 4):
            if shortest <= page[end - back] <= longest and all(byte >= 0x80 for byte in page[end - back + 1 : end - 1]):
                return stored[-1]
        return None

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

    def holds_another_start(self, page: bytes, cell: _Cell) -> bool:
        """Whether the start of a later cell of the table lies in the values of ``cell``, whole or cut by its end.

        WHY: evidence: a new cell takes the end of the free space and so the end of an old one. When it is freed too and in
        part overwritten, it cannot be read itself any more, but the types of its columns still stand in the old row, whose
        last numbers are then those of the other one."""
        count = len(self.table.columns)
        longest = count + 1 + sum(_TEXT in column.classes or _BLOB in column.classes for column in self.table.columns)
        for at in range(cell.values_at, cell.end):
            size = page[at]
            if count < size <= longest and self._types_to(page, at + 1, at + size, cell.end, 0):
                return True
            # WHY: format: a freed cell with a length and a row number of one byte each loses the first type as well.
            if count >= 5 and self._types_to(page, at, None, cell.end, 1):
                return True
        return False

    def _types_to(self, page: bytes, start: int, end: int | None, limit: int, first: int) -> bool:
        """Whether the types of the columns from ``first`` on stand at ``start`` and end at ``end``, or are cut at ``limit``."""
        at = start
        for column in self.table.columns[first:]:
            if at >= limit:
                return end is not None
            try:
                serial = read_sqlite_varint(page, at, limit)
            except ValueError:
                return end is not None
            if serial.value in (10, 11) or _serial_class(serial.value) not in column.classes:
                return False
            at = serial.next_offset
        # WHY: format: types of numbers are control characters; without them it is a text.
        return at == end if end is not None else sum(byte < 0x20 for byte in page[start:at]) >= 2

    def without_start(self, page: bytes, start: int, end: int) -> _Cell | None:
        """The cell ``start``..``end`` whose first four bytes the header of a freeblock replaced; ``None`` unless one reading fits."""
        # WHY: evidence: numbers fit almost any bytes, so without a text nothing shows that they are read at the right place.
        if not any(_TEXT in column.classes for column in self.table.columns):
            return None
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
        return _Cell(start, end, None, payload, values[0], at, (-1, *values[1]), partial_header=True)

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
        return _Cell(start, end, None, end - body, (value, *values), at, lost, partial_header=True, first_size=None if columns[0].alias else first_bytes)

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


class _Limit(Exception):
    """The search stops here; what was found so far is given with the reason."""


class _Watch:
    """The time and memory one search may take."""

    def __init__(self, seconds: float) -> None:
        self._seconds, self._end = seconds, time.monotonic() + seconds
        self._rows = self._bytes = 0

    def expired(self) -> bool:
        return time.monotonic() > self._end

    def check(self) -> None:
        if self.expired():
            raise _Limit(f"시간 상한({self._seconds:g}초)에 닿아 나머지는 찾지 않았습니다")

    def keep(self, values: Iterable[Value]) -> None:
        self._rows += 1
        self._bytes += sum(len(value) for value in values if isinstance(value, (str, bytes)))
        if self._rows > MAX_FOUND_ROWS or self._bytes > MAX_FOUND_BYTES:
            raise _Limit(f"흔적이 많아 파일 앞쪽 {self._rows - 1:,}개에서 멈췄습니다")


def position_name(index: int) -> str:
    return f"{index + 1}번째 값"


class _DeletedRowReader:
    def __init__(self, file: _File, tables: Mapping[str, _Table], result: DeletedRows, watch: _Watch, *, altered: bool) -> None:
        """``altered``: tables of the database were dropped, rebuilt or changed, so remains can be of a table that is gone."""
        self._file, self._tables, self._result, self._watch, self._altered = file, tables, result, watch, altered
        self._readers = {name: _CellReader(file, table) for name, table in tables.items()}
        self._found: list[tuple[DeletedRow, tuple[str, ...], int | None]] = []

    def table_page(self, number: int, name: str) -> None:
        """The free space of a page that belongs to the table ``name``."""
        self._watch.check()
        page = self._file.page(number)
        for region in self._free_space(page, number, None):
            self._keep(number, page, region, [name], by_page=True)

    def free_page(self, number: int) -> None:
        """A page of the freelist that keeps the cells it had when it was freed."""
        self._watch.check()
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
                if not all(self._says_enough(fitting[name][position]) for name in names):  # type: ignore[arg-type]
                    self._result.unclear += 1
                    continue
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
            if by_page:
                found |= {name: cell for name in self._readers if name not in found and (cell := self._reading(page, start, end, name)) is not None}
            self._add(number, list(found), list(found.values()), region.place, by_page=by_page)

    def _reading(self, page: bytes, start: int, end: int, name: str) -> _Cell | None:
        """``start``..``end`` read as a row of the table ``name``."""
        reader = self._readers[name]
        cell = reader.at(page, start, end)
        return cell if cell is not None and cell.end == end else reader.without_start(page, start, end)

    def _region_cells(self, page: bytes, region: _Region, reader: _CellReader, *, pairs_only: bool) -> list[_Cell]:
        whole = reader.scan(page, region.low, region.high)
        beheaded = self._beheaded_cells(page, region, reader, [cell.start for cell in whole])
        cells = sorted([*whole, *beheaded], key=lambda cell: (cell.start, cell.end))
        starts, ends = {cell.start for cell in cells}, {cell.end for cell in cells}
        kept = []
        reach = 0
        for index, cell in enumerate(cells):
            # WHY: format: SQLite stores a new cell at the end of the free space, so of two that overlap the later start is
            # newer; one that ends inside another is a part of its values.
            overwritten = (index + 1 < len(cells) and cells[index + 1].start < cell.end) or cell.end < reach
            reach = max(reach, cell.end)
            anchored = cell.end in starts or (cell.end == region.high and (not pairs_only or cell.start in ends))
            anchored = anchored or self._freeblock_at(page, cell.end, region, starts)
            # WHY: format: an index record read one byte too early gives a cell whose row number equals its length.
            if reader.table.index_like and cell.rowid == cell.payload:
                anchored = anchored and cell.start in ends
            if anchored and not overwritten and self._says_enough(cell) and not reader.holds_another_start(page, cell):
                kept.append(self._without_foreign_end(page, cell, reader))
            else:
                self._result.unclear += 1
        return kept

    def _without_foreign_end(self, page: bytes, cell: _Cell, reader: _CellReader) -> _Cell:
        """``cell`` without its last values when their end is the start of a cell that the next one was written over.

        WHY: format: a new cell takes the end of the space of a freed one, so both end at the same place. The first bytes that
        are left of the freed one are its length and row number, and they give that place."""
        following = reader.at(page, cell.end, self._file.usable)
        if following is None:
            return cell
        for back in (1, 2, 3, 4):
            start = cell.end - back
            try:
                length = read_sqlite_varint(page, start, cell.end)
            except ValueError:
                continue
            number = page[length.next_offset : cell.end]
            if any(byte < 0x80 for byte in number[:-1]) or length.value < 2:
                continue
            done = bool(number) and number[-1] < 0x80
            sizes = (len(number),) if done else range(len(number) + 1, 5)
            if any(length.next_offset + size + length.value == following.end for size in sizes):
                return self._without_last_bytes(cell, back)
        return cell

    def _without_last_bytes(self, cell: _Cell, count: int) -> _Cell:
        values, lost = list(cell.values), list(cell.lost)
        for index in reversed(range(len(values))):
            if count <= 0:
                break
            size = _value_size(values[index], self._file.encoding)
            if size and index not in lost:
                values[index] = None
                lost.append(index)
            count -= size
        return replace(cell, values=tuple(values), lost=tuple(lost))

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
        starts = sorted(whole_starts)
        places = [match.start() for match in _freeblock_headers(self._file.usable >> 8).finditer(page, region.low, region.high - 2)]
        for at in reversed(places):
            following, size = struct.unpack_from(">HH", page, at)
            end = at + size
            if size < 6 or end > region.high or not (following == 0 or end + 3 < following < self._file.usable):
                continue
            self._watch.check()
            # WHY: format: the cell ends where the next one starts; further ones only when that start is a chance reading.
            next_start = bisect_left(starts, at + 6)
            ends = {end, *(start for start in starts[next_start : next_start + 4] if start < end)}
            found = [cell for stop in ends if (cell := reader.without_start(page, at, stop)) is not None and self._says_enough(cell)]
            if len(found) == 1:
                cells.append(found[0])
                insort(starts, at)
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
        # WHY: provenance: a page can have been of another table before. Only when no table was ever dropped or changed and
        # no other one can hold the row does the page tell the table; the columns are named only then.
        certain = by_page and len(names) == 1 and not self._altered
        table = self._tables[names[0]]
        columns = [column.name if certain else position_name(index) for index, column in enumerate(table.columns[: len(cell.values)])]
        values = dict(zip(columns, cell.values))
        lost = [ROWID if index < 0 else columns[index] for index in cell.lost]
        for name, column in zip(columns, table.columns):
            if certain and column.alias:
                values[name] = cell.rowid
                if cell.rowid is None and name not in lost:
                    lost.append(name)
        self._watch.keep(values.values())
        row = DeletedRow(
            table=names[0] if certain else "", fitting_tables=tuple(names),
            fitting_columns=tuple(column.name for column in table.columns[: len(cell.values)]),
            order_kept=not certain and not self._altered, rowid=cell.rowid, values=values, lost=tuple(lost), page=number,
            offset=(number - 1) * self._file.page_size + cell.start, place=place, state=DELETED if certain else UNKNOWN_ORIGIN,
        )
        self._found.append((row, tuple(names), cell.first_size))

    def found(self) -> list[DeletedRow]:
        """The rows of all pages read.

        WHY: evidence: a freeblock shrinks when a new cell takes its end. The rest still has a length, and a record without
        its first type fits any length, with all values shifted. It is accepted only where the first value has the size
        that at least half of the whole rows have, such as an identifier of fixed length."""
        sizes = {name: Counter(table.first_sizes) for name, table in self._tables.items()}
        for row, names, _size in self._found:
            if len(names) == 1 and not row.lost:
                sizes[names[0]][_value_size(next(iter(row.values.values())), self._file.encoding)] += 1
        kept = []
        for row, names, size in self._found:
            if size is None or all(2 * sizes[name][size] >= sizes[name].total() > 0 for name in names):
                kept.append(row)
            else:
                self._result.unclear += 1
        return kept


def _child_pages(page: bytes, header: int) -> list[int]:
    count = int.from_bytes(page[header + 3 : header + 5], "big")
    starts = [int.from_bytes(page[header + 12 + 2 * i : header + 14 + 2 * i], "big") for i in range(count)]
    return [int.from_bytes(page[at : at + 4], "big") for at in (*starts, header + 8) if at + 4 <= len(page)]


def _table_pages(file: _File, root: int, seen: set[int], watch: _Watch) -> tuple[list[int], set[int]] | None:
    """The leaf pages of the table b-tree at ``root`` and the column counts of its stored rows; ``None`` for another kind of tree."""
    pages: list[int] = []
    lengths: set[int] = set()
    stack = [root]
    while stack:
        number = stack.pop()
        watch.check()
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


def _exact(value: Value) -> tuple[str, Value]:
    return type(value).__name__, value


def _content(values: Iterable[Value], *, ordered: bool) -> tuple[object, ...]:
    """What ``values`` say; not ``ordered``: whatever the columns, for a table rebuilt with its columns in another order."""
    if ordered:
        return tuple(map(_exact, values))
    return tuple(sorted((type(value).__name__, repr(value)) for value in values if value is not None))


class _PresentRows:
    """What the database holds now, its write-ahead log included."""

    def __init__(self, connection: sqlite3.Connection, tables: Mapping[str, _Table], watch: _Watch) -> None:
        self._connection, self._tables, self._watch = connection, tables, watch

    def _select(self, table: _Table) -> str:
        return f"SELECT {_rowid_name(table) or 'NULL'}, {', '.join(_quoted(column.name) for column in table.columns)} FROM {_quoted(table.name)}"

    def row(self, name: str, rowid: int) -> tuple[Value, ...] | None:
        table = self._tables[name]
        number = _rowid_name(table)
        if number is None:
            return None
        found = self._connection.execute(f"{self._select(table)} WHERE {number} = ?", (rowid,)).fetchone()
        return tuple(found)[1:] if found is not None else None

    def lacks_key(self, row: DeletedRow) -> bool:
        """Whether no present row has the primary key of ``row``, so that it was deleted and not changed."""
        table = self._tables[row.table]
        keys = {table.columns[index].name: row.values.get(table.columns[index].name) for index in table.keys}
        if not keys or None in keys.values() or any(key in row.lost for key in keys):
            return False
        where = " AND ".join(f"{_quoted(key)} = ?" for key in keys)
        return self._connection.execute(f"SELECT 1 FROM {_quoted(table.name)} WHERE {where} LIMIT 1", tuple(keys.values())).fetchone() is None

    def _kept(self, table: _Table, row: DeletedRow) -> tuple[int, ...]:
        """The columns to compare: those with a value that is not the row number."""
        names = list(row.values)
        return tuple(i for i, column in enumerate(table.columns[: len(names)]) if not column.alias and names[i] not in row.lost)

    def same_content(self, rows: Sequence[DeletedRow]) -> dict[int, int]:
        """By position in ``rows``: the number of a present row with the same content.

        Every table is read once and only looked up in what was found, so the memory does not grow with the table."""
        found: dict[int, int] = {}
        for name, table in self._tables.items():
            wanted: dict[tuple[tuple[int, ...], bool], dict[tuple[object, ...], list[int]]] = {}
            for position, row in enumerate(rows):
                kept = self._kept(table, row)
                if name in row.fitting_tables and kept:
                    values = list(row.values.values())
                    ordered = bool(row.table)
                    wanted.setdefault((kept, ordered), {}).setdefault(_content((values[i] for i in kept), ordered=ordered), []).append(position)
            if not wanted:
                continue
            for count, item in enumerate(self._connection.execute(self._select(table))):
                if count % 1_000 == 0:
                    self._watch.check()
                for (kept, ordered), contents in wanted.items():
                    for position in contents.get(_content((item[1 + i] for i in kept), ordered=ordered), ()):
                        found.setdefault(position, item[0] or 0)
        return found

    def is_unchanged(self, row: DeletedRow) -> tuple[bool, bool]:
        """``(a present row with the number says the same, there is a present row with the number)``."""
        there = False
        for name in row.fitting_tables if row.rowid is not None else ():
            now = self.row(name, row.rowid)  # type: ignore[arg-type]
            if now is None:
                continue
            there = True
            kept, values = self._kept(self._tables[name], row), list(row.values.values())
            ordered = bool(row.table)
            if _content((values[i] for i in kept), ordered=ordered) == _content((now[i] for i in kept), ordered=ordered):
                return True, True
        return False, there


def _compared(rows: Sequence[DeletedRow], present: _PresentRows, result: DeletedRows) -> Iterator[DeletedRow]:
    """``rows`` without those that still exist, each with what became of it."""
    elsewhere = present.same_content(rows)
    for position, row in enumerate(rows):
        unchanged, there = present.is_unchanged(row)
        copy = elsewhere.get(position)
        # WHY: evidence: without a number, or without a known table, a present row with the same content is taken to be the row.
        if unchanged or (copy is not None and (row.rowid is None or not row.table)):
            result.still_present += 1
            continue
        state = row.state
        if row.table:
            state = OLDER_VERSION if there else DELETED if row.rowid is not None or present.lacks_key(row) else DELETED_OR_CHANGED
        yield replace(row, state=state, same_content_rowid=copy)


def shown_value(value: Value) -> object:
    """``value`` for a result row: long text is cut, other bytes are given as their number and their start."""
    if isinstance(value, bytes):
        return {"blob_bytes": len(value), "hex": value[:32].hex()}
    if isinstance(value, str) and len(value) > MAX_SHOWN_TEXT:
        return f"{value[:MAX_SHOWN_TEXT]}… (전체 {len(value):,}자)"
    return value


def read_deleted_rows(path: Path, *, max_rows: int = MAX_ROWS, seconds: float = MAX_SECONDS) -> DeletedRows:
    """The remains of deleted rows and of earlier versions of changed ones, in the order of the file."""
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
        return DeletedRows(status="too-large", limits_ko=[f"크기 상한({MAX_DATABASE_BYTES >> 20} MiB)을 넘어 지운 행을 찾지 않았습니다"])
    copy = DatabaseCopy()
    watch = _Watch(seconds)
    try:
        # WHY: provenance: the raw pages and the present rows are compared, so the present ones must not come from a repaired copy.
        with source_damage_sink(None), open_sqlite_snapshot(path, database_copy=copy) as connection:
            connection.set_progress_handler(watch.expired, 10_000)
            damage = find_damage(connection)
            watch.check()
            if damage:
                # WHY: evidence: a present row on a damaged page cannot be read and would look like a deleted one.
                reason = "DB가 손상되어, 지워진 행과 손상으로 읽지 못한 행을 구별할 수 없습니다. 지운 행을 찾지 않았습니다"
                return DeletedRows(status="damaged", limits_ko=[reason])
            assert copy.path is not None
            with copy.path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as data:
                _read(copy.path, data, connection, result, max_rows, watch)
    except _Limit as limit:
        return DeletedRows(status="unreadable", limits_ko=[str(limit)])
    except (OSError, ValueError, sqlite3.Error) as exc:
        reason = f"시간 상한({seconds:g}초)에 닿아 지운 행을 찾지 못했습니다" if watch.expired() else f"데이터베이스를 열지 못해 지운 행을 찾지 못했습니다({exc})"
        return DeletedRows(status="unreadable", limits_ko=[reason])
    return result


def _read(path: Path, data: mmap.mmap, connection: sqlite3.Connection, result: DeletedRows, max_rows: int, watch: _Watch) -> None:
    header = sqlite_header_fields(data[:100])
    page_size = int(str(header["page_size"]))
    file = _File(
        data, page_size, page_size - int(str(header["reserved_space_bytes"])), len(data) // page_size,
        sqlite_header_text_encoding(header), int(str(header["schema_format_number"])) >= 4,
    )
    schema = "SELECT name, type, rootpage, sql FROM sqlite_master"
    stored = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
    try:
        # WHY: provenance: page numbers of the file itself; a write-ahead log can have moved a table.
        objects = stored.execute(schema).fetchall()
        hidden = _hidden_by_log(stored, connection, objects, watch) if path.with_name(f"{path.name}-wal").exists() else 0
    finally:
        stored.close()
    if hidden:
        result.limits_ko.append(
            f"WAL에만 적힌 삭제로 지금은 보이지 않는 행 {hidden:,}개가 DB 본 파일에는 온전히 있습니다. 이 목록에는 넣지 않았습니다. "
            "DB 본 파일만 따로 복사해 열면 볼 수 있습니다"
        )
    used: set[int] = set()
    pages: dict[str, list[int]] = {}
    lengths: dict[str, set[int]] = {}
    for name, kind, root, _sql in objects:
        if kind == "table" and root and (tree := _table_pages(file, root, used, watch)) is not None:
            pages[name], lengths[name] = tree
    # WHY: format: the schema cookie (file offset 40) counts every statement that made, changed or dropped a table, an index,
    # a view or a trigger. When it equals their number, none was ever dropped or changed.
    made = sum(not str(name).startswith("sqlite_") for name, *_rest in objects)
    altered = int.from_bytes(data[40:44], "big") != made or [tuple(row) for row in connection.execute(schema)] != objects
    tables = _load_tables(connection, lengths, file.encoding)
    if file.encoding != "utf-8":
        file = replace(file, scripts=_present_scripts(connection, tables))
    reader = _DeletedRowReader(file, tables, result, watch, altered=altered)
    try:
        for name in tables:
            for number in pages[name]:
                reader.table_page(number, name)
        for number, list_bytes in _free_pages(file, int(str(header["first_freelist_trunk_page"])), used, result.limits_ko):
            if list_bytes:
                reader.trunk_page(number, list_bytes)
            else:
                reader.free_page(number)
    except _Limit as limit:
        result.limits_ko.append(str(limit))
    found: dict[tuple[object, ...], DeletedRow] = {}
    whole = _Whole()
    for row in sorted(reader.found(), key=lambda item: (item.partial, item.offset)):
        key = (row.fitting_tables, row.rowid, _content(row.values.values(), ordered=True))
        if key not in found and not (row.partial and whole.covers(row)):
            found[key] = row
            whole.add(row)
    try:
        rows = sorted(_compared(list(found.values()), _PresentRows(connection, tables, watch), result), key=lambda item: item.offset)
    except (_Limit, sqlite3.OperationalError) as exc:
        if not watch.expired():
            raise
        # WHY: evidence: a row that was not compared may still exist, so none is given.
        result.limits_ko.append(f"지금 행과 비교하기 전에 시간 상한에 닿아 찾은 흔적 {len(found):,}개를 내지 않았습니다({exc})")
        return
    if len(rows) > max_rows:
        result.limits_ko.append(f"지운 행 {len(rows):,}개 가운데 파일 앞쪽 {max_rows:,}개만 냈습니다")
    result.rows = rows[:max_rows]


def _hidden_by_log(
    stored: sqlite3.Connection, connection: sqlite3.Connection, objects: Sequence[tuple[object, ...]], watch: _Watch
) -> int:
    """Rows of the database file that the write-ahead log deletes, by their numbers."""
    stored.set_progress_handler(watch.expired, 10_000)
    hidden = 0
    for name, kind, root, sql in objects:
        if kind != "table" or not root or "WITHOUT ROWID" in str(sql).upper():
            continue
        query = f"SELECT rowid FROM {_quoted(str(name))} ORDER BY rowid"
        try:
            present = (number for (number,) in connection.execute(query))
        except sqlite3.OperationalError:
            # WHY: format: the log drops the table with all its rows.
            hidden += int(stored.execute(f"SELECT count(*) FROM {_quoted(str(name))}").fetchone()[0])
            continue
        now = next(present, None)
        for (number,) in stored.execute(query):
            while now is not None and now < number:
                now = next(present, None)
            hidden += now != number
    return hidden


class _Whole:
    """The rows kept so far, to leave out a second copy that has less."""

    def __init__(self) -> None:
        self._rows: dict[tuple[object, ...], list[DeletedRow]] = {}

    @staticmethod
    def _keys(row: DeletedRow) -> list[tuple[object, ...]]:
        return [(row.fitting_tables, name, repr(value)) for name, value in row.values.items() if name not in row.lost]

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
