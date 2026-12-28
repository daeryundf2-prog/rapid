"""Item properties of the Windows Search index: ``Windows.edb`` (Vista and later) and ``Windows.db`` (Windows 11).

Both keep one item per indexed file, folder, mail or page: ``Windows.edb`` as a table with one column per property
(``SystemIndex_0A`` up to Windows 7, ``SystemIndex_PropertyStore`` later), ``Windows.db`` as one row per property.
"""

from __future__ import annotations

import copy
import mmap
import re
import sqlite3
import struct
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from itertools import groupby
from operator import itemgetter
from pathlib import Path

from ....core.filetime import filetime_to_iso
from ....core.provider_progress import report_provider_progress
from ....core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from ..._shared import quote_sqlite_identifier
from ..ese_native import (
    PAGE_CHECKSUM_MISMATCH,
    EseDatabase,
    EseNode,
    EseRecordData,
    EseTable,
)
from ..ese_native.constants import PAGE_FLAG_NEW_RECORD_FORMAT, RECORD_DECODE_ERRORS
from ..xpress_huffman import decompress

MAX_CACHED_PAGES = 1024
UNREPLAYED_LOG_KO = "색인이 정상 종료되지 않았고 트랜잭션 로그는 반영하지 않음: 마지막 변경이 빠졌을 수 있음"
NO_PROPERTY_TABLE_KO = "속성 표 없음"
DAMAGED_PAGE_KO = "체크섬이 맞지 않는 색인 페이지에서 읽은 값이 있습니다. 이 행의 값이 틀릴 수 있습니다."
PROGRESS_EVERY = 20_000
# WHY: these properties decide whether an item gets a row, and whether the evidence holds it as a file or a folder.
SELECTOR_PROPERTIES = frozenset({"System_FileAttributes", "System_ItemUrl", "System_Kind", "System_MIMEType"})
_ESE_ID_COLUMNS = ("DocID", "WorkID")
_COLUMN_NUMBER = re.compile(r"^\d+F?-")
_ESE_STORE = re.compile(r"^SystemIndex_(?:0A|(?:\d+_)?PropertyStore)$", re.IGNORECASE)
_SQLITE_STORE = re.compile(r"^SystemIndex_\d+_PropertyStore$", re.IGNORECASE)
_COLLATION = re.compile(r"""\bCOLLATE\s+["'\[`]?([\w.-]+)""", re.IGNORECASE)
_BUILTIN_COLLATIONS = frozenset({"binary", "nocase", "rtrim"})
_PACKED_MASK = 0x05000113
_PACKED_LOW_BYTES = 0x01
_PACKED_HUFFMAN = 0x02


class PackedTextError(ValueError):
    """A packed text value of a Windows Vista / 7 index that cannot be unpacked."""


def decode_packed_text(data: bytes) -> str:
    """Text that Windows Vista and 7 obfuscate and compress before storing it (``System_Search_AutoSummary``)."""
    if not data:
        return ""
    # WHY: format of J. Metz, "Windows Search forensics" (2010) 2.1: a byte is XORed with one byte of
    # 0x05000113 ^ size, chosen by its position modulo 4, and with the low byte of its position.
    mask = (_PACKED_MASK ^ len(data)).to_bytes(4, "little")
    plain = bytes(value ^ mask[index & 3] ^ (index & 0xFF) for index, value in enumerate(data))
    method, body = plain[0], plain[1:]
    if method > (_PACKED_LOW_BYTES | _PACKED_HUFFMAN):
        raise PackedTextError(f"unknown text compression {method}")
    if method & _PACKED_HUFFMAN:
        if len(body) < 2:
            raise PackedTextError("compressed text without its size")
        body = decompress(body[2:], int.from_bytes(body[:2], "little"))
    return body.decode("latin-1") if method & _PACKED_LOW_BYTES else _unpack_runs(body)


def _unpack_runs(body: bytes) -> str:
    """Runs of characters that share a high byte: count, high byte, then the low bytes."""
    units = bytearray()
    position = 0
    while position < len(body):
        count = body[position]
        lows = body[position + 2 : position + 2 + count]
        if position + 1 >= len(body) or len(lows) != count:
            raise PackedTextError("a run of characters is cut short")
        high = body[position + 1]
        for low in lows:
            units += bytes((high, low))
        position += 2 + count
    return units.decode("utf-16-be", errors="replace")


@dataclass
class IndexReadStatus:
    """What was read of one index and what was not; the inventory row and the collection notes report it."""

    table: str = ""
    items: int = 0
    unreadable_items: int = 0
    unreadable_values: Counter[str] = field(default_factory=Counter)
    unreadable_pages: int = 0
    cut_pages: int = 0
    """At least so many pages of the database are past the end of the file."""
    damaged_pages: int = 0
    """Pages that were read although their checksum does not hold."""
    unchecked_pages: int = 0
    """Pages without a checksum, of the format before Windows Vista or written over: damage in them cannot be told."""
    suspect_pages: int = 0
    """Those of them in a database whose other pages have the checksum."""
    limitations: list[str] = field(default_factory=list)
    error: str = ""
    hashes: Mapping[str, str] = field(default_factory=dict)
    citation: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class IndexItem:
    """One item of the index with the requested properties, named as in Windows (``System_ItemUrl``)."""

    item_id: int
    values: Mapping[str, object]
    status: IndexReadStatus
    packed: bool
    locator: Mapping[str, object]
    offset: int | None = None
    record_deleted: bool = False
    page_damaged: bool = False

    def texts(self, name: str, *, keep_empty: bool = False) -> list[str]:
        value = self.values.get(name)
        if value is None:
            return []
        parts = value if isinstance(value, list) else [value]
        found: list[str] = []
        for part in parts:
            if isinstance(part, bytes):
                text = self._text_of_bytes(name, part)
            else:
                text = "" if part is None else str(part)
            if keep_empty:
                # WHY: Each value occupies one slot in the ESE format even if unreadable. A final NUL adds no recipient.
                slots = [text] if isinstance(value, list) else text.split("\x00")
            else:
                slots = text.split("\x00") if isinstance(part, bytes) and not self.packed else [text]
            for slot in slots:
                clean = slot.strip("\x00")
                if clean.strip():
                    found.append(clean)
                elif keep_empty:
                    found.append("")
        return found

    def _text_of_bytes(self, name: str, data: bytes) -> str:
        if not self.packed:
            return data.decode("utf-16-le", errors="replace")
        try:
            return decode_packed_text(data)
        except ValueError:
            self.status.unreadable_values[name] += 1
            return ""

    def text(self, name: str) -> str:
        return "; ".join(self.texts(name))

    def integer(self, name: str) -> int | None:
        value = self.values.get(name)
        if isinstance(value, bytes):
            # WHY: the 8-byte FILETIME and size format is big-endian up to Windows 7 and little-endian later.
            return int.from_bytes(value, "big" if self.packed else "little") if len(value) == 8 else None
        return int(value) if isinstance(value, int) else None

    def time(self, name: str) -> str:
        return filetime_to_iso(self.integer(name)) or ""

    def damage_fields(self) -> dict[str, object]:
        """What the row of an item says when a page of it was read with a wrong checksum."""
        fields = {"page_checksum": PAGE_CHECKSUM_MISMATCH, "page_checksum_note_ko": DAMAGED_PAGE_KO} if self.page_damaged else {}
        missing = {
            key: [n for n, part in enumerate(value, 1) if part is None]
            for key, value in self.values.items() if isinstance(value, list) and None in value
        }
        return {**fields, "missing_property_positions": missing} if missing else fields


Selector = Callable[[IndexItem], bool]


def property_name(column: str) -> str:
    """``4447-System_ItemPathDisplay`` / ``System.ItemPathDisplay`` -> ``System_ItemPathDisplay``."""
    return _COLUMN_NUMBER.sub("", column).replace(".", "_")


def _narrowed(table: EseTable, names: Collection[str], *, fixed: bool | None = None) -> EseTable:
    narrowed = copy.copy(table)
    narrowed.columns = [
        column for column in table.columns
        if (column.name in names or property_name(column.name) in names) and fixed in (None, column.is_fixed)
    ]
    return narrowed


def read_edb_items(path: Path, properties: frozenset[str], select: Selector, status: IndexReadStatus) -> Iterator[IndexItem]:
    """Items of a ``Windows.edb`` that ``select`` accepts; pages are mapped, not loaded."""
    try:
        with path.open("rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as blob:
            database = EseDatabase(blob)
            if database.limitations:
                status.limitations.append(UNREPLAYED_LOG_KO)
            status.cut_pages = database.cut_page_count
            stores = [table for table in database.tables if _ESE_STORE.match(table.name)]
            for table in stores:
                yield from _edb_table_items(database, table, properties, select, status)
            if not stores:
                status.error = "; ".join(database.errors[:3]) or NO_PROPERTY_TABLE_KO
    except (OSError, ValueError, IndexError, struct.error) as exc:
        status.error = f"{type(exc).__name__}: {exc}"[:300]


def _edb_table_items(
    database: EseDatabase, table: EseTable, properties: frozenset[str], select: Selector, status: IndexReadStatus
) -> Iterator[IndexItem]:
    status.table = table.name
    packed = not table.name.lower().endswith("propertystore")
    # WHY: a record holds up to 600 columns; reading the few that identify an item keeps large indexes fast.
    # Fixed columns join them because only the table walk checks that the byte offset of a fixed column is known.
    fixed = {column.name for column in _narrowed(table, properties, fixed=True).columns}
    scan = _narrowed(table, SELECTOR_PROPERTIES | fixed | set(_ESE_ID_COLUMNS))
    detail = _narrowed(table, properties - SELECTOR_PROPERTIES, fixed=False)
    failed_pages = len(database.page_failures)
    failed_records = len(database.record_failures)
    for node, row, markers in database.iter_table_rows(scan):
        status.items += 1
        status.unreadable_values.update(property_name(name) for name in row.unreadable_values)
        if status.items % PROGRESS_EVERY == 0:
            report_provider_progress(f"검색 색인 읽는 중 · 항목 {status.items:,}개")
        if database.pages_read_count > MAX_CACHED_PAGES:
            database.release_pages()
        values = {property_name(name): value for name, value in row.items()}
        item = IndexItem(
            item_id=next((row[name] for name in _ESE_ID_COLUMNS if isinstance(row.get(name), int)), 0),
            values=values,
            status=status,
            packed=packed,
            locator={"table": table.name, "page": node.page_num, "tag": node.tag_num},
            offset=node.record_file_offset,
            record_deleted=node.deleted,
            page_damaged=PAGE_CHECKSUM_MISMATCH in markers,
        )
        if values and select(item):
            damaged_page_uses = database.damaged_page_uses
            values.update(_detail_values(database, detail, node, status))
            # WHY: a long text of the evidence lies on pages of its own, which can be damaged when the page of its record is not.
            yield item if database.damaged_page_uses == damaged_page_uses else replace(item, page_damaged=True)
    status.unreadable_items += len(database.record_failures) - failed_records
    lost = database.page_failure_locations(failed_pages)
    damaged = sum(page["reason"] == PAGE_CHECKSUM_MISMATCH for page in lost)
    status.damaged_pages += damaged
    status.unreadable_pages += len(lost) - damaged
    status.unchecked_pages = len(database.unchecked_pages)
    status.suspect_pages = len(database.suspect_pages)


def _detail_values(database: EseDatabase, table: EseTable, node: EseNode, status: IndexReadStatus) -> dict[str, object]:
    values: dict[str, object] = {}
    try:
        record = EseRecordData(
            node.data,
            new_record_format=bool(node.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT),
            is_small_page=database.is_small_page,
            lv_getter=partial(database.get_long_value, table),
            check_fixed_bounds=True,
        )
        for column in table.columns:
            value, markers = record.value(column)
            if markers:
                status.unreadable_values[property_name(column.name)] += 1
            if value is not None and (not markers or isinstance(value, list) and None in value):
                values[property_name(column.name)] = value
    except RECORD_DECODE_ERRORS:
        status.unreadable_items += 1
    return values


def register_search_collations(connection: sqlite3.Connection) -> None:
    """Stand-ins for the collations only the Windows indexer has (``UNICODE_en-US``); SQLite refuses the tables without."""
    names: set[str] = set()
    for (sql,) in connection.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"):
        names.update(_COLLATION.findall(sql))
    for name in names:
        if name.lower() not in _BUILTIN_COLLATIONS:
            connection.create_collation(name, _compare_casefolded)


def _compare_casefolded(left: str, right: str) -> int:
    folded_left, folded_right = left.casefold(), right.casefold()
    return (folded_left > folded_right) - (folded_left < folded_right)


def read_db_items(path: Path, properties: frozenset[str], select: Selector, status: IndexReadStatus) -> Iterator[IndexItem]:
    """Items of a Windows 11 ``Windows.db`` (with its write-ahead log) that ``select`` accepts."""
    database_copy = DatabaseCopy()
    try:
        with open_sqlite_snapshot(path, database_copy=database_copy) as connection:
            status.hashes, status.citation = database_copy.hashes, database_copy.citation()
            connection.text_factory = partial(str, encoding="utf-8", errors="replace")
            register_search_collations(connection)
            tables = [str(name) for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
            stores = [name for name in tables if _SQLITE_STORE.match(name) and f"{name}_Metadata" in tables]
            for table in stores:
                yield from _db_table_items(connection, table, properties, select, status)
            if not stores:
                status.error = NO_PROPERTY_TABLE_KO
    except (sqlite3.Error, OSError) as exc:
        status.error = f"{type(exc).__name__}: {exc}"[:300]


def _db_table_items(
    connection: sqlite3.Connection, table: str, properties: frozenset[str], select: Selector, status: IndexReadStatus
) -> Iterator[IndexItem]:
    status.table = table
    names = {}
    wanted = properties | SELECTOR_PROPERTIES
    for column_id, name in connection.execute(f"SELECT Id, Name FROM {quote_sqlite_identifier(table + '_Metadata')}"):
        if not isinstance(name, str):
            status.unreadable_values[f"{table}: column {column_id} name"] += 1
        elif (key := property_name(name)) in wanted:
            names[column_id] = key
    rows = connection.execute(
        f"SELECT WorkId, ColumnId, Value FROM {quote_sqlite_identifier(table)} "
        f"WHERE ColumnId IN ({', '.join('?' * len(names))}) ORDER BY WorkId",
        tuple(names),
    )
    for work_id, group in groupby(rows, key=itemgetter(0)):
        status.items += 1
        if status.items % PROGRESS_EVERY == 0:
            report_provider_progress(f"검색 색인 읽는 중 · 항목 {status.items:,}개")
        item = IndexItem(
            item_id=work_id,
            values={names[column_id]: value for _work_id, column_id, value in group},
            status=status,
            packed=False,
            locator={"table": table, "work_id": work_id},
        )
        if select(item):
            yield item
