"""What the rollback journal beside a collected SQLite database says, tried on a private copy.

A journal that still holds page records means that the last write was not finished. SQLite undoes that write when it opens
the database. In an image of a running computer the bytes in the place of the journal can belong to another moment or
another database, and applying them destroys the copy, so both states are read and compared.
"""

from __future__ import annotations

import filecmp
import shutil
import sqlite3
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .sqlite_salvage import find_damage

JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
APPLIED, NOT_APPLIED, NO_CHANGE = "applied", "not-applied", "no-change"
_MAX_DIFFERENT_TABLES = 5

OpenCopy = Callable[[Path, str], sqlite3.Connection]


@dataclass(frozen=True)
class JournalOutcome:
    """Which copy the rows are read from, and what the analyst has to know about it."""

    state: str
    database: Path
    note_ko: str = ""


def read_with_journal(working: Path, journal: Path, *, wal_present: bool, open_copy: OpenCopy) -> JournalOutcome:
    """Undo the unfinished write on a second copy of ``working``; keep that copy only when the journal is one of this database."""
    if wal_present:
        return _left_out(working, "WAL 파일도 함께 있어 저널을 적용할 수 없습니다")
    undone = working.with_name("undone.sqlite")
    shutil.copyfile(working, undone)
    if not _copy_journal(journal, undone.with_name(undone.name + "-journal")):
        return JournalOutcome(NO_CHANGE, working)
    misfit = _misfit(journal, working)
    try:
        with closing(open_copy(undone, "mode=rw")) as connection:
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
            undone_rows, sound = _row_counts(connection), not find_damage(connection)
    except sqlite3.Error:
        undone_rows, sound = {}, False
    if sound and filecmp.cmp(undone, working, shallow=False):
        return JournalOutcome(NO_CHANGE, working)
    try:
        with closing(open_copy(working, "mode=ro&immutable=1")) as connection:
            stored_rows = _row_counts(connection)
    except sqlite3.Error:
        stored_rows = {}
    if not sound:
        return _left_out(working, "저널을 적용하면 DB를 읽을 수 없게 됩니다" + (f". {misfit}" if misfit else ""))
    if not misfit and stored_rows and stored_rows.keys().isdisjoint(undone_rows):
        misfit = "저널을 적용하면 이 DB와 다른 표가 나옵니다"
    if misfit:
        return _left_out(working, misfit, _different_rows(stored_rows, undone_rows, "적용하면"))
    return JournalOutcome(
        APPLIED, undone,
        "SQLite DB에 끝나지 않은 저장이 있어, 사본에서 저널로 되돌린 뒤 읽었습니다. 저장이 끝나지 않은 변경은 결과에 없습니다."
        f"{_different_rows(undone_rows, stored_rows, '적용 전')} 필요하면 원본 DB와 저널 파일을 함께 확인하세요.",
    )


def _left_out(working: Path, reason: str, different: str = "") -> JournalOutcome:
    return JournalOutcome(
        NOT_APPLIED, working,
        f"SQLite DB 옆의 저널을 적용하지 않고 DB에 저장된 그대로 읽었습니다. {reason}.{different} "
        "저장이 끝나지 않은 변경이 섞여 있을 수 있으니 중요한 기록은 다른 자료로도 확인하세요.",
    )


def _different_rows(read: Mapping[str, int], other: Mapping[str, int], other_ko: str) -> str:
    tables = [name for name in sorted(read.keys() | other.keys()) if read.get(name, 0) != other.get(name, 0)]
    if not tables:
        return ""
    shown = ", ".join(f"{name} {read.get(name, 0):,}행({other_ko} {other.get(name, 0):,}행)" for name in tables[:_MAX_DIFFERENT_TABLES])
    return f" 건수가 달라지는 표: {shown}{' 등' if len(tables) > _MAX_DIFFERENT_TABLES else ''}."


def _misfit(journal: Path, database: Path) -> str:
    """Why the journal cannot be shown to belong to the database; empty when its numbers agree with the header of the database.

    WHY: evidence claim: the pages of another database passed the structure check of SQLite and gave six visits nobody made.
    SQLite file format: page 1 states the size of the database (offset 28) for the change counter it was written with
    (offsets 24 and 92), and the journal states the size before the write."""
    with database.open("rb") as handle:
        stored = handle.read(100)
    with journal.open("rb") as handle:
        header = handle.read(28)
        page_size, pages = int.from_bytes(header[24:28], "big"), int.from_bytes(header[16:20], "big")
        before = _journaled_first_page(handle, header, page_size) or stored
    # WHY: SQLite file format, offset 16: 1 stands for a page of 65,536 bytes.
    stored_page_size = int.from_bytes(stored[16:18], "big")
    if page_size != (65536 if stored_page_size == 1 else stored_page_size):
        return "저널의 쪽 크기가 DB와 달라 이 DB의 저널이 아닙니다"
    if before[24:28] != before[92:96] or int.from_bytes(before[28:32], "big") != pages:
        return (
            f"저널에 적힌 DB 크기({pages:,}쪽)가 DB 머리말({int.from_bytes(before[28:32], 'big'):,}쪽)과 맞지 않아 "
            "이 DB의 저널인지 확인되지 않습니다"
        )
    if (int.from_bytes(stored[24:28], "big") - int.from_bytes(before[24:28], "big")) % 2**32 > 1:
        return "저널과 DB의 변경 번호가 이어지지 않아 다른 시점이나 다른 DB의 저널로 보입니다"
    return ""


def _journaled_first_page(journal: BinaryIO, header: bytes, page_size: int) -> bytes:
    """The first 100 bytes of page 1 as they were before the write, or empty when the journal does not hold it."""
    sector = int.from_bytes(header[20:24], "big")
    if sector < 32 or sector > 65536 or sector & (sector - 1):
        sector = 512
    size = journal.seek(0, 2)
    offset = 0
    while header[:8] == JOURNAL_MAGIC:
        records = int.from_bytes(header[8:12], "big")
        position = offset + sector
        while records and position + 4 + page_size <= size:
            journal.seek(position)
            record = journal.read(104)
            if record[:4] == b"\0\0\0\1":
                return record[4:]
            position += page_size + 8
            records -= 1
        offset = -(-position // sector) * sector
        journal.seek(offset)
        header = journal.read(12)
    return b""


def _copy_journal(source: Path, target: Path) -> bool:
    """Copy the journal without the names of other files; ``False`` when those names show that its write was finished.

    WHY: SQLite file format: a write to several databases ends when their super-journal is deleted, and the journal ends
    with the path of that file. SQLite looks for the path and deletes the file, here a path of the evidence on this PC."""
    shutil.copyfile(source, target)
    with target.open("r+b") as journal:
        while (record := _super_journal(journal)) is not None:
            start, name = record
            if not name or not source.with_name(name).is_file():
                return False
            journal.truncate(start)
    return True


def _super_journal(journal: BinaryIO) -> tuple[int, str] | None:
    """``(where the record starts, name without folder)`` of the super-journal named at the end of the journal."""
    size = journal.seek(0, 2)
    if size < 28:
        return None
    journal.seek(size - 16)
    tail = journal.read(16)
    length, checksum = int.from_bytes(tail[:4], "big"), int.from_bytes(tail[4:8], "big")
    start = size - 16 - length - 4
    if tail[8:] != JOURNAL_MAGIC or not length or start < 28:
        return None
    journal.seek(start + 4)
    name = journal.read(length)
    # WHY: SQLite adds the bytes of the name as signed characters, so a Korean path of the evidence gives another sum.
    if checksum not in {sum(name) & 0xFFFFFFFF, sum(byte - 256 if byte > 127 else byte for byte in name) & 0xFFFFFFFF}:
        return None
    return start, name.decode("utf-8", "replace").replace("\\", "/").rsplit("/", 1)[-1]


def _row_counts(connection: sqlite3.Connection) -> dict[str, int]:
    counts = {}
    for (name,) in connection.execute(
        "SELECT CAST(name AS TEXT) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall():
        quoted = name.replace('"', '""')
        try:
            counts[name] = int(connection.execute(f'SELECT count(*) FROM "{quoted}"').fetchone()[0])
        except sqlite3.Error:
            continue  # WHY: a virtual table of the evidence can need a module this SQLite does not have.
    return counts
