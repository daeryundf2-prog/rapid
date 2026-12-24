"""What the rollback journal beside a collected SQLite database says, tried on a private copy.

A journal that still holds page records means that the last write was not finished. SQLite undoes that write when it opens
the database. In an image of a running computer the bytes in the place of the journal can belong to another moment or
another database, and applying them destroys the copy, so both states are read and compared.
"""

from __future__ import annotations

import shutil
import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from .sqlite_salvage import Damage, find_damage

JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
APPLIED, NOT_APPLIED, NO_CHANGE = "applied", "not-applied", "no-change"
_MAX_DIFFERENT_TABLES = 5
_TABLE_LEAF = 0x0D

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
    if (other := _other_databases(journal)) == NO_CHANGE:
        return JournalOutcome(NO_CHANGE, working)
    undone = working.with_name("undone.sqlite")
    shutil.copyfile(working, undone)
    _copy_without_other_files(journal, undone.with_name(undone.name + "-journal"))
    misfit = other or _misfit(journal, working)
    undone_state = _state(undone, "mode=rw", open_copy)
    if undone_state is not None and not (changed := _changed_pages(undone, working)):
        return JournalOutcome(NO_CHANGE, working)
    stored_state = _state(working, "mode=ro&immutable=1", open_copy)
    if undone_state is None or not undone_state.no_worse_than(stored_state):
        return _left_out(working, "저널을 적용하면 DB가 손상됩니다" + (f". {misfit}" if misfit else ""))
    stored_rows = stored_state.rows if stored_state is not None else {}
    if misfit:
        return _left_out(working, misfit, _different_rows(stored_rows, undone_state.rows, "적용하면"))
    return JournalOutcome(
        APPLIED, undone,
        f"SQLite DB에 끝나지 않은 저장이 있어, 사본에서 저널로 {changed:,}쪽을 되돌린 뒤 읽었습니다. 저장이 끝나지 않은 변경은 결과에 "
        f"없습니다.{_different_rows(undone_state.rows, stored_rows, '적용 전')} 저널이 이 DB의 것인지는 첫 쪽의 내용으로 확인했습니다. "
        "필요하면 원본 DB와 저널 파일을 함께 확인하세요.",
    )


@dataclass(frozen=True)
class _State:
    rows: Mapping[str, int]
    damage: Damage

    def no_worse_than(self, other: _State | None) -> bool:
        """Whether this copy has no damage that ``other`` does not have too."""
        if not self.damage:
            return True
        return other is not None and self.damage.trees <= other.damage.trees and self.damage.unnamed <= other.damage.unnamed


def _state(database: Path, options: str, open_copy: OpenCopy) -> _State | None:
    try:
        with closing(open_copy(database, options)) as connection:
            connection.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return _State(_row_counts(connection), find_damage(connection))
    except sqlite3.Error:
        return None


def _changed_pages(first: Path, second: Path) -> int:
    with first.open("rb") as left, second.open("rb") as right:
        page_size = int.from_bytes(left.read(18)[16:18], "big")
        page_size = 65536 if page_size == 1 else max(page_size, 512)
        left.seek(0)
        changed = 0
        while (one := left.read(page_size)) or right.peek(1):  # type: ignore[attr-defined]
            changed += one != right.read(page_size)
        return changed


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
    """Why the journal cannot be shown to belong to the database; empty when its first page is an earlier state of page 1.

    WHY: evidence claim: the pages of another database passed the structure check of SQLite and gave visits nobody made.
    SQLite file format: page 1 holds the size of the database (offset 28), the change counter (24, 92) and the table
    definitions, and a finished write moves the counter by one. Without page 1 in the journal nothing shows whose it is."""
    with journal.open("rb") as handle:
        header = handle.read(28)
        page_size, pages = int.from_bytes(header[24:28], "big"), int.from_bytes(header[16:20], "big")
        before = next((page for number, page in _journaled_pages(handle, header, page_size) if number == 1), b"")
    with database.open("rb") as handle:
        stored = handle.read(max(page_size, 100))
    # WHY: SQLite file format, offset 16: 1 stands for a page of 65,536 bytes.
    stored_page_size = int.from_bytes(stored[16:18], "big")
    if page_size != (65536 if stored_page_size == 1 else stored_page_size):
        return "저널의 쪽 크기가 DB와 달라 이 DB의 저널이 아닙니다"
    if not before:
        return "저널에 DB 첫 쪽이 없어 이 DB의 저널인지 확인되지 않습니다"
    counted = int.from_bytes(before[28:32], "big") if before[24:28] == before[92:96] else pages
    if counted != pages:
        return f"저널에 적힌 DB 크기({pages:,}쪽)가 저널 속 첫 쪽의 크기({counted:,}쪽)와 맞지 않습니다"
    ahead = (int.from_bytes(stored[24:28], "big") - int.from_bytes(before[24:28], "big")) % 2**32
    if ahead > 1:
        return "저널과 DB의 변경 번호가 이어지지 않아 다른 시점이나 다른 DB의 저널로 보입니다"
    if (before != stored) if ahead == 0 else (before[:24] != stored[:24] or before[100:] != stored[100:]):
        return "저널 속 첫 쪽의 표 정의가 DB와 달라 이 DB의 저널인지 확인되지 않습니다"
    # WHY: SQLite writes page 1 first when it finishes a write. With page 1 as it was, other pages differ only after a write
    # too large for its memory, and then some rows of the journal still stand in the evidence. Two new profiles of one
    # browser have the same page 1.
    if ahead == 0 and not _shares_rows(journal, database, page_size):
        return "저널 속의 행이 DB에 하나도 없어 이 DB의 저널인지 확인되지 않습니다"
    return ""


def _shares_rows(journal: Path, database: Path, page_size: int) -> bool:
    """Whether a page of table rows in the journal is the same, byte for byte, in the database."""
    with journal.open("rb") as old, database.open("rb") as stored:
        for number, page in _journaled_pages(old, old.read(28), page_size):
            if page[0] == _TABLE_LEAF and page[3:5] != b"\0\0":
                stored.seek((number - 1) * page_size)
                if stored.read(page_size) == page:
                    return True
    return False


def _journaled_pages(journal: BinaryIO, header: bytes, page_size: int) -> Iterator[tuple[int, bytes]]:
    """``(number, content before the write)`` of every page in the journal."""
    sector = int.from_bytes(header[20:24], "big")
    if sector < 32 or sector > 65536 or sector & (sector - 1):
        sector = 512
    size = journal.seek(0, 2)
    offset = 0
    while header[:8] == JOURNAL_MAGIC and page_size:
        records = int.from_bytes(header[8:12], "big")
        position = offset + sector
        while records and position + 4 + page_size <= size:
            journal.seek(position)
            record = journal.read(4 + page_size)
            yield int.from_bytes(record[:4], "big"), record[4:]
            position += page_size + 8
            records -= 1
        offset = -(-position // sector) * sector
        journal.seek(offset)
        header = journal.read(12)


def _copy_without_other_files(source: Path, target: Path) -> None:
    """Copy the journal so that SQLite finds no file name at its end.

    WHY: SQLite file format: a journal can end with the path of a super-journal and a magic number. SQLite looks for that
    path and deletes the file, here a path of the evidence on this PC. Without the magic number as last bytes it reads none."""
    shutil.copyfile(source, target)
    with target.open("ab") as journal:
        journal.write(bytes(8))


def _other_databases(journal: Path) -> str:
    """``NO_CHANGE`` when a write to several databases was finished, the reason when that is unknown, else empty.

    WHY: SQLite file format: such a write ends when its super-journal is deleted, which lies beside the first database."""
    with journal.open("rb") as handle:
        size = handle.seek(0, 2)
        handle.seek(max(size - 16, 0))
        tail = handle.read(16)
        length = int.from_bytes(tail[:4], "big")
        if tail[8:] != JOURNAL_MAGIC or not length or length > size - 16:
            return ""
        handle.seek(size - 16 - length)
        name = handle.read(length)
    # WHY: SQLite adds the bytes of the name as signed characters, so a Korean path of the evidence gives another sum.
    sums = {sum(name) & 0xFFFFFFFF, sum(byte - 256 if byte > 127 else byte for byte in name) & 0xFFFFFFFF}
    if int.from_bytes(tail[4:8], "big") not in sums:
        return ""
    *folders, file_name = [part.lower() for part in name.decode("utf-8", "replace").replace("\\", "/").split("/") if part]
    if file_name and journal.with_name(file_name).is_file():
        return ""
    here = [part.lower() for part in journal.absolute().parent.as_posix().split("/")]
    recorded = [part for part in folders if not part.endswith(":")]
    if recorded and here[-len(recorded):] == recorded:
        return NO_CHANGE
    return "여러 DB에 함께 저장하던 중의 저널이라, 그 저장이 끝났는지 알 수 없습니다"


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
