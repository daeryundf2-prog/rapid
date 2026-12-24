"""Read-only access that tells a case DB without records from one that could not be read."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from ..sqlite_files import open_read_only
from .base import CaseDatabaseError


class CaseDatabaseUnreadableError(CaseDatabaseError):
    """The case DB exists but could not be read: nothing is known about the records in it."""

    def __init__(self, path: Path, cause: Exception) -> None:
        super().__init__(
            f"케이스 DB를 읽지 못해 판정과 수집 기록이 있는지 확인할 수 없습니다: {path} (원인: {cause}). "
            "DB를 쓰는 다른 작업이 끝난 뒤 다시 시도하세요. 파일이 손상됐다면 그대로 보관하고 백업을 복원하세요(case-restore)."
        )


@contextmanager
def reading_table(database: Path, table: str) -> Iterator[sqlite3.Connection | None]:
    """A read-only connection when ``database`` holds ``table``; ``None`` when the file or the table does not exist.

    Any SQLite error, also one of the caller's own queries, raises :class:`CaseDatabaseUnreadableError`.
    """
    path = database.expanduser().resolve()
    if not path.is_file():
        yield None
        return
    try:
        connection = open_read_only(path)
    except (sqlite3.Error, OSError) as exc:
        raise CaseDatabaseUnreadableError(path, exc) from exc
    try:
        connection.row_factory = sqlite3.Row
        found = connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()
        yield connection if found is not None else None
    except sqlite3.Error as exc:
        raise CaseDatabaseUnreadableError(path, exc) from exc
    finally:
        connection.close()
