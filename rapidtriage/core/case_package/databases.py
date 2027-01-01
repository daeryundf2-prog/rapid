"""Which SQLite databases of a received case are opened: only those whose program parts this version knows."""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from functools import lru_cache
from pathlib import Path

from ..case_db.constants import SCHEMA_VERSION
from ..case_db.schema import apply_schema
from ..sqlite_files import open_read_only

SQLITE_HEADER = b"SQLite format 3\0"
# WHY: format: SQLite writes the types in small letters and the text in this form. It runs an edited schema by the text alone, whatever
# the type beside it says, so both have to fit; the indexes that it makes itself have no text.
_KIND = re.compile(r"CREATE (?:(?:VIRTUAL )?(TABLE)|(?:UNIQUE )?(INDEX)|(TRIGGER)|(VIEW))\s")
_VIRTUAL = re.compile(r"CREATE VIRTUAL TABLE\s+\S+\s+USING\s+(\w+)", re.IGNORECASE)


@lru_cache(maxsize=1)
def known_programs() -> frozenset[str]:
    """The text of every trigger and view that the program makes, as SQLite keeps it.

    WHY: evidence: versions 0.2.0 to today make the same ones, letter for letter. When one is changed, the text of the versions before
    has to be added here, or their cases can no longer be taken in."""
    known = set()
    for compressed in (False, True):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            apply_schema(connection, compressed_artifacts=compressed)
            known |= {str(row[0]) for row in connection.execute("SELECT sql FROM sqlite_master WHERE type IN ('trigger', 'view')")}
    return frozenset(known)


def is_database(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(16) == SQLITE_HEADER


def database_problem(path: Path) -> str:
    """Why the database is not opened, or an empty text.

    WHY: evidence: a trigger or view of a database runs when the program reads or writes its tables, so one made by someone else could
    change verdicts or show rows that no run found."""
    try:
        with closing(open_read_only(path)) as connection:
            connection.execute("PRAGMA trusted_schema = OFF")
            objects = connection.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
            versioned = any((kind, name) == ("table", "schema_info") for kind, name, _sql in objects)
            version = connection.execute("SELECT value FROM schema_info WHERE key = 'schema_version'").fetchone() if versioned else None
    except sqlite3.Error:
        return "데이터베이스를 읽을 수 없음"
    if version is not None and str(version[0]).isdecimal() and int(version[0]) > SCHEMA_VERSION:
        return "더 새로운 Rapid가 만듦. 이 PC의 Rapid를 업데이트한 뒤 다시 하세요"
    for kind, name, sql in objects:
        text = str(sql or "")
        named = _KIND.match(text)
        own_index = kind == "index" and sql is None and str(name).startswith("sqlite_autoindex_")
        if not own_index and (named is None or str(named[named.lastindex or 0]).lower() != kind):
            return "이 프로그램이 만들지 않은 항목이 있음"
        if kind in ("trigger", "view"):
            if text not in known_programs():
                return "이 프로그램이 만들지 않은 트리거나 뷰가 있음"
        elif text.upper().startswith("CREATE VIRTUAL TABLE"):
            module = _VIRTUAL.match(text)
            if module is None or module[1].lower() != "fts5":
                return "이 프로그램이 쓰지 않는 가상 테이블이 있음"
        elif kind == "table" and re.search(r"\bGENERATED\s+ALWAYS\b|\bAS\s*\(", re.sub(r"'(?:[^']|'')*'", "", text), re.IGNORECASE):
            return "이 프로그램이 쓰지 않는 계산 칸이 있음"
    return ""
