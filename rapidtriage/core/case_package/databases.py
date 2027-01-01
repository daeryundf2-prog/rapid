"""Which SQLite databases of a received case are opened: only those of a shape that this program makes itself.

WHY: evidence: the definitions in a database run when the program reads and writes it. A trigger, a conflict rule (``ON CONFLICT REPLACE``),
the action of a foreign key, a check, a computed column or an index can drop or change a verdict without a word, so everything that is
defined in a received database is held against what the program defines, part by part."""

from __future__ import annotations

import re
import sqlite3
import threading
from collections import defaultdict
from contextlib import closing
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from ..case_db.constants import SCHEMA_VERSION
from ..case_db.earlier_decisions import ANSWER_TABLE_SQL
from ..case_db.row_links import ROW_LINK_TABLE_SQL
from ..case_db.row_templates import ROW_TEMPLATE_TABLE_SQL
from ..case_db.run_search_rows import create_row_indexes
from ..case_db.schema import apply_schema, register_case_db_functions
from ..case_db.superseded import SUPERSEDED_TABLE_SQL
from ..search_index.schema import (
    HISTORY_TABLE_SQL,
    TOKENIZER_FALLBACK,
    TOKENIZER_TRIGRAM,
    create_schema,
)
from ..sqlite_files import open_read_only
from .contents import stop_if

SQLITE_HEADER = b"SQLite format 3\0"
# WHY: format: SQLite writes the types in small letters and the text in this form. It runs an edited schema by the text alone, whatever
# the type beside it says, so both have to fit; the indexes that it makes itself have no text.
_KIND = re.compile(r"CREATE (?:(?:VIRTUAL )?(TABLE)|(?:UNIQUE )?(INDEX)|(TRIGGER)|(VIEW))[ \t\n\f\r]")
# WHY: format: only these five are blanks for SQLite; any other, like U+00A0, is a letter of a name, and a rule behind it is none.
_TOKEN = re.compile(r"[ \t\n\f\r]+|--[^\n]*|/\*.*?\*/|('(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|\w+|.)", re.DOTALL)
_OPERATIONS_UNASKED = 10_000
_TABLE_RULES = ("PRIMARY", "UNIQUE", "FOREIGN", "CHECK", "CONSTRAINT")
# WHY: format: SQLite makes these itself, for AUTOINCREMENT and for ANALYZE.
_OWN_TABLES = (
    "CREATE TABLE sqlite_sequence(name,seq)", "CREATE TABLE sqlite_stat1(tbl,idx,stat)", "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)",
)  # fmt: skip

# WHY: evidence: cases of earlier versions have to be taken in. They made this index, which is replaced when a case database is next
# written; everything else that a version since 0.2.0 defined is a part of what this one defines.
_EARLIER = ("CREATE INDEX idx_review_mark_case_target ON review_mark(case_id, target_type, target_id)",)


def _tokens(sql: str) -> list[str]:
    """The words of a definition, without blanks and comments; only the texts keep their letter case."""
    found = (match[1] for match in _TOKEN.finditer(sql))
    return [token.upper() if token.isascii() and token[0] not in "'\"" else token for token in found if token]


def _name(token: str) -> str:
    """The name in ``token``; the tables that a case database keeps for each import have one name for all imports."""
    return re.sub(r"^(FILE_ROW_INDEX|EVENT_ROW_INDEX|EVENT_ROW_CHUNK)_[0-9]+", r"\1_#", token.strip("'\"").upper())


@dataclass
class _Table:
    parts: set[str] = field(default_factory=set)
    """Every column and rule that a version of the program defines."""
    rules: set[str] = field(default_factory=set)
    """The rules over the whole table that all versions have."""
    ends: set[str] = field(default_factory=set)
    """What stands behind the brackets, like ``WITHOUT ROWID``."""


def _split(tokens: list[str]) -> tuple[list[str], str]:
    """The parts between the outer brackets of a table, and what stands behind them."""
    parts: list[list[str]] = [[]]
    depth = 0
    for at, token in enumerate(tokens):
        depth += (token == "(") - (token == ")")
        if depth == 0:
            return [" ".join(part) for part in parts], " ".join(tokens[at + 1 :])
        if token == "," and depth == 1:
            parts.append([])
        elif at:
            parts[-1].append(token)
    return [" ".join(part) for part in parts], "<no end>"


class _Shapes:
    """What the program defines: its tables part by part, and everything else as a whole."""

    def __init__(self) -> None:
        self.tables: defaultdict[str, _Table] = defaultdict(_Table)
        self.others: set[tuple[str, ...]] = set()
        self.programs: set[str] = set()

    def add(self, sql: str) -> None:
        tokens = _tokens(sql)
        if tokens[1] in ("TRIGGER", "VIEW"):
            self.programs.add(sql)
        elif tokens[1] == "TABLE":
            table, (parts, end) = self.tables[_name(tokens[2])], _split(tokens[3:])
            table.parts.update(parts)
            table.rules.update(part for part in parts if part.startswith(_TABLE_RULES))
            table.ends.add(end)
        else:
            self.others.add((*tokens[:2], *map(_name, tokens[2:4]), *tokens[4:]))

    def problem(self, kind: str, name: str, sql: str) -> str:
        """Why the program never made this definition, or an empty text."""
        tokens = _tokens(sql)
        if kind in ("trigger", "view"):
            # WHY: evidence: versions 0.2.0 to today make the same ones, letter for letter.
            return "" if sql in self.programs else "이 프로그램이 만들지 않은 트리거나 뷰가 있음"
        if tokens[1] != "TABLE":
            return "" if (*tokens[:2], *map(_name, tokens[2:4]), *tokens[4:]) in self.others else f"이 프로그램이 만들지 않은 색인이 있음: {name[:80]}"
        table = self.tables.get(_name(tokens[2]))
        if table is None or tokens[2].strip("'\"").upper() != name.upper():
            return f"이 프로그램이 만들지 않은 표가 있음: {name[:80]}"
        parts, end = _split(tokens[3:])
        if not table.parts.issuperset(parts) or len(set(parts)) != len(parts) or not table.rules.issubset(parts) or end not in table.ends:
            return f"표의 규칙이 이 프로그램이 만든 것과 다름: {name[:80]}"
        return ""


@lru_cache(maxsize=1)
def known_shapes() -> _Shapes:
    shapes = _Shapes()

    def learn(connection: sqlite3.Connection) -> None:
        for (sql,) in connection.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall():
            shapes.add(str(sql))

    for compressed in (False, True):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.row_factory = sqlite3.Row
            apply_schema(connection, compressed_artifacts=compressed)
            for statement in (ANSWER_TABLE_SQL, ROW_LINK_TABLE_SQL, ROW_TEMPLATE_TABLE_SQL, SUPERSEDED_TABLE_SQL, HISTORY_TABLE_SQL):
                connection.execute(statement)
            create_row_indexes(connection, 1)
            learn(connection)
    for tokenizer in (TOKENIZER_TRIGRAM, TOKENIZER_FALLBACK):
        with closing(sqlite3.connect(":memory:")) as connection:
            create_schema(connection, tokenizer, with_indexes=True)
            learn(connection)
    for statement in (*_OWN_TABLES, *_EARLIER):
        shapes.add(statement)
    return shapes


def is_database(path: Path) -> bool:
    with path.open("rb") as stream:
        return stream.read(16) == SQLITE_HEADER


def database_problem(path: Path, cancelled: threading.Event | None = None) -> str:
    """Why the database is not opened, or an empty text."""
    try:
        with closing(open_read_only(path)) as connection:
            if cancelled is not None:
                connection.set_progress_handler(cancelled.is_set, _OPERATIONS_UNASKED)
            connection.execute("PRAGMA trusted_schema = OFF")
            objects = connection.execute("SELECT type, name, sql FROM sqlite_master").fetchall()
            versioned = any((kind, name) == ("table", "schema_info") for kind, name, _sql in objects)
            version = connection.execute("SELECT value FROM schema_info WHERE key = 'schema_version'").fetchone() if versioned else None
            if version is not None and str(version[0]).isdecimal() and int(version[0]) > SCHEMA_VERSION:
                return "더 새로운 Rapid가 만듦. 이 PC의 Rapid를 업데이트한 뒤 다시 하세요"
            for kind, name, sql in objects:
                text = str(sql or "")
                named = _KIND.match(text)
                own_index = kind == "index" and sql is None and str(name).startswith("sqlite_autoindex_")
                if own_index:
                    continue
                if named is None or str(named[named.lastindex or 0]).lower() != kind:
                    return "이 프로그램이 만들지 않은 항목이 있음"
                if problem := known_shapes().problem(kind, str(name), text):
                    return problem
            register_case_db_functions(connection)
            # WHY: format: an edited schema can also let two tables share their pages, so that one is written over by the other.
            return "" if connection.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok" else "데이터베이스가 손상됨"
    except sqlite3.Error:
        stop_if(cancelled)
        return "데이터베이스를 읽을 수 없음"
