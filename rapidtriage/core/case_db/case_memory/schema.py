"""Case-memory tables, append-only triggers and search index."""

from __future__ import annotations

import re
import sqlite3

from ..schema import register_schema_extension, sqlite_supports_trigram

AUDIT_TARGET_TYPE = "case_memory_entry"
FTS_TABLE = "case_memory_fts"
MEMORY_TABLES = ("case_memory_entry", "case_memory_source", "case_memory_event", FTS_TABLE)

_ENTRY_COLUMNS = (
    "id", "case_id", "citation_id", "kind", "claim_level", "text", "supersedes_id", "valid_from", "valid_to",
    "author", "author_kind", "session_ref", "created_at",
)
_IMMUTABLE_ENTRY_CHANGED = " OR ".join(f"NEW.{name} IS NOT OLD.{name}" for name in _ENTRY_COLUMNS)

_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS case_memory_entry (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL,
        citation_id TEXT NOT NULL UNIQUE,
        kind TEXT NOT NULL CHECK (kind IN ('fact', 'decision', 'open_item', 'hypothesis')),
        claim_level TEXT NOT NULL DEFAULT 'observed'
            CHECK (claim_level IN ('observed', 'heuristic', 'analyst-judgement')),
        text TEXT NOT NULL CHECK (length(text) BETWEEN 1 AND 1000),
        state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'superseded', 'withdrawn', 'done')),
        supersedes_id INTEGER REFERENCES case_memory_entry(id),
        valid_from TEXT NOT NULL DEFAULT '',
        valid_to TEXT NOT NULL DEFAULT '',
        author TEXT NOT NULL,
        author_kind TEXT NOT NULL CHECK (author_kind IN ('human', 'agent')),
        session_ref TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        closed_at TEXT NOT NULL DEFAULT '',
        closed_by TEXT NOT NULL DEFAULT '',
        close_reason TEXT NOT NULL DEFAULT '',
        FOREIGN KEY (case_id) REFERENCES case_record(case_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_memory_entry_case ON case_memory_entry(case_id, state, kind, id)",
    """
    CREATE TABLE IF NOT EXISTS case_memory_source (
        entry_id INTEGER NOT NULL REFERENCES case_memory_entry(id),
        ordinal INTEGER NOT NULL,
        collection TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT '',
        locator TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        row_sha256 TEXT NOT NULL,
        event_type TEXT NOT NULL DEFAULT '',
        row_time TEXT NOT NULL DEFAULT '',
        verdict_status TEXT NOT NULL DEFAULT '',
        verdict_version INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (entry_id, ordinal)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_memory_source_target ON case_memory_source(target_type, target_id)",
    """
    CREATE TABLE IF NOT EXISTS case_memory_event (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id INTEGER NOT NULL,
        case_id TEXT NOT NULL,
        action TEXT NOT NULL
            CHECK (action IN ('created', 'superseded', 'withdrawn', 'done', 'reopened', 'source-relinked')),
        actor TEXT NOT NULL,
        at TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        payload_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_case_memory_event_case ON case_memory_event(case_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_case_memory_event_entry ON case_memory_event(entry_id)",
    f"""
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_immutable
    BEFORE UPDATE ON case_memory_entry
    WHEN {_IMMUTABLE_ENTRY_CHANGED}
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_entry is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_closed_is_frozen
    BEFORE UPDATE ON case_memory_entry
    WHEN OLD.state IN ('superseded', 'withdrawn')
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_entry is closed');
    END
    """,
    # WHY: INSERT OR REPLACE deletes the conflicting row without firing the delete triggers
    # (SQLite recursive_triggers is off), so a replacing insert is refused before it can rewrite
    # a note, its cited row digests or its history.
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_no_replace
    BEFORE INSERT ON case_memory_entry
    WHEN EXISTS (SELECT 1 FROM case_memory_entry WHERE id = NEW.id OR citation_id = NEW.citation_id)
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_entry is append-only');
    END
    """,
    # WHY: a note cites only the evidence rows written with it; write_entries inserts the sources
    # before the created event, so a source added after that event is refused.
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_source_no_replace
    BEFORE INSERT ON case_memory_source
    WHEN EXISTS (SELECT 1 FROM case_memory_source WHERE entry_id = NEW.entry_id AND ordinal = NEW.ordinal)
        OR EXISTS (SELECT 1 FROM case_memory_event WHERE entry_id = NEW.entry_id)
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_source is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_event_no_replace
    BEFORE INSERT ON case_memory_event
    WHEN EXISTS (SELECT 1 FROM case_memory_event WHERE id = NEW.id)
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_event is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_no_delete
    BEFORE DELETE ON case_memory_entry
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_entry is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_source_no_update
    BEFORE UPDATE ON case_memory_source
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_source is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_source_no_delete
    BEFORE DELETE ON case_memory_source
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_source is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_event_no_update
    BEFORE UPDATE ON case_memory_event
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_event is append-only');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS case_memory_event_no_delete
    BEFORE DELETE ON case_memory_event
    BEGIN
        SELECT RAISE(ABORT, 'case_memory_event is append-only');
    END
    """,
    # WHY: the base schema's audit_event triggers refuse UPDATE and DELETE only; a replacing insert
    # deletes the conflicting row without its delete trigger and could rewrite who wrote a note and
    # what it said. This extension runs on every writable open, so existing case DBs gain it too.
    """
    CREATE TRIGGER IF NOT EXISTS audit_event_no_replace
    BEFORE INSERT ON audit_event
    WHEN EXISTS (SELECT 1 FROM audit_event WHERE id = NEW.id OR citation_id = NEW.citation_id)
    BEGIN
        SELECT RAISE(ABORT, 'audit_event is append-only');
    END
    """,
)
# WHY: the entry text is written NFC by write_entries (the one writer), so the index trigger copies
# it without a second encoding normalization.
_FTS_TRIGGER = f"""
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_fts_insert
    AFTER INSERT ON case_memory_entry
    BEGIN
        INSERT INTO {FTS_TABLE}(rowid, text) VALUES (new.id, new.text);
    END
"""


def memory_tables_present(connection: sqlite3.Connection) -> bool:
    names = {
        str(row[0])
        for row in connection.execute(
            f"SELECT name FROM sqlite_master WHERE name IN ({', '.join('?' for _ in MEMORY_TABLES)})", MEMORY_TABLES
        )
    }
    return names >= set(MEMORY_TABLES)


_SCHEMA_OBJECTS = (
    *(re.search(r"IF NOT EXISTS (\w+)", statement).group(1) for statement in _SCHEMA_STATEMENTS),  # type: ignore[union-attr]
    FTS_TABLE,
    "case_memory_entry_fts_insert",
)


def apply_case_memory_schema(connection: sqlite3.Connection) -> None:
    """Create the case-memory tables, triggers and index (cheap when already applied).

    Statement by statement (no ``executescript``: it commits, and the base schema's DDL-replay
    accounting counts executescript calls), like ``review_schema.apply_review_schema``.
    """
    present = {
        str(row[0])
        for row in connection.execute(
            f"SELECT name FROM sqlite_master WHERE name IN ({', '.join('?' for _ in _SCHEMA_OBJECTS)})", _SCHEMA_OBJECTS
        )
    }
    if present >= set(_SCHEMA_OBJECTS):
        return
    if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'case_record'").fetchone() is None:
        return
    # WHY: one SQLite savepoint, so an interrupted first open cannot leave the tables without
    # their append-only or search-index triggers; a later open adds any trigger still missing.
    connection.execute("SAVEPOINT case_memory_schema")
    try:
        for statement in _SCHEMA_STATEMENTS:
            connection.execute(statement)
        tokenizer = "trigram" if sqlite_supports_trigram() else "unicode61"
        connection.execute(
            f"CREATE VIRTUAL TABLE IF NOT EXISTS {FTS_TABLE} USING fts5("
            f"text, content='case_memory_entry', content_rowid='id', tokenize='{tokenizer}')"
        )
        connection.execute(_FTS_TRIGGER)
    except BaseException:
        connection.execute("ROLLBACK TO case_memory_schema")
        connection.execute("RELEASE case_memory_schema")
        raise
    connection.execute("RELEASE case_memory_schema")


register_schema_extension(apply_case_memory_schema)


def _fts_tokenizer(connection: sqlite3.Connection) -> str:
    row = connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (FTS_TABLE,)).fetchone()
    return "trigram" if row is not None and "trigram" in str(row[0] or "") else "unicode61"
