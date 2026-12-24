"""Case memory: append-only analysis notes in a run's case DB (docs/ai-action-api.md, "케이스 메모").

An examiner or an agent working a case over several sessions writes down what it found
(``fact``), what it decided (``decision``), what is left (``open_item``) and what it suspects
(``hypothesis``). The next session reads a short, budget-capped brief instead of searching the
run again. The notes are a work record, not evidence: the verdict of a row stays the review
mark (``review_mark``), and every fact cites the rows it rests on.

Tables (registered as a schema extension, so an older case DB gains them on its next writable
open; ``SCHEMA_VERSION`` does not change):

* ``case_memory_entry`` -- one note. Append-only: only ``state`` / ``closed_at`` / ``closed_by`` /
  ``close_reason`` may change (supersede, withdraw, done, reopen); a superseded or withdrawn
  entry never changes again, nothing is ever deleted.
* ``case_memory_source`` -- the rows a note cites: run locator (the console's ``row=`` value),
  the case DB target it resolved to, the SHA-256 of the run-output row when it was written
  (``core.case.source_row_sha256``), its event type and time, and the row's verdict status and
  history version at that moment. Append-only.
* ``case_memory_event`` -- the note's own history (created, superseded, withdrawn, done,
  reopened, source-relinked). Append-only. Every write also leaves an ``audit_event`` row
  (``memory.*``), so the report's audit hash chain covers who noted what when.
* ``case_memory_fts`` -- FTS5 over the note text: ``trigram`` (Korean words with particles match
  their stem; the ``indexed_document_trigram`` rule), ``unicode61`` on SQLite < 3.34. Queries of
  1-2 characters scan the note text for the substring, as the document search does (trigram
  cannot match them). Text is stored NFC.

Local only: nothing here calls a network service or an embedding model. Extension point for
semantic search, not implemented: an optional ``rapidtriage[memory-embed]`` extra would keep
vectors of a local ONNX model (``HF_HUB_OFFLINE=1``) in ``case_memory_vec(entry_id, model, dim,
vector BLOB)`` and rank ``search_entries`` hits by them next to FTS.
"""

from __future__ import annotations

import contextlib
import contextvars
import datetime as dt
import hashlib
import json
import math
import re
import sqlite3
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field

from ..report_markdown import markdown_code, markdown_line, markdown_text
from ..textnorm import normalize_nfc
from .base import CaseDatabaseError, now_iso
from .review_conflict import history_versions, mark_version
from .review_verdict import verdict_select_sql
from .schema import register_schema_extension, sqlite_supports_trigram

__all__ = [
    "BRIEF_DEFAULT_TOKENS",
    "BRIEF_MAX_TOKENS",
    "BRIEF_MIN_TOKENS",
    "CLAIM_LEVELS",
    "ENTRIES_MAX",
    "MEMORY_KINDS",
    "MEMORY_STATES",
    "SOURCES_MAX",
    "TEXT_MAX",
    "CaseMemoryError",
    "MarkMemory",
    "MemoryDraft",
    "MemorySource",
    "apply_case_memory_schema",
    "build_brief",
    "case_memory_markdown",
    "case_memory_report",
    "close_entry",
    "estimate_tokens",
    "get_entry",
    "integrity_warnings",
    "list_entries",
    "mark_memory_scope",
    "memory_refs_for_target",
    "memory_tables_present",
    "search_entries",
    "validate_draft",
    "write_entries",
    "write_pending_mark_memory",
]

MEMORY_KINDS = ("fact", "decision", "open_item", "hypothesis")
KIND_LABELS = {"fact": "메모상 사실", "decision": "결정", "open_item": "남은 일", "hypothesis": "가설"}
CLAIM_LEVELS = ("observed", "heuristic", "analyst-judgement")
CLAIM_LABELS = {"observed": "관찰(observed)", "heuristic": "추정(heuristic)", "analyst-judgement": "분석관 판단"}
# WHY: a fact is an observation (CHARTER: claims allowed are observed / heuristic) of the evidence;
# an analyst's interpretation is a decision or a hypothesis, never a fact.
FACT_CLAIM_LEVELS = ("observed", "heuristic")
DEFAULT_CLAIM_LEVEL = {
    "fact": "observed",
    "decision": "analyst-judgement",
    "open_item": "analyst-judgement",
    "hypothesis": "heuristic",
}
MEMORY_STATES = ("active", "superseded", "withdrawn", "done")
CLOSED_STATES = ("superseded", "withdrawn")
TEXT_MAX = 1000
ENTRIES_MAX = 50
SOURCES_MAX = 200
SEARCH_LIMIT_MAX = 100
VALID_TIME_MAX = 64
SESSION_REF_MAX = 200
# WHY: brief size (rapid-case-memory-study §3.3, §5.5): default 2,000 tokens, at most 4,000 (below the
# ~6k break-even where re-reading the evidence brief every turn eats what it saves); 0.85 tokens per
# character is the measured 0.73-0.80 (Korean + locators) rounded up.
BRIEF_DEFAULT_TOKENS = 2000
BRIEF_MIN_TOKENS = 500
BRIEF_MAX_TOKENS = 4000
TOKENS_PER_CHAR = 0.85
ONE_LINE_CHARS = 60
BRIEF_STALE_LINES = 5
BRIEF_SOURCE_LINES = 3
BRIEF_ORDER = ("open_item", "decision", "fact", "hypothesis")
UNRESOLVED_TARGET = "unresolved"
AUDIT_TARGET_TYPE = "case_memory_entry"
FTS_TABLE = "case_memory_fts"
SUBSTRING_QUERY_MAX_CHARS = 2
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
    # Two lookups, not one ``id = … OR citation_id = …``: with statistics taken while the table was
    # nearly empty SQLite planned the OR as a full scan per insert, and a 40,000-row bulk write took
    # a minute. Each lookup is an indexed equality whatever the statistics say.
    """
    CREATE TRIGGER IF NOT EXISTS audit_event_no_replace_indexed
    BEFORE INSERT ON audit_event
    WHEN EXISTS (SELECT 1 FROM audit_event WHERE id = NEW.id)
        OR EXISTS (SELECT 1 FROM audit_event WHERE citation_id = NEW.citation_id)
    BEGIN
        SELECT RAISE(ABORT, 'audit_event is append-only');
    END
    """,
)
# WHY: the same audit-evidence rule written as one OR (replaced by ``audit_event_no_replace_indexed``
# in the same savepoint).
_SCANNING_AUDIT_TRIGGER = "audit_event_no_replace"
# WHY: the entry text is written NFC by write_entries (the one writer), so the index trigger copies
# it without a second encoding normalization.
_FTS_TRIGGER = f"""
    CREATE TRIGGER IF NOT EXISTS case_memory_entry_fts_insert
    AFTER INSERT ON case_memory_entry
    BEGIN
        INSERT INTO {FTS_TABLE}(rowid, text) VALUES (new.id, new.text);
    END
"""


class CaseMemoryError(CaseDatabaseError):
    """A Korean, user-facing case-memory error with an HTTP status hint."""

    def __init__(self, message: str, *, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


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
        connection.execute(f"DROP TRIGGER IF EXISTS {_SCANNING_AUDIT_TRIGGER}")
    except BaseException:
        connection.execute("ROLLBACK TO case_memory_schema")
        connection.execute("RELEASE case_memory_schema")
        raise
    connection.execute("RELEASE case_memory_schema")


register_schema_extension(apply_case_memory_schema)


def _fts_tokenizer(connection: sqlite3.Connection) -> str:
    row = connection.execute("SELECT sql FROM sqlite_master WHERE name = ?", (FTS_TABLE,)).fetchone()
    return "trigram" if row is not None and "trigram" in str(row[0] or "") else "unicode61"


@dataclass(frozen=True)
class MemorySource:
    """One cited row: its run locator, the case DB target it resolved to and what it held."""

    collection: str
    kind: str
    locator: str
    target_type: str
    target_id: str
    row_sha256: str
    event_type: str = ""
    row_time: str = ""
    # WHY: only set when copying an immutable source from an earlier run, to keep its original verdict provenance.
    original_verdict: tuple[str, int] | None = None


@dataclass
class MemoryDraft:
    kind: str
    text: str
    claim_level: str = ""
    sources: list[MemorySource] = field(default_factory=list)
    valid_from: str = ""
    valid_to: str = ""
    supersedes: str = ""


# WHY: embedding, override and isolate controls reorder how the rest of a line displays, so a note
# could name an evidence file differently in the brief and the report than it was written (U+202E RLO).
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _clean_text(value: object, *, label: str, limit: int) -> str:
    # WHY: Windows clients send CRLF; LF is the one line end the brief and the report formats render.
    text = unicodedata.normalize("NFC", str(value or "")).replace("\r\n", "\n").strip()
    if any(unicodedata.category(ch) == "Cc" and ch not in "\n\t" for ch in text):
        raise CaseMemoryError(f"{label}에 제어 문자를 쓸 수 없습니다.")
    if any(ch in _BIDI_CONTROLS for ch in text):
        raise CaseMemoryError(f"{label}에 글자 방향 제어 문자(U+202A–U+202E, U+2066–U+2069)를 쓸 수 없습니다.")
    if len(text) > limit:
        raise CaseMemoryError(f"{label}은(는) {limit:,}자 이하여야 합니다(지금 {len(text):,}자).")
    # WHY: zero-width characters (format category) display as nothing, so a text of only those and
    # spaces is empty to a reader of the report formats.
    if all(ch.isspace() or unicodedata.category(ch) == "Cf" for ch in text):
        return ""
    return text


def _valid_time(value: object, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > VALID_TIME_MAX:
        raise CaseMemoryError(f"{label}은(는) ISO 8601 시각이어야 합니다.")
    try:
        _instant(text)
    except ValueError:
        raise CaseMemoryError(f"{label}은(는) ISO 8601 시각이어야 합니다: {text[:40]}") from None
    return text


def _instant(text: str) -> dt.datetime:
    moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    # WHY: memory times are UTC (the report says so), so a time without an offset is read as UTC.
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=dt.timezone.utc)


def validate_draft(
    *,
    kind: object,
    text: object,
    claim_level: object = "",
    source_count: int = 0,
    valid_from: object = "",
    valid_to: object = "",
) -> tuple[str, str, str, str, str]:
    """``(kind, text, claim_level, valid_from, valid_to)`` checked and normalised; Korean 422 otherwise."""
    kind_text = str(kind or "").strip()
    if kind_text not in MEMORY_KINDS:
        raise CaseMemoryError("kind는 fact, decision, open_item, hypothesis 중 하나여야 합니다.")
    body = _clean_text(text, label="메모 본문(text)", limit=TEXT_MAX)
    if not body:
        raise CaseMemoryError("메모 본문(text)을 입력하세요.")
    level = str(claim_level or "").strip() or DEFAULT_CLAIM_LEVEL[kind_text]
    if level not in CLAIM_LEVELS:
        raise CaseMemoryError("claim_level은 observed, heuristic, analyst-judgement 중 하나여야 합니다.")
    if kind_text == "fact":
        if level not in FACT_CLAIM_LEVELS:
            raise CaseMemoryError(
                "사실(fact)의 claim_level은 observed 또는 heuristic만 쓸 수 있습니다. 분석관 판단은 decision이나 hypothesis로 적으세요."
            )
        if source_count < 1:
            raise CaseMemoryError("사실(fact)에는 근거 행이 하나 이상 필요합니다.")
    if source_count > SOURCES_MAX:
        raise CaseMemoryError(f"한 항목의 근거 행은 최대 {SOURCES_MAX}개입니다(지금 {source_count:,}개).")
    start, end = _valid_time(valid_from, "valid_from"), _valid_time(valid_to, "valid_to")
    if start and end and _instant(start) > _instant(end):
        raise CaseMemoryError("valid_from은 valid_to보다 늦을 수 없습니다.")
    return kind_text, body, level, start, end


def check_entry_count(count: int) -> None:
    if count < 1:
        raise CaseMemoryError("쓸 메모(entries)가 없습니다.")
    if count > ENTRIES_MAX:
        raise CaseMemoryError(f"한 번에 쓸 수 있는 메모는 최대 {ENTRIES_MAX}건입니다(지금 {count:,}건).")


def clean_session_ref(value: object) -> str:
    return _clean_text(value, label="session_ref", limit=SESSION_REF_MAX)


def clean_reason(value: object, *, label: str = "사유(reason)") -> str:
    return _clean_text(value, label=label, limit=TEXT_MAX)


def author_kind_of(author: str) -> str:
    return "agent" if author.casefold().startswith("agent:") else "human"


def _next_citation(connection: sqlite3.Connection, case_id: str, kind: str) -> str:
    # WHY: function-local because database.py (the case SQLite schema owner) imports this module (mark hook), so a module-level import cycles.
    from .database import next_citation_id_for_connection

    return next_citation_id_for_connection(connection, case_id, kind)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _audit(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    actor: str,
    action: str,
    citation_id: str,
    params: Mapping[str, object],
    timestamp: str,
) -> None:
    """``audit_event`` row of a memory write (the review mark's snapshot style, database.py)."""
    connection.execute(
        """
        INSERT INTO audit_event (
            citation_id, case_id, actor, action, target_type, target_id,
            timestamp, tool_name, tool_version, params_json, result, error
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'rapidtriage', '', ?, 'ok', '')
        """,
        (
            _next_citation(connection, case_id, "audit"),
            case_id,
            actor,
            action,
            AUDIT_TARGET_TYPE,
            citation_id,
            timestamp,
            _json(dict(params)),
        ),
    )
    connection.execute("UPDATE case_record SET updated_at = ? WHERE case_id = ?", (timestamp, case_id))


def _event(
    connection: sqlite3.Connection,
    case_id: str,
    entry_id: int,
    *,
    action: str,
    actor: str,
    at: str,
    reason: str = "",
    payload: Mapping[str, object] | None = None,
) -> None:
    connection.execute(
        "INSERT INTO case_memory_event (entry_id, case_id, action, actor, at, reason, payload_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (entry_id, case_id, action, actor, at, reason, _json(dict(payload or {}))),
    )


def current_verdict(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> dict[str, object]:
    """The row's verdict now: ``status`` (``unreviewed`` without a mark), version token, who set it and when."""
    if target_type == UNRESOLVED_TARGET or not target_id:
        return {"status": "", "version": 0, "by": "", "at": ""}
    row = connection.execute(
        f"SELECT status, {verdict_select_sql(connection)} FROM review_mark "
        "WHERE case_id = ? AND target_type = ? AND target_id = ? LIMIT 1",
        (case_id, target_type, target_id),
    ).fetchone()
    return {
        "status": str(row[0] or "unreviewed") if row is not None else "unreviewed",
        "version": mark_version(connection, case_id, target_type, target_id),
        "by": str(row[1] or "") if row is not None else "",
        "at": str(row[2] or "") if row is not None else "",
    }


def _source_payload(source: MemorySource, verdict: Mapping[str, object]) -> dict[str, object]:
    return {
        "collection": source.collection,
        "kind": source.kind,
        "locator": source.locator,
        "target_type": source.target_type,
        "target_id": source.target_id,
        "row_sha256": source.row_sha256,
        "event_type": source.event_type,
        "row_time": source.row_time,
        "verdict_status": verdict["status"],
        "verdict_version": verdict["version"],
    }


def _entry_row(connection: sqlite3.Connection, case_id: str, citation_id: str) -> sqlite3.Row:
    row = connection.execute(
        "SELECT * FROM case_memory_entry WHERE case_id = ? AND citation_id = ?", (case_id, citation_id)
    ).fetchone()
    if row is None:
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    return row


def write_entries(
    connection: sqlite3.Connection,
    case_id: str,
    drafts: Sequence[MemoryDraft],
    *,
    author: str,
    session_ref: str = "",
    created_at: str | None = None,
    payloads: Sequence[Mapping[str, object]] | None = None,
) -> list[dict[str, object]]:
    """Insert ``drafts`` in the caller's write transaction; all or nothing.

    A draft that ``supersedes`` an entry closes it as ``superseded`` in the same transaction
    (409 when it is not active). Each entry gets a ``created`` event and a ``memory.created``
    audit row (``memory.superseded`` for the entry it replaces). ``payloads`` (one per draft)
    go into the ``created`` event and audit parameters (mark selection, tag ids, carry origin).
    """
    if connection.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone() is None:
        raise CaseMemoryError(f"케이스를 찾을 수 없습니다: {case_id}", status=404)
    apply_case_memory_schema(connection)
    # WHY: the API and the replay carry validate first, but this is the one writer: a draft that skipped
    # validation (a fact without cited rows, a fact as analyst judgement) is refused here too, and the
    # audit row records the same normalised text and SHA-256 the table stores.
    checked = [
        validate_draft(
            kind=draft.kind, text=draft.text, claim_level=draft.claim_level, source_count=len(draft.sources),
            valid_from=draft.valid_from, valid_to=draft.valid_to,
        )
        for draft in drafts
    ]
    _with_row_factory(connection)
    author_kind = author_kind_of(author)
    written: list[dict[str, object]] = []
    for index, draft in enumerate(drafts):
        kind, text, claim_level, valid_from, valid_to = checked[index]
        timestamp = created_at or now_iso()
        superseded: sqlite3.Row | None = None
        if draft.supersedes:
            superseded = _entry_row(connection, case_id, draft.supersedes)
            if str(superseded["state"]) != "active":
                raise CaseMemoryError(
                    f"이미 닫힌 메모 항목입니다(상태 {superseded['state']}): {draft.supersedes}", status=409
                )
        citation_id = _next_citation(connection, case_id, "memory")
        cursor = connection.execute(
            """
            INSERT INTO case_memory_entry (
                case_id, citation_id, kind, claim_level, text, state, supersedes_id, valid_from, valid_to,
                author, author_kind, session_ref, created_at
            )
            VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                citation_id,
                kind,
                claim_level,
                text,
                int(superseded["id"]) if superseded is not None else None,
                valid_from,
                valid_to,
                author,
                author_kind,
                session_ref,
                timestamp,
            ),
        )
        entry_id = int(cursor.lastrowid or 0)
        sources: list[dict[str, object]] = []
        for ordinal, source in enumerate(draft.sources):
            if source.original_verdict is None:
                verdict = current_verdict(connection, case_id, source.target_type, source.target_id)
            else:
                status, version = source.original_verdict
                verdict = {"status": status, "version": version}
            payload = _source_payload(source, verdict)
            connection.execute(
                """
                INSERT INTO case_memory_source (
                    entry_id, ordinal, collection, kind, locator, target_type, target_id, row_sha256,
                    event_type, row_time, verdict_status, verdict_version
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry_id,
                    ordinal,
                    source.collection,
                    source.kind,
                    source.locator,
                    source.target_type,
                    source.target_id,
                    source.row_sha256,
                    source.event_type,
                    source.row_time,
                    str(verdict["status"]),
                    int(verdict["version"]),  # type: ignore[call-overload]
                ),
            )
            sources.append(payload)
        extra = dict(payloads[index]) if payloads is not None and index < len(payloads) else {}
        created_payload = {"source_count": len(sources), **extra}
        if draft.supersedes:
            created_payload["supersedes"] = draft.supersedes
        _event(connection, case_id, entry_id, action="created", actor=author, at=timestamp, payload=created_payload)
        _audit(
            connection,
            case_id,
            actor=author,
            action="memory.created",
            citation_id=citation_id,
            timestamp=timestamp,
            # WHY: the payload goes first so it can never overwrite what integrity_warnings compares
            # the stored note with (text digest, sources, provenance of the write).
            params={
                **extra,
                "kind": kind,
                "claim_level": claim_level,
                "text": text,
                "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "valid_from": valid_from,
                "valid_to": valid_to,
                "author_kind": author_kind,
                "session_ref": session_ref,
                "supersedes": draft.supersedes,
                "sources": sources,
            },
        )
        if superseded is not None:
            reason = f"{citation_id}(으)로 대체"
            connection.execute(
                "UPDATE case_memory_entry SET state = 'superseded', closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ?",
                (timestamp, author, reason, int(superseded["id"])),
            )
            _event(
                connection, case_id, int(superseded["id"]), action="superseded", actor=author, at=timestamp,
                reason=reason, payload={"superseded_by": citation_id},
            )
            _audit(
                connection, case_id, actor=author, action="memory.superseded", citation_id=str(superseded["citation_id"]),
                timestamp=timestamp, params={"superseded_by": citation_id, "reason": reason},
            )
        written.append(_entry_payload(_entry_row(connection, case_id, citation_id), sources))
    return written


_CLOSE_ACTIONS = {"withdraw": ("withdrawn", "memory.withdrawn"), "done": ("done", "memory.done"), "reopen": ("reopened", "memory.reopened")}


def close_entry(
    connection: sqlite3.Connection,
    case_id: str,
    citation_id: str,
    *,
    action: str,
    actor: str,
    reason: str = "",
) -> dict[str, object]:
    """Withdraw (reason required), mark an open item done, or reopen a done item; never delete."""
    if not memory_tables_present(connection):
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    _with_row_factory(connection)
    event_action, audit_action = _CLOSE_ACTIONS[action]
    row = _entry_row(connection, case_id, citation_id)
    state = str(row["state"])
    timestamp = now_iso()
    if action == "withdraw":
        if not reason:
            raise CaseMemoryError("철회 사유(reason)를 입력하세요.")
        if state in CLOSED_STATES:
            raise CaseMemoryError(f"이미 닫힌 메모 항목입니다(상태 {state}): {citation_id}", status=409)
        update = ("withdrawn", timestamp, actor, reason)
    elif action == "done":
        if str(row["kind"]) != "open_item":
            raise CaseMemoryError("완료(done)는 남은 일(open_item)에만 쓸 수 있습니다.")
        if state != "active":
            raise CaseMemoryError(f"이미 닫힌 메모 항목입니다(상태 {state}): {citation_id}", status=409)
        update = ("done", timestamp, actor, reason)
    else:
        if state != "done":
            raise CaseMemoryError(f"완료(done) 상태인 항목만 다시 열 수 있습니다(상태 {state}): {citation_id}", status=409)
        update = ("active", "", "", "")
    connection.execute(
        "UPDATE case_memory_entry SET state = ?, closed_at = ?, closed_by = ?, close_reason = ? WHERE id = ?",
        (*update, int(row["id"])),
    )
    _event(connection, case_id, int(row["id"]), action=event_action, actor=actor, at=timestamp, reason=reason)
    _audit(
        connection, case_id, actor=actor, action=audit_action, citation_id=citation_id, timestamp=timestamp,
        params={"reason": reason, "previous_state": state, "state": update[0]},
    )
    return get_entry(connection, case_id, citation_id)


def relink_event(
    connection: sqlite3.Connection, case_id: str, citation_id: str, *, actor: str, relinked: Sequence[Mapping[str, object]]
) -> None:
    """``source-relinked`` of a carried entry whose cited rows moved (or could not be found) in a replay."""
    row = _entry_row(connection, case_id, citation_id)
    timestamp = now_iso()
    payload = {"sources": [dict(item) for item in relinked]}
    _event(connection, case_id, int(row["id"]), action="source-relinked", actor=actor, at=timestamp, payload=payload)
    _audit(connection, case_id, actor=actor, action="memory.source-relinked", citation_id=citation_id, timestamp=timestamp, params=payload)


@dataclass
class MarkMemory:
    """A ``decision`` the action API's ``mark`` writes with its marks (one transaction).

    ``sources`` are keyed by ``(collection, kind, locator)``; ``payload`` (selection, totals, tag
    ids) goes into the created event and audit row. ``written`` holds the entry once written.
    """

    text: str
    claim_level: str
    author: str
    sources: dict[tuple[str, str, str], MemorySource]
    payload: dict[str, object]
    session_ref: str = ""
    written: dict[str, object] | None = None


_PENDING_MARK_MEMORY: contextvars.ContextVar[MarkMemory | None] = contextvars.ContextVar(
    "rapidtriage_pending_mark_memory", default=None
)


@contextlib.contextmanager
def mark_memory_scope(memory: MarkMemory) -> Iterator[MarkMemory]:
    """Within the block the review batch writes ``memory`` in its own write transaction."""
    reset = _PENDING_MARK_MEMORY.set(memory)
    try:
        yield memory
    finally:
        _PENDING_MARK_MEMORY.reset(reset)


def write_pending_mark_memory(connection: sqlite3.Connection, case_id: str, targets: Sequence[Mapping[str, object]]) -> None:
    """Write the pending mark decision (if any) citing the marked ``targets``; called inside the batch.

    The cited rows are the batch's targets, in order, up to ``SOURCES_MAX``; each source records
    the verdict version the batch just wrote, so the history shows which mark it explains.
    """
    memory = _PENDING_MARK_MEMORY.get()
    if memory is None or memory.written is not None:
        return
    sources: list[MemorySource] = []
    for target in targets:
        key = (str(target.get("collection") or ""), str(target.get("kind") or ""), str(target.get("locator") or ""))
        known = memory.sources.get(key)
        if known is None:
            continue
        sources.append(
            MemorySource(
                collection=known.collection,
                kind=known.kind,
                locator=known.locator,
                target_type=str(target["target_type"]),
                target_id=str(target["target_id"]),
                row_sha256=known.row_sha256,
                event_type=known.event_type,
                row_time=known.row_time,
            )
        )
        if len(sources) >= SOURCES_MAX:
            break
    draft = MemoryDraft(kind="decision", text=memory.text, claim_level=memory.claim_level, sources=sources)
    # WHY: tags by id keep row identity across a rename: the mark's tag_ids, or the ids its add_tags names got.
    mark = memory.payload.get("mark")
    mark = mark if isinstance(mark, Mapping) else {}
    tag_ids = [int(item) for item in mark.get("tag_ids") or []]
    for name in mark.get("add_tags") or []:
        row = connection.execute(
            "SELECT id FROM case_tag WHERE case_id = ? AND deleted_at = '' AND name = ? COLLATE NOCASE",
            (case_id, normalize_nfc(" ".join(str(name).split()))),
        ).fetchone()
        if row is not None and int(row[0]) not in tag_ids:
            tag_ids.append(int(row[0]))
    payload = {**memory.payload, "tag_ids": tag_ids}
    memory.written = write_entries(
        connection, case_id, [draft], author=memory.author, session_ref=memory.session_ref, payloads=[payload]
    )[0]


def _entry_payload(row: sqlite3.Row, sources: list[dict[str, object]]) -> dict[str, object]:
    return {
        "citation_id": str(row["citation_id"]),
        "kind": str(row["kind"]),
        "kind_label": KIND_LABELS[str(row["kind"])],
        "claim_level": str(row["claim_level"]),
        "text": str(row["text"]),
        "state": str(row["state"]),
        "supersedes_id": row["supersedes_id"],
        "valid_from": str(row["valid_from"] or ""),
        "valid_to": str(row["valid_to"] or ""),
        "author": str(row["author"]),
        "author_kind": str(row["author_kind"]),
        "session_ref": str(row["session_ref"] or ""),
        "created_at": str(row["created_at"]),
        "closed_at": str(row["closed_at"] or ""),
        "closed_by": str(row["closed_by"] or ""),
        "close_reason": str(row["close_reason"] or ""),
        "source_count": len(sources),
        "sources": sources,
    }


def _sources_by_entry(connection: sqlite3.Connection, entry_ids: Sequence[int]) -> dict[int, list[dict[str, object]]]:
    grouped: dict[int, list[dict[str, object]]] = {entry_id: [] for entry_id in entry_ids}
    for start in range(0, len(entry_ids), 500):
        chunk = list(entry_ids[start : start + 500])
        if not chunk:
            continue
        for row in connection.execute(
            f"SELECT * FROM case_memory_source WHERE entry_id IN ({', '.join('?' for _ in chunk)}) ORDER BY entry_id, ordinal",
            chunk,
        ):
            grouped[int(row["entry_id"])].append(
                {
                    "ordinal": int(row["ordinal"]),
                    "collection": str(row["collection"]),
                    "kind": str(row["kind"] or ""),
                    "locator": str(row["locator"]),
                    "target_type": str(row["target_type"]),
                    "target_id": str(row["target_id"]),
                    "row_sha256": str(row["row_sha256"]),
                    "event_type": str(row["event_type"] or ""),
                    "row_time": str(row["row_time"] or ""),
                    "verdict_status": str(row["verdict_status"] or ""),
                    "verdict_version": int(row["verdict_version"] or 0),
                }
            )
    return grouped


def _with_row_factory(connection: sqlite3.Connection) -> sqlite3.Connection:
    connection.row_factory = sqlite3.Row
    return connection


def _entries(
    connection: sqlite3.Connection, case_id: str, where: str = "", params: Sequence[object] = (), *, limit: int = -1
) -> list[dict[str, object]]:
    rows = connection.execute(
        f"SELECT * FROM case_memory_entry WHERE case_id = ?{where} ORDER BY id DESC LIMIT ?", (case_id, *params, limit)
    ).fetchall()
    sources = _sources_by_entry(connection, [int(row["id"]) for row in rows])
    return [_entry_payload(row, sources[int(row["id"])]) for row in rows]


def list_entries(connection: sqlite3.Connection, case_id: str, *, states: Sequence[str] = (), kinds: Sequence[str] = ()) -> list[dict[str, object]]:
    """Every entry of the case (newest first) in ``states`` / ``kinds`` (empty: all); none without the tables."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return []
    where = ""
    params: list[object] = []
    for column, values in (("state", states), ("kind", kinds)):
        if values:
            where += f" AND {column} IN ({', '.join('?' for _ in values)})"
            params.extend(values)
    return _entries(connection, case_id, where, params)


def entry_events(connection: sqlite3.Connection, case_id: str, entry_id: int) -> list[dict[str, object]]:
    return [
        {
            "action": str(row["action"]),
            "actor": str(row["actor"]),
            "at": str(row["at"]),
            "reason": str(row["reason"] or ""),
            "payload": json.loads(str(row["payload_json"] or "{}")),
        }
        for row in connection.execute(
            "SELECT * FROM case_memory_event WHERE case_id = ? AND entry_id = ? ORDER BY id", (case_id, entry_id)
        )
    ]


def get_entry(connection: sqlite3.Connection, case_id: str, citation_id: str) -> dict[str, object]:
    """One entry with its sources, its history and each cited row's verdict now."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        raise CaseMemoryError(f"메모 항목을 찾을 수 없습니다: {citation_id}", status=404)
    row = _entry_row(connection, case_id, citation_id)
    sources = _sources_by_entry(connection, [int(row["id"])])[int(row["id"])]
    for source in sources:
        verdict = current_verdict(connection, case_id, str(source["target_type"]), str(source["target_id"]))
        source["verdict_now"] = verdict
        source["verdict_changed"] = _verdict_changed(source, verdict)
    payload = _entry_payload(row, sources)
    payload["events"] = entry_events(connection, case_id, int(row["id"]))
    supersedes = row["supersedes_id"]
    if supersedes is not None:
        previous = connection.execute("SELECT citation_id FROM case_memory_entry WHERE id = ?", (supersedes,)).fetchone()
        payload["supersedes"] = str(previous[0]) if previous is not None else ""
    later = connection.execute(
        "SELECT citation_id FROM case_memory_entry WHERE supersedes_id = ? ORDER BY id", (int(row["id"]),)
    ).fetchone()
    payload["superseded_by"] = str(later[0]) if later is not None else ""
    return payload


_EVENT_STATES = {"created": "active", "superseded": "superseded", "withdrawn": "withdrawn", "done": "done", "reopened": "active"}
_AUDITED_ENTRY_FIELDS = ("kind", "claim_level", "text", "valid_from", "valid_to", "author_kind", "session_ref")
_AUDITED_SOURCE_FIELDS = (
    "collection", "kind", "locator", "target_type", "target_id", "row_sha256", "event_type", "row_time",
    "verdict_status", "verdict_version",
)


def integrity_warnings(connection: sqlite3.Connection, case_id: str, citation_id: str = "") -> list[dict[str, object]]:
    """Notes the case DB file was changed under, outside this module: ``{citation_id, type}``.

    The triggers hold on every API path, but a direct write to the file can drop them first. Each
    note is checked against what it was written with: ``audit-mismatch`` when its text, author,
    kind, claim level, creation time, claimed time range, session, superseded note or cited rows
    differ from its ``memory.created`` audit row (or it has none), ``state-unrecorded`` when its
    state is not the one its events lead to, ``entry-missing`` when an audit row names a note the
    table no longer holds. An edit that rewrites the audit row to match is not seen here.
    ``citation_id`` checks that one note only.
    """
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return []
    one = " AND target_id = ?" if citation_id else ""
    audited: dict[str, list[dict[str, object]]] = {}
    for row in connection.execute(
        "SELECT target_id, actor, timestamp, params_json FROM audit_event WHERE case_id = ? AND action = 'memory.created' "
        f"AND target_type = ?{one} ORDER BY id",
        (case_id, AUDIT_TARGET_TYPE, *([citation_id] if citation_id else [])),
    ):
        try:
            params = json.loads(str(row["params_json"] or "{}"))
        except ValueError:
            params = {}
        audited.setdefault(str(row["target_id"]), []).append(
            {**(params if isinstance(params, dict) else {}), "author": str(row["actor"]), "created_at": str(row["timestamp"])}
        )
    rows = connection.execute(
        "SELECT e.*, p.citation_id AS supersedes_citation FROM case_memory_entry e "
        "LEFT JOIN case_memory_entry p ON p.id = e.supersedes_id "
        f"WHERE e.case_id = ?{' AND e.citation_id = ?' if citation_id else ''} ORDER BY e.id",
        (case_id, *([citation_id] if citation_id else [])),
    ).fetchall()
    entry_ids = [int(row["id"]) for row in rows]
    states: dict[int, str] = {}
    for start in range(0, len(entry_ids), 500):
        chunk = entry_ids[start : start + 500]
        for row in connection.execute(
            f"SELECT entry_id, action FROM case_memory_event WHERE entry_id IN ({', '.join('?' for _ in chunk)}) ORDER BY id",
            chunk,
        ):
            if (state := _EVENT_STATES.get(str(row["action"]))) is not None:
                states[int(row["entry_id"])] = state
    sources = _sources_by_entry(connection, entry_ids)
    warnings: list[dict[str, object]] = []
    for row in rows:
        cited = str(row["citation_id"])
        records = audited.pop(cited, [])
        if len(records) != 1 or not _matches_audit(row, sources[int(row["id"])], records[0]):
            warnings.append({"citation_id": cited, "type": "audit-mismatch"})
        if states.get(int(row["id"])) != str(row["state"]):
            warnings.append({"citation_id": cited, "type": "state-unrecorded"})
    warnings.extend({"citation_id": cited, "type": "entry-missing"} for cited in audited)
    return warnings


def _matches_audit(row: sqlite3.Row, sources: Sequence[Mapping[str, object]], audit: Mapping[str, object]) -> bool:
    text = str(audit.get("text") or "")
    if audit.get("text_sha256") != hashlib.sha256(text.encode("utf-8")).hexdigest():
        return False
    if (audit["author"], audit["created_at"], str(audit.get("supersedes") or "")) != (
        str(row["author"]), str(row["created_at"]), str(row["supersedes_citation"] or "")
    ):
        return False
    if any(str(audit.get(name) or "") != str(row[name] or "") for name in _AUDITED_ENTRY_FIELDS):
        return False
    cited = audit.get("sources")
    if not isinstance(cited, list) or len(cited) != len(sources):
        return False
    return all(
        isinstance(written, Mapping) and all(written.get(name) == stored[name] for name in _AUDITED_SOURCE_FIELDS)
        for written, stored in zip(cited, sources, strict=True)
    )


def _verdict_changed(source: Mapping[str, object], verdict: Mapping[str, object]) -> bool:
    """True when the cited row's verdict status is not the one it had when the note was written."""
    if source.get("target_type") == UNRESOLVED_TARGET:
        return False
    return str(source.get("verdict_status") or "unreviewed") != str(verdict.get("status") or "unreviewed")


def search_entries(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    query: str = "",
    kinds: Sequence[str] = (),
    states: Sequence[str] = ("active",),
    limit: int = 20,
) -> tuple[list[dict[str, object]], str]:
    """``(entries newest first, search mode)``; mode is ``trigram``, ``unicode61``, ``substring`` or ``list``."""
    _with_row_factory(connection)
    if not memory_tables_present(connection):
        return [], "list"
    where = ""
    params: list[object] = []
    if kinds:
        where += f" AND kind IN ({', '.join('?' for _ in kinds)})"
        params.extend(kinds)
    if states:
        where += f" AND state IN ({', '.join('?' for _ in states)})"
        params.extend(states)
    text = _clean_text(query, label="검색어(q)", limit=TEXT_MAX)
    mode = "list"
    if text:
        if len(text) <= SUBSTRING_QUERY_MAX_CHARS:
            # WHY: trigram cannot match 1-2 characters and unicode61 misses them inside words
            # (the document search rule, case_db/search.py), so the byte-exact note text is scanned.
            mode = "substring"
            where += " AND instr(lower(text), lower(?)) > 0"
            params.append(text)
        else:
            mode = _fts_tokenizer(connection)
            where += f" AND id IN (SELECT rowid FROM {FTS_TABLE} WHERE {FTS_TABLE} MATCH ?)"
            params.append('"' + text.replace('"', '""') + '"')
    return _entries(connection, case_id, where, params, limit=max(1, min(int(limit), SEARCH_LIMIT_MAX))), mode


def memory_refs_for_target(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> dict[int, list[str]]:
    """``{verdict version: [memory citation ids]}`` of the notes citing this row at that version."""
    if not memory_tables_present(connection):
        return {}
    refs: dict[int, list[str]] = {}
    for row in connection.execute(
        "SELECT s.verdict_version, e.citation_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id "
        # WHY: a carried note cites a version of the original database's history. A matching
        # version number in this database refers to a different write, not the same row identity.
        "WHERE e.case_id = ? AND s.target_type = ? AND s.target_id = ? AND e.id NOT IN ("
        "SELECT ev.entry_id FROM case_memory_event ev WHERE ev.case_id = ? AND ev.action = 'created' "
        "AND json_type(ev.payload_json, '$.carried_from.replay_verdict_versions') = 'array') ORDER BY e.id",
        (case_id, target_type, target_id, case_id),
    ):
        citations = refs.setdefault(int(row[0] or 0), [])
        if str(row[1]) not in citations:
            citations.append(str(row[1]))
    return refs


_Verdicts = Mapping[tuple[str, str], Mapping[str, object]]


def _brief_verdicts(connection: sqlite3.Connection, case_id: str) -> _Verdicts:
    """Read the current verdict of each distinct active citation once for the whole snapshot."""
    rows = connection.execute(
        "SELECT cited.target_type, cited.target_id, review_mark.status, "
        f"{verdict_select_sql(connection)} "
        "FROM (SELECT DISTINCT s.target_type, s.target_id FROM case_memory_source s "
        "JOIN case_memory_entry e ON e.id = s.entry_id WHERE e.case_id = ? AND e.state = 'active') cited "
        "LEFT JOIN review_mark ON review_mark.case_id = ? AND review_mark.target_type = cited.target_type "
        "AND review_mark.target_id = cited.target_id",
        (case_id, case_id),
    ).fetchall()
    # WHY: a cited target without a mark has version 0 (its verdict token), even if it has history.
    versions = history_versions(
        connection, case_id, ((row["target_type"], row["target_id"]) for row in rows if row["status"] is not None)
    )
    return {
        (row["target_type"], row["target_id"]): {
            "status": str(row["status"] or "unreviewed"),
            "version": versions.get((row["target_type"], row["target_id"]), 0) if row["status"] is not None else 0,
            "by": str(row["status_by"] or ""), "at": str(row["status_at"] or ""),
        } if row["target_type"] != UNRESOLVED_TARGET and row["target_id"] else {
            "status": "", "version": 0, "by": "", "at": "",
        }
        for row in rows
    }


def stale_sources(
    connection: sqlite3.Connection, case_id: str, entries: Sequence[Mapping[str, object]], *, verdicts: _Verdicts | None = None,
) -> list[dict[str, object]]:
    """Cited rows of ``entries`` whose verdict changed since the note: ``{citation_id, locator, was, now, by, at}``."""
    stale: list[dict[str, object]] = []
    for entry in entries:
        for source in entry.get("sources") or []:  # type: ignore[union-attr]
            target = str(source["target_type"]), str(source["target_id"])
            verdict = verdicts[target] if verdicts is not None else current_verdict(connection, case_id, *target)
            if _verdict_changed(source, verdict):
                stale.append(
                    {
                        "citation_id": entry["citation_id"],
                        "collection": source["collection"],
                        "kind": source["kind"],
                        "locator": source["locator"],
                        "was": str(source["verdict_status"] or "unreviewed"),
                        "now": verdict["status"],
                        "by": verdict["by"],
                        "at": verdict["at"],
                        "version": verdict["version"],
                    }
                )
    return stale


def estimate_tokens(text: str) -> int:
    """Conservative token estimate of brief text (0.85 tokens per character, §5.5)."""
    return math.ceil(len(text) * TOKENS_PER_CHAR)


def _one_line(entry: Mapping[str, object]) -> str:
    text = " ".join(str(entry["text"]).split())
    head = text[:ONE_LINE_CHARS] + ("…" if len(text) > ONE_LINE_CHARS else "")
    return f"- {entry['citation_id']} · {KIND_LABELS[str(entry['kind'])]} · {head}"


def _source_text(source: Mapping[str, object]) -> str:
    label = f"{source['collection']}{':' + str(source['kind']) if source['kind'] else ''} {source['locator']}"
    details = ", ".join(str(value) for value in (source.get("event_type"), source.get("row_time")) if value)
    return f"{label} ({details})" if details else label


def _full_line(entry: Mapping[str, object]) -> str:
    text = " ".join(str(entry["text"]).split())
    sources = list(entry.get("sources") or [])  # type: ignore[call-overload]
    claim = CLAIM_LABELS[str(entry["claim_level"])]
    line = f"- [{entry['citation_id']}] ({claim}) {text}"
    if sources:
        cited = "; ".join(_source_text(source) for source in sources[:BRIEF_SOURCE_LINES])
        more = f" 외 {len(sources) - BRIEF_SOURCE_LINES}건" if len(sources) > BRIEF_SOURCE_LINES else ""
        line += f"\n  근거 행 {len(sources)}건: {cited}{more}"
    line += f"\n  작성 {entry['author']} {str(entry['created_at'])[:19]}Z"
    return line


_GROUP_TITLES = {
    "open_item": "## 남은 일",
    "decision": "## 결정",
    "fact": "## 메모상 사실(근거 행은 memory-get?verify=true로 서버가 다시 확인)",
    "hypothesis": "## 가설(확인 안 됨)",
}


def _brief_digest(
    connection: sqlite3.Connection, case_id: str, entries: Sequence[Mapping[str, object]], budget: int, verdicts: _Verdicts
) -> tuple[str, int, int]:
    """``(digest, event watermark, verdict-history watermark)`` the brief is a pure function of."""
    digest = hashlib.sha256(_json({"case_id": case_id, "budget": budget}).encode("utf-8"))
    for entry in entries:
        # WHY: citation IDs and version counters start over in another DB with the same case ID.
        # Bind the cursor to the note contents, its sources and the verdicts being displayed.
        cited_verdicts = [
            verdicts[str(source["target_type"]), str(source["target_id"])]
            for source in entry["sources"]
        ] if entry["state"] == "active" else []
        digest.update(_json([entry, cited_verdicts]).encode("utf-8"))
    event_mark = connection.execute("SELECT COALESCE(MAX(id), 0) FROM case_memory_event WHERE case_id = ?", (case_id,)).fetchone()[0]
    # WHY: only re-marks of cited rows move the id: a verdict elsewhere in the case leaves the brief as it is.
    history_mark = connection.execute(
        "SELECT COALESCE(MAX(h.id), 0) FROM review_mark_history h WHERE h.case_id = ? AND EXISTS ("
        "SELECT 1 FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id "
        "WHERE e.case_id = h.case_id AND s.target_type = h.target_type AND s.target_id = h.target_id)",
        (case_id,),
    ).fetchone()[0]
    return digest.hexdigest(), int(event_mark or 0), int(history_mark or 0)


def _brief_id(digest: str, event_mark: int, history_mark: int) -> str:
    return f"mb-{event_mark}-{history_mark}-{digest[:24]}"


# WHY: ASCII digits only, at most 18 (below SQLite's 64-bit integers): str.isdigit() also passes
# superscripts and other scripts' digits, which int() refuses or reads as a different number.
_BRIEF_ID = re.compile(r"mb-([0-9]{1,18})-([0-9]{1,18})-([^-]+)")


def _parse_brief_id(value: str) -> tuple[int, int, str] | None:
    match = _BRIEF_ID.fullmatch(value)
    if match is None:
        return None
    return int(match[1]), int(match[2]), match[3]


def _changes_since(
    connection: sqlite3.Connection, case_id: str, event_mark: int, history_mark: int
) -> list[dict[str, object]]:
    """What changed after a brief: memory events past its watermark, then cited rows re-marked."""
    changes: list[dict[str, object]] = []
    for row in connection.execute(
        "SELECT ev.action, ev.actor, ev.at, ev.reason, en.citation_id, en.kind, en.text FROM case_memory_event ev "
        "JOIN case_memory_entry en ON en.id = ev.entry_id WHERE ev.case_id = ? AND ev.id > ? ORDER BY ev.id",
        (case_id, event_mark),
    ):
        changes.append(
            {
                "type": "memory",
                "citation_id": str(row["citation_id"]),
                "action": str(row["action"]),
                "by": str(row["actor"]),
                "at": str(row["at"]),
                "reason": str(row["reason"] or ""),
                "line": _one_line({"citation_id": row["citation_id"], "kind": row["kind"], "text": row["text"]}),
            }
        )
    # WHY: the first write after both the reader's watermark and the note's creation
    # records the verdict at that boundary. Later writes may edit just a tag or note.
    for row in connection.execute(
        f"""
        WITH first_edit AS (
            SELECT e.id AS entry_id, s.ordinal, MIN(h.id) AS history_id
            FROM review_mark_history h
            JOIN case_memory_source s ON s.target_type = h.target_type AND s.target_id = h.target_id
            JOIN case_memory_entry e ON e.id = s.entry_id AND e.case_id = h.case_id
            JOIN case_memory_event ev ON ev.entry_id = e.id AND ev.action = 'created'
            WHERE h.case_id = ? AND h.id > ? AND e.state = 'active'
              AND h.version > COALESCE(
                  json_extract(ev.payload_json, '$.carried_from.replay_verdict_versions[' || s.ordinal || ']'),
                  s.verdict_version)
            GROUP BY e.id, s.ordinal
        )
        SELECT e.citation_id, s.collection, s.kind, s.locator,
               COALESCE(json_extract(h.previous_json, '$.status'), 'unreviewed') AS was,
               COALESCE(m.status, 'unreviewed') AS now, {verdict_select_sql(connection, "m")}
        FROM first_edit f
        JOIN review_mark_history h ON h.id = f.history_id
        JOIN case_memory_entry e ON e.id = f.entry_id
        JOIN case_memory_source s ON s.entry_id = f.entry_id AND s.ordinal = f.ordinal
        LEFT JOIN review_mark m ON m.case_id = e.case_id AND m.target_type = s.target_type AND m.target_id = s.target_id
        ORDER BY e.id, s.ordinal
        """,
        (case_id, history_mark),
    ):
        if row["was"] == row["now"]:
            continue
        changes.append(
            {
                "type": "verdict",
                "citation_id": str(row["citation_id"]),
                "collection": str(row["collection"]),
                "kind": str(row["kind"] or ""),
                "locator": str(row["locator"]),
                "was": str(row["was"]),
                "now": str(row["now"]),
                "by": str(row["status_by"] or ""),
                "at": str(row["status_at"] or ""),
            }
        )
    return changes


def _change_text(changes: Sequence[Mapping[str, object]], budget: int) -> tuple[str, int]:
    if not changes:
        return "", 0
    total = len(changes)
    lines = [f"# 케이스 메모 변경 알림({total}건)"]
    used_chars = len(lines[0])
    for index, change in enumerate(changes):
        if change["type"] == "memory":
            reason = f" 사유: {change['reason']}" if change.get("reason") else ""
            detail = f"{change['line']} → {change['action']} ({change['by']}, {str(change['at'])[:19]}Z){reason}"
        else:
            detail = (
                f"- {change['citation_id']} 근거 {change['collection']} {change['locator']} 판정 변경: "
                f"이전 {change['was']} → 지금 {change['now']} ({change['by']}, {str(change['at'])[:19]}Z)"
            )
        remaining = total - index - 1
        footer = f"\n생략 {remaining}건: memory-brief로 새 브리프를 확인한다." if remaining else ""
        next_chars = used_chars + 1 + len(detail)
        if math.ceil((next_chars + len(footer)) * TOKENS_PER_CHAR) > budget:
            omitted = total - index
            lines.append(f"생략 {omitted}건: memory-brief로 새 브리프를 확인한다.")
            return "\n".join(lines), omitted
        lines.append(detail)
        used_chars = next_chars
    return "\n".join(lines), 0


def build_brief(
    connection: sqlite3.Connection, case_id: str, *, budget: int = BRIEF_DEFAULT_TOKENS, since: str = ""
) -> dict[str, object]:
    """Session-start brief: deterministic text within ``budget`` estimated tokens.

    Order: active open items, decisions, facts, hypotheses; newest first in each group. An entry
    that does not fit in full is cut to one line (``ID · 종류 · 앞 60자``); when not even that
    fits it is only counted (``omitted_count``; read it with ``memory-search``). Superseded,
    withdrawn and done entries are only counted. ``brief_id`` hashes the entries and their
    cited rows' current verdicts: the same id means the same text, byte for byte, so a session's
    prompt cache holds. With ``since`` (an earlier ``brief_id``) only what changed after it is
    returned (``changes_since``; empty when nothing did).
    """
    # WHY: a SQLite savepoint also works in a caller's write transaction without committing it.
    connection.execute("SAVEPOINT case_memory_brief")
    try:
        return _build_brief_snapshot(connection, case_id, budget, since)
    finally:
        connection.execute("RELEASE SAVEPOINT case_memory_brief")


def _build_brief_snapshot(
    connection: sqlite3.Connection, case_id: str, budget: int, since: str
) -> dict[str, object]:
    _with_row_factory(connection)
    budget = max(BRIEF_MIN_TOKENS, min(int(budget), BRIEF_MAX_TOKENS))
    present = memory_tables_present(connection)
    entries = _entries(connection, case_id) if present else []
    active = [entry for entry in entries if entry["state"] == "active"]
    counts = {state: sum(1 for entry in entries if entry["state"] == state) for state in MEMORY_STATES}
    by_kind = {kind: sum(1 for entry in active if entry["kind"] == kind) for kind in MEMORY_KINDS}
    verdicts = _brief_verdicts(connection, case_id) if any(entry["sources"] for entry in active) else {}
    if present:
        digest, event_mark, history_mark = _brief_digest(connection, case_id, entries, budget, verdicts)
    else:
        digest, event_mark, history_mark = hashlib.sha256(_json({"case_id": case_id, "budget": budget}).encode()).hexdigest(), 0, 0
    brief_id = _brief_id(digest, event_mark, history_mark)
    base: dict[str, object] = {
        "brief_id": brief_id,
        "budget_tokens": budget,
        "counts": {"active": counts["active"], "by_kind": by_kind, "superseded": counts["superseded"],
                   "withdrawn": counts["withdrawn"], "done": counts["done"]},
    }
    if since:
        parsed = _parse_brief_id(since.strip())
        if parsed is None:
            raise CaseMemoryError("since에는 이전 브리프의 brief_id를 보내세요.")
        unchanged = since.strip() == brief_id
        changes = [] if unchanged or not present else _changes_since(connection, case_id, parsed[0], parsed[1])
        text, omitted = _change_text(changes, budget)
        return {**base, "since": since.strip(), "unchanged": unchanged, "changes_since": changes, "text": text,
                "estimated_tokens": estimate_tokens(text), "omitted_count": omitted}
    stale = stale_sources(connection, case_id, active, verdicts=verdicts) if present else []
    header = [
        "# 케이스 메모 브리프(분석 메모·작업 기록이며 증거가 아님. 행의 판정은 검토 표시가 정본)",
        f"케이스 {case_id} · 활성 {counts['active']}건(남은 일 {by_kind['open_item']} · 결정 {by_kind['decision']} · "
        f"사실 {by_kind['fact']} · 가설 {by_kind['hypothesis']}) · 대체 {counts['superseded']} · 철회 {counts['withdrawn']} · "
        f"완료 {counts['done']}",
        "보고서에 쓸 사실은 memory-get?verify=true로 근거 행(해시·현재 판정)을 다시 확인한다.",
    ]
    reserve = estimate_tokens(f"\n생략 {len(active)}건: memory-search(q·kind)로 찾는다.") if active else 0
    if stale:
        header.append(f"⚠ 근거 행 판정 변경 {len(stale)}건:")
    warning_reserve = estimate_tokens(f"\n- 외 {len(stale)}건(memory-get으로 확인)") if stale else 0
    header_chars = len("\n".join(header))
    over = header_chars - int((budget - reserve - warning_reserve) / TOKENS_PER_CHAR)
    if over > 0:
        # WHY: imported case identifiers (source record names) may be longer than the entire brief.
        short_id = case_id[:max(0, len(case_id) - over - 1)] + "…"
        header[1] = f"케이스 {short_id}" + header[1].removeprefix(f"케이스 {case_id}")

    shown = 0
    for item in stale[:BRIEF_STALE_LINES]:
        detail = (
            f"- {item['citation_id']} {item['collection']} {item['locator']}: 작성 당시 {item['was']} → 지금 {item['now']}"
            f" ({item['by']}, {str(item['at'])[:19]}Z)"
        )
        remaining_reserve = warning_reserve if shown + 1 < len(stale) else 0
        if estimate_tokens("\n".join([*header, detail])) + reserve + remaining_reserve > budget:
            break
        header.append(detail)
        shown += 1
    if shown < len(stale):
        header.append(f"- 외 {len(stale) - shown}건(memory-get으로 확인)")

    lines = header
    used = estimate_tokens("\n".join(lines))
    included: list[str] = []
    one_line: list[str] = []
    omitted = 0
    for kind in BRIEF_ORDER:
        group = [entry for entry in active if entry["kind"] == kind]
        if not group:
            continue
        title = _GROUP_TITLES[kind]
        title_cost = estimate_tokens("\n" + title)
        titled = False
        for entry in group:
            for render, bucket in ((_full_line, included), (_one_line, one_line)):
                rendered = render(entry)
                cost = estimate_tokens("\n" + rendered) + (0 if titled else title_cost)
                if used + cost + reserve <= budget:
                    if not titled:
                        lines.append(title)
                        titled = True
                    lines.append(rendered)
                    used += cost
                    bucket.append(str(entry["citation_id"]))
                    break
            else:
                omitted += 1
    if omitted:
        lines.append(f"생략 {omitted}건: memory-search(q·kind)로 찾는다.")
    text = "\n".join(lines)
    return {
        **base,
        "text": text,
        "estimated_tokens": estimate_tokens(text),
        "entries": included + one_line,
        "full_entries": included,
        "one_line_entries": one_line,
        "omitted_count": omitted,
        "stale": stale,
    }


REPORT_SECTIONS = (
    ("fact", "A. 메모상 사실(근거 행과 주장 수준)"),
    ("decision", "B. 분석관 해석: 결정"),
    ("hypothesis", "C. 분석관 해석: 가설(의심 후보, 확인 안 됨)"),
    ("open_item", "D. 남은 일"),
)

RowCheck = Callable[[Mapping[str, object]], Mapping[str, object]]


def case_memory_report(
    connection: sqlite3.Connection, case_id: str, *, check_row: RowCheck | None = None
) -> dict[str, object]:
    """The report appendix data: active and done entries, closed ones only counted, warnings.

    ``check_row(source)`` re-reads a cited row (``{status: ok|hash-mismatch|row-missing|unresolved}``);
    without it the DB can still report changed verdicts and unresolved replay sources.
    """
    _with_row_factory(connection)
    entries = _entries(connection, case_id) if memory_tables_present(connection) else []
    shown = [entry for entry in entries if entry["state"] in ("active", "done")]
    warnings: list[dict[str, object]] = []
    for entry in shown:
        for source in entry["sources"]:  # type: ignore[union-attr]
            verdict = current_verdict(connection, case_id, str(source["target_type"]), str(source["target_id"]))
            source["verdict_now"] = verdict
            if _verdict_changed(source, verdict):
                warnings.append(
                    {"citation_id": entry["citation_id"], "locator": source["locator"], "type": "verdict-changed",
                     "was": source["verdict_status"] or "unreviewed", "now": verdict["status"], "by": verdict["by"], "at": verdict["at"]}
                )
            if source["target_type"] == UNRESOLVED_TARGET:
                checked = {"status": "unresolved", "row_sha256_matches": False}
            elif check_row is not None:
                checked = dict(check_row(source))
            else:
                continue
            source["row_check"] = checked
            if checked.get("status") != "ok":
                warnings.append({"citation_id": entry["citation_id"], "locator": source["locator"], "type": str(checked.get("status"))})
    return {
        "entries": shown,
        "closed_counts": {
            "superseded": sum(1 for entry in entries if entry["state"] == "superseded"),
            "withdrawn": sum(1 for entry in entries if entry["state"] == "withdrawn"),
        },
        "warnings": warnings + integrity_warnings(connection, case_id),
        "rows_rechecked": check_row is not None,
    }


_WARNING_TEXT = {
    "verdict-changed": "근거 행의 판정이 메모 작성 뒤 바뀜",
    "hash-mismatch": "근거 행 내용이 메모 작성 당시와 다름(행 해시 불일치)",
    "row-missing": "근거 행을 처리 작업 출력에서 찾지 못함",
    "unresolved": "재처리 뒤 근거 행을 다시 잇지 못함",
    "audit-mismatch": "메모 내용·작성자·근거가 작성 당시 감사 기록과 다름(케이스 DB를 직접 고친 흔적)",
    "state-unrecorded": "메모 상태가 기록된 변경 이력과 맞지 않음(케이스 DB를 직접 고친 흔적)",
    "entry-missing": "감사 기록에 있는 메모가 케이스 DB에 없음(케이스 DB를 직접 고친 흔적)",
}


def case_memory_markdown(report: Mapping[str, object]) -> str:
    """The ``분석 메모(참고)`` appendix of the case report (facts and interpretation apart)."""
    entries = list(report.get("entries") or [])  # type: ignore[call-overload]
    closed = report.get("closed_counts") or {}
    lines = [
        "## 부록. 분석 메모(참고)",
        "",
        "이 부록은 분석 과정의 작업 기록(분석 메모)이며 증거가 아니다. 행의 판정은 검토 표시가 정본이다.",
        "메모상 사실은 근거 행 로케이터와 작성 당시 행 SHA-256에 묶여 있다. "
        + ("보고서를 만들 때 근거 행을 처리 작업 출력에서 다시 읽어 해시와 현재 판정을 확인했다." if report.get("rows_rechecked")
           else "근거 행의 현재 판정을 확인했다(행 해시 재확인은 처리 작업 보고서에서 한다)."),
        "작성자는 기록된 그대로 적는다. 에이전트가 쓴 항목은 `agent:<이름>`(사람이 돌린 에이전트는 `agent:<이름>@<사람>`)이다. 시각은 UTC다.",
        f"대체된 항목 {int(closed.get('superseded') or 0)}건과 철회된 항목 {int(closed.get('withdrawn') or 0)}건은 싣지 않았다"  # type: ignore[union-attr]
        "(감사 기록에는 남아 있다).",
        "",
    ]
    warnings = list(report.get("warnings") or [])  # type: ignore[call-overload]
    if warnings:
        lines.extend(["### 경고", ""])
        for warning in warnings:
            detail = _WARNING_TEXT.get(str(warning.get("type")), str(warning.get("type")))
            if warning.get("type") == "verdict-changed":
                detail += f": {warning['was']} → {warning['now']} ({warning['by']}, {warning['at']})"
            located = f" 근거 {markdown_code(warning['locator'])}" if warning.get("locator") else ""
            lines.append(f"- {markdown_code(warning['citation_id'])}{located}: {markdown_text(detail)}")
        lines.append("")
    if not entries:
        lines.extend(["실을 분석 메모가 없다.", ""])
        return "\n".join(lines)
    for kind, title in REPORT_SECTIONS:
        group = [entry for entry in entries if entry["kind"] == kind]
        if not group:
            continue
        lines.extend([f"### {title}", ""])
        for entry in group:
            sources = list(entry.get("sources") or [])
            label = f"메모상 사실(근거 행 {len(sources)}건)" if kind == "fact" else KIND_LABELS[kind]
            state = " · 완료" if entry["state"] == "done" else ""
            lines.append(
                f"- {markdown_code(entry['citation_id'])} · {label} · {CLAIM_LABELS[str(entry['claim_level'])]}{state}"
                f" · 작성 {markdown_code(entry['author'])} {markdown_text(entry['created_at'])}"
            )
            lines.append(f"  - 내용: {markdown_text(' '.join(str(entry['text']).split()))}")
            if entry.get("valid_from") or entry.get("valid_to"):
                lines.append(f"  - 주장하는 시각 범위: {markdown_line(entry.get('valid_from') or '?')} ~ {markdown_line(entry.get('valid_to') or '?')}")
            for source in sources:
                check = source.get("row_check") or {}
                verdict = source.get("verdict_now") or {}
                parts = [
                    f"{source['collection']}{':' + str(source['kind']) if source['kind'] else ''} {source['locator']}",
                    str(source.get("event_type") or ""),
                    str(source.get("row_time") or ""),
                    f"행 SHA-256 {str(source['row_sha256'])[:16]}…",
                    f"재확인 {check.get('status')}" if check and check.get("status") != "unresolved" else "",
                    "재처리 근거 미연결" if source["target_type"] == UNRESOLVED_TARGET else
                    f"판정 {source.get('verdict_status') or 'unreviewed'}"
                    + (f" → 지금 {verdict.get('status')}" if verdict and _verdict_changed(source, verdict) else ""),
                ]
                lines.append(f"  - 근거: {markdown_line(' · '.join(part for part in parts if part))}")
        lines.append("")
    return "\n".join(lines)
