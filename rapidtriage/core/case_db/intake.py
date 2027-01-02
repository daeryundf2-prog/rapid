"""Case intake (AXIOM adoption E1): case info, evidence list, notes, processing snapshots.

A *workspace* case DB (``rapidtriage-cases.db`` next to the run job state)
holds the examiner's cases: ``case_record`` (plus ``case_number``,
``case_type``, ``requester``), ``evidence_source`` rows the examiner adds
(plus ``evidence_number`` and the hash-verification columns), ``case_note``
(author, soft delete, append-only ``case_note_history``) and
``processing_snapshot`` (the run options fixed when a run of an evidence item
starts). Every column/table here is additive: ``apply_intake_schema`` runs from
``apply_schema`` on every case DB and migrates an existing DB in place.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass

from ..e01_lazy import remember_evidence
from ..evidence_text import json_text, plain_text
from .base import CaseDatabaseError, normalize_identifier, now_iso
from .constants import CITATION_KIND_PREFIXES, CITATION_WIDTH

LOGGER = logging.getLogger(__name__)


EVIDENCE_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

CASE_INTAKE_COLUMNS = (
    ("case_record", "case_number", "TEXT NOT NULL DEFAULT ''"),
    ("case_record", "case_type", "TEXT NOT NULL DEFAULT ''"),
    ("case_record", "requester", "TEXT NOT NULL DEFAULT ''"),
)
EVIDENCE_INTAKE_COLUMNS = (
    ("evidence_source", "evidence_number", "TEXT NOT NULL DEFAULT ''"),
    ("evidence_source", "hash_verify", "INTEGER NOT NULL DEFAULT 0"),
    ("evidence_source", "hash_expected", "TEXT NOT NULL DEFAULT ''"),
    ("evidence_source", "hash_status", "TEXT NOT NULL DEFAULT ''"),
    ("evidence_source", "hash_message", "TEXT NOT NULL DEFAULT ''"),
    # The algorithm the expected value was compared with (md5 / sha1 / sha256; "" = no comparison).
    ("evidence_source", "hash_algorithm", "TEXT NOT NULL DEFAULT ''"),
    # WHY: which value the digest was compared against (ewf_embedded = the EWF acquisition hash,
    # user_expected = the examiner's entered value; "" = no comparison was made).
    ("evidence_source", "hash_reference", "TEXT NOT NULL DEFAULT ''"),
)
# One statement per blank-line-separated block (apply_intake_schema executes them one by one).
INTAKE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS case_note (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL,
    author TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    deleted_by TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES case_record(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_case_note_case ON case_note(case_id, created_at);

CREATE TABLE IF NOT EXISTS case_note_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id INTEGER NOT NULL,
    case_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    at TEXT NOT NULL,
    text TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_case_note_history_case ON case_note_history(case_id, id);

CREATE TRIGGER IF NOT EXISTS case_note_history_no_update
BEFORE UPDATE ON case_note_history
BEGIN
    SELECT RAISE(ABORT, 'case_note_history is append-only');
END;

CREATE TRIGGER IF NOT EXISTS case_note_history_no_delete
BEFORE DELETE ON case_note_history
BEGIN
    SELECT RAISE(ABORT, 'case_note_history is append-only');
END;

CREATE TABLE IF NOT EXISTS processing_snapshot (
    run_id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    evidence_citation_id TEXT NOT NULL DEFAULT '',
    captured_at TEXT NOT NULL,
    snapshot_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (case_id) REFERENCES case_record(case_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_processing_snapshot_case ON processing_snapshot(case_id, captured_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_case_record_case_number
    ON case_record(case_number) WHERE case_number <> '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_source_number
    ON evidence_source(case_id, evidence_number) WHERE evidence_number <> '';
"""

#: Unique indexes that can fail on a legacy DB that already holds duplicates (created separately so
#: such a DB still opens; the API pre-checks inside ``BEGIN IMMEDIATE`` keep new rows unique).
#: ``lower()`` folds ASCII only, the same fold the pre-check uses.
CASE_NUMBER_NOCASE_INDEX = "idx_case_record_case_number_nocase"
CITATION_PREFIX_INDEX = "idx_case_record_citation_prefix"
INTAKE_UNIQUE_INDEXES = (
    (CASE_NUMBER_NOCASE_INDEX,
     f"CREATE UNIQUE INDEX IF NOT EXISTS {CASE_NUMBER_NOCASE_INDEX} "
     "ON case_record(lower(case_number)) WHERE case_number <> ''"),
    (CITATION_PREFIX_INDEX,
     f"CREATE UNIQUE INDEX IF NOT EXISTS {CITATION_PREFIX_INDEX} ON case_record(citation_prefix)"),
)
INTAKE_TRIGGERS = ("case_note_history_no_update", "case_note_history_no_delete")

#: Evidence kinds the intake wizard offers (AXIOM: image / folder / export / mobile); ``raw`` is a
#: raw/split disk image (the raw-image adapter's ``detected_format``).
EVIDENCE_TYPES = ("e01", "raw", "folder", "export", "mobile")

# WHY: an E01 whose media stream was not read has no digest of the evidence; only its container files were hashed.
MEDIA_NOT_HASHED = "media-not-hashed"
HASH_STATUS_LABELS = {
    MEDIA_NOT_HASHED: "매체 해시 계산 못 함 (E01을 풀지 못함)",
    "not-requested": "해시 검증 안 함",
    "not-applicable": "해당 없음 (폴더)",
    "hashing": "해시 계산 중",
    "computed": "해시 계산 완료 (기대값 없음)",
    "matched": "해시 일치",
    "mismatched": "해시 불일치",
    "failed": "해시 계산 실패",
    "interrupted": "해시 계산 중단됨 (서버 재시작)",
}

#: Evidence rows with ``hash_checked_at``: the audit time of the last finished hash (the console's
#: integrity seal shows a match as a result of that time, not as a present-tense claim).
_EVIDENCE_SELECT = """
    SELECT e.*, (
        SELECT MAX(a.timestamp) FROM audit_event a
        WHERE a.action = 'evidence.hash' AND a.target_type = 'evidence_source' AND a.target_id = e.citation_id
          AND json_extract(a.params_json, '$.status') IN ('matched', 'computed', 'mismatched', 'failed', 'media-not-hashed')
    ) AS hash_checked_at, (
        SELECT json_extract(r.params_json, '$.hash_checked_at') FROM audit_event r
        WHERE r.action = 'evidence.received' AND r.target_type = 'evidence_source' AND r.target_id = e.citation_id
    ) AS hash_checked_there_at
    FROM evidence_source e
"""

PLACE_NOT_HASHED = "이 위치의 파일은 아직 해시하지 않았습니다. 적힌 해시는 앞서 계산한 값입니다"

CASES_DB_ENV = "RAPIDTRIAGE_CASES_DB"
CASES_DB_NAME = "rapidtriage-cases.db"
REMOVED_CASE_STATUS = "removed"
CASE_FIELDS = ("case_number", "name", "case_type", "examiner", "requester", "organization", "description", "status")


class CaseNotFoundError(CaseDatabaseError):
    """A case, evidence item or note does not exist (API 404)."""


class CaseConflictError(CaseDatabaseError):
    """The request conflicts with stored state (API 409)."""


def _ensure_column(connection: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    columns = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def apply_intake_schema(connection: sqlite3.Connection) -> None:
    """Add the intake columns and tables (idempotent; existing DBs migrate in place).

    One ``execute()`` per blank-line-separated statement: ``executescript()`` would commit the
    migration's transaction.
    """
    for table, column, definition in (*CASE_INTAKE_COLUMNS, *EVIDENCE_INTAKE_COLUMNS):
        _ensure_column(connection, table, column, definition)
    for statement in INTAKE_SCHEMA_SQL.strip().split("\n\n"):
        connection.execute(statement)
    for name, statement in INTAKE_UNIQUE_INDEXES:
        try:
            connection.execute(statement)
        except sqlite3.IntegrityError as exc:
            LOGGER.warning("case DB keeps duplicate rows; unique index %s not created: %s", name, exc)


def intake_schema_present(connection: sqlite3.Connection) -> bool:
    """True when every intake column, table, trigger and unique index already exists."""
    for table in ("case_record", "evidence_source"):
        columns = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
        wanted = {c for t, c, _ in (*CASE_INTAKE_COLUMNS, *EVIDENCE_INTAKE_COLUMNS) if t == table}
        if not wanted <= columns:
            return False
    names = {
        str(row[0])
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN "
            "('case_note', 'case_note_history', 'processing_snapshot')"
        )
    }
    if len(names) != 3:
        return False
    objects = {
        str(row[0])
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type IN ('index', 'trigger')")
    }
    return {name for name, _ in INTAKE_UNIQUE_INDEXES} <= objects and set(INTAKE_TRIGGERS) <= objects


def ensure_intake_schema(connection: sqlite3.Connection) -> bool:
    """Complete the intake layout of a current case DB; True when it wrote.

    ``apply_schema`` creates the layout, except the unique indexes a DB with duplicate legacy
    rows cannot hold yet. The workspace case DB calls this once when it is opened, so they
    appear after the duplicates are gone.
    """
    if intake_schema_present(connection):
        return False
    apply_intake_schema(connection)
    return True


def same_local_path(left: str, right: str) -> bool:
    """Evidence paths match only when the filesystem identifies the same object."""
    try:
        first = os.stat(left)
        second = os.stat(right)
    except (OSError, ValueError):
        return False
    return bool(first.st_ino) and os.path.samestat(first, second)


def _begin_immediate(connection: sqlite3.Connection) -> None:
    """Take the write lock now (not at the first write) so a read-then-write stays consistent."""
    if not connection.in_transaction:
        connection.execute("BEGIN IMMEDIATE")


def case_integrity_conflict(exc: sqlite3.IntegrityError, case_number: str) -> CaseConflictError:
    """A unique index caught what the pre-check could not (legacy rows / another writer)."""
    text = str(exc)
    if "citation_prefix" in text or CITATION_PREFIX_INDEX in text or "audit_event" in text:
        return CaseConflictError("인용 ID 접두가 다른 케이스와 겹쳐 케이스를 저장하지 못했습니다. 다시 시도하세요")
    if "case_number" in text:
        return CaseConflictError(f"같은 사건 번호의 케이스가 이미 있습니다 (대소문자 무시): {case_number}")
    return CaseConflictError(f"케이스를 저장하지 못했습니다 (중복): {text}")


def _row_dict(row: sqlite3.Row | None) -> dict[str, object]:
    return {key: row[key] for key in row.keys()} if row is not None else {}


_MAX_RECEIVED_TEXT, _MAX_RECEIVED_ROWS = 1_000_000, 100_000


def _text_row(row: object) -> dict[str, str]:
    """The values of a row that came from another PC, as text.

    WHY: evidence: a note is never cut or dropped without a word; what is beyond any length that the program writes is refused."""
    if not isinstance(row, Mapping) or any(type(value) not in (str, int) for value in row.values() if value is not None):
        raise CaseDatabaseError("사건 파일에 읽을 수 없는 줄이 있습니다")
    values = {str(key): plain_text(str(value)) for key, value in row.items() if value is not None}
    if any(len(value) > _MAX_RECEIVED_TEXT for value in values.values()):
        raise CaseDatabaseError("사건 파일에 지나치게 긴 글이 있습니다")
    return values


def _rows(rows: object) -> list[dict[str, str]]:
    if not isinstance(rows, list):
        raise CaseDatabaseError("사건 파일에 읽을 수 없는 목록이 있습니다")
    if len(rows) > _MAX_RECEIVED_ROWS:
        raise CaseDatabaseError("사건 파일에 줄이 지나치게 많습니다")
    return [_text_row(row) for row in rows]


@dataclass(frozen=True)
class RunOfCase:
    """A run that came in a case file: its id here and on the other PC, and its evidence there."""

    run_id: str
    run_id_there: str
    evidence_there: str
    earlier_there: list[dict[str, str]]


@dataclass(frozen=True)
class ImageOfCase:
    """An image that came in a case file."""

    path: str
    stale_hash: str
    """Why the hash result of its evidence says nothing of this file; empty when the file is the one that was hashed."""
    container_sha256: str


def _insert(connection: sqlite3.Connection, table: str, values: Mapping[str, object]) -> None:
    connection.execute(f"INSERT INTO {table} ({', '.join(values)}) VALUES ({', '.join('?' for _ in values)})", tuple(values.values()))


def _next_citation(connection: sqlite3.Connection, case_id: str, kind: str) -> str:
    prefix = CITATION_KIND_PREFIXES[kind]
    case = connection.execute("SELECT citation_prefix FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
    if case is None:
        raise CaseNotFoundError("케이스를 찾을 수 없습니다")
    connection.execute(
        "INSERT INTO citation_sequence (case_id, kind, next_value) VALUES (?, ?, 1) "
        "ON CONFLICT(case_id, kind) DO NOTHING",
        (case_id, kind),
    )
    value = int(
        connection.execute(
            "SELECT next_value FROM citation_sequence WHERE case_id = ? AND kind = ?", (case_id, kind)
        ).fetchone()[0]
    )
    connection.execute(
        "UPDATE citation_sequence SET next_value = ? WHERE case_id = ? AND kind = ?", (value + 1, case_id, kind)
    )
    return f"{case['citation_prefix']}-{prefix}-{value:0{CITATION_WIDTH}d}"


def _audit(
    connection: sqlite3.Connection,
    case_id: str,
    action: str,
    *,
    target_type: str,
    target_id: str,
    actor: str,
    params: Mapping[str, object] | None = None,
) -> None:
    timestamp = now_iso()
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
            actor or "local-user",
            action,
            target_type,
            target_id,
            timestamp,
            json_text(dict(params or {}), sort_keys=True),
        ),
    )
    connection.execute("UPDATE case_record SET updated_at = ? WHERE case_id = ?", (timestamp, case_id))


@dataclass
class CaseIntake:
    """Intake operations over one (workspace) case DB connection factory.

    ``connect`` is a context manager yielding a ``sqlite3.Connection`` with
    ``row_factory = sqlite3.Row`` that commits on success (``CaseDatabase.connect``).
    """

    connect: Callable[[], AbstractContextManager[sqlite3.Connection]]

    # --- cases ---------------------------------------------------------------

    def _case_row(self, connection: sqlite3.Connection, case_id: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM case_record WHERE case_id = ?", (case_id,)).fetchone()
        if row is None or row["status"] == REMOVED_CASE_STATUS:
            raise CaseNotFoundError("케이스를 찾을 수 없습니다")
        return row

    @staticmethod
    def _case_payload(row: sqlite3.Row) -> dict[str, object]:
        data = _row_dict(row)
        return {
            "case_id": data["case_id"],
            "case_number": data.get("case_number") or "",
            "name": data.get("name") or "",
            "case_type": data.get("case_type") or "",
            "examiner": data.get("examiner") or "",
            "requester": data.get("requester") or "",
            "organization": data.get("organization") or "",
            "description": data.get("description") or "",
            "case_root": data.get("case_root") or "",
            "citation_prefix": data.get("citation_prefix") or "",
            "status": data.get("status") or "open",
            "created_at": data.get("created_at"),
            "updated_at": data.get("updated_at"),
        }

    def _unique_prefix(self, connection: sqlite3.Connection, case_number: str) -> str:
        base = normalize_identifier(case_number.upper(), fallback="CASE")[:36]
        used = {str(row[0]) for row in connection.execute("SELECT citation_prefix FROM case_record")}
        candidate = base
        index = 2
        while candidate in used:
            candidate = f"{base}-{index}"
            index += 1
        return candidate

    def create_case(self, *, case_id: str, fields: Mapping[str, str], case_root: str, actor: str) -> dict[str, object]:
        case_number = str(fields.get("case_number") or "").strip()
        timestamp = now_iso()
        with self.connect() as connection:
            # Pre-check, prefix choice and insert in one write transaction: concurrent creates
            # serialize here instead of both passing the pre-check (unique indexes back it up).
            _begin_immediate(connection)
            if connection.execute(
                "SELECT 1 FROM case_record WHERE lower(case_number) = lower(?)", (case_number,)
            ).fetchone():
                raise CaseConflictError(f"같은 사건 번호의 케이스가 이미 있습니다: {case_number}")
            try:
                connection.execute(
                    """
                    INSERT INTO case_record (
                        case_id, name, description, examiner, organization, case_root,
                        citation_prefix, status, created_at, updated_at,
                        case_number, case_type, requester
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        str(fields.get("name") or "").strip() or case_number,
                        str(fields.get("description") or "").strip(),
                        str(fields.get("examiner") or "").strip(),
                        str(fields.get("organization") or "").strip(),
                        case_root,
                        self._unique_prefix(connection, case_number),
                        timestamp,
                        timestamp,
                        case_number,
                        str(fields.get("case_type") or "").strip(),
                        str(fields.get("requester") or "").strip(),
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise case_integrity_conflict(exc, case_number) from exc
            _audit(connection, case_id, "case.created", target_type="case", target_id=case_id, actor=actor,
                   params={"case_number": case_number})
            return self._case_payload(self._case_row(connection, case_id))

    def list_cases(self) -> list[dict[str, object]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT * FROM case_record WHERE case_number <> '' ORDER BY updated_at DESC, case_id"
            ).fetchall()
            return [self._case_payload(row) for row in rows]

    def get_case(self, case_id: str) -> dict[str, object]:
        with self.connect() as connection:
            return self._case_payload(self._case_row(connection, case_id))

    def update_case(self, case_id: str, changes: Mapping[str, str], *, actor: str) -> dict[str, object]:
        updates = {key: str(value).strip() for key, value in changes.items() if key in CASE_FIELDS}
        with self.connect() as connection:
            _begin_immediate(connection)
            before = self._case_payload(self._case_row(connection, case_id))
            if "name" in updates and not updates["name"]:
                # 사건명 is never blank: an emptied name falls back to the case number (as on create).
                updates["name"] = updates.get("case_number") or str(before["case_number"])
            number = updates.get("case_number")
            if number is not None and number != before["case_number"]:
                clash = connection.execute(
                    "SELECT 1 FROM case_record WHERE lower(case_number) = lower(?) AND case_id <> ?",
                    (number, case_id),
                ).fetchone()
                if clash:
                    raise CaseConflictError(f"같은 사건 번호의 케이스가 이미 있습니다: {number}")
            changed = {key: value for key, value in updates.items() if before.get(key) != value}
            if changed:
                assignments = ", ".join(f"{key} = ?" for key in changed)
                try:
                    connection.execute(
                        f"UPDATE case_record SET {assignments}, updated_at = ? WHERE case_id = ?",
                        (*changed.values(), now_iso(), case_id),
                    )
                except sqlite3.IntegrityError as exc:
                    raise case_integrity_conflict(exc, str(number or before["case_number"])) from exc
                _audit(
                    connection, case_id, "case.updated", target_type="case", target_id=case_id, actor=actor,
                    params={"changed": sorted(changed), "previous": {key: before.get(key) for key in changed}},
                )
            return self._case_payload(self._case_row(connection, case_id))

    def remove_case(self, case_id: str, *, actor: str) -> dict[str, object]:
        """Take the case out of the list and unlink its runs; returns the ``case.removed`` audit record.

        The case number becomes free. The row itself stays under :data:`REMOVED_CASE_STATUS`, because
        the case's audit trail, evidence hashes and notes hang on it and must stay readable.
        """
        with self.connect() as connection:
            _begin_immediate(connection)
            case = self._case_payload(self._case_row(connection, case_id))
            evidence = connection.execute(
                "SELECT citation_id, evidence_number, original_path FROM evidence_source WHERE case_id = ? ORDER BY id",
                (case_id,),
            ).fetchall()
            links = connection.execute(
                "SELECT run_id, evidence_citation_id, captured_at FROM processing_snapshot WHERE case_id = ? ORDER BY captured_at",
                (case_id,),
            ).fetchall()
            notes = connection.execute(
                "SELECT COUNT(*) FROM case_note WHERE case_id = ? AND deleted_at IS NULL", (case_id,)
            ).fetchone()[0]
            removed: dict[str, object] = {
                "case": case,
                "evidence": [dict(row) for row in evidence],
                "runs": [dict(row) for row in links],
                "note_count": int(notes),
            }
            _audit(connection, case_id, "case.removed", target_type="case", target_id=case_id, actor=actor, params=removed)
            connection.execute("DELETE FROM processing_snapshot WHERE case_id = ?", (case_id,))
            connection.execute(
                "UPDATE case_record SET status = ?, case_number = '' WHERE case_id = ?", (REMOVED_CASE_STATUS, case_id)
            )
        return removed

    def case_rows(self, case_id: str) -> dict[str, object]:
        """Every row of this case, and of no other, for a case file."""
        tables = {
            "evidence": f"{_EVIDENCE_SELECT} WHERE e.case_id = ? ORDER BY e.id",
            "notes": "SELECT * FROM case_note WHERE case_id = ? ORDER BY id",
            "note_history": "SELECT * FROM case_note_history WHERE case_id = ? ORDER BY id",
            "runs": "SELECT * FROM processing_snapshot WHERE case_id = ? ORDER BY captured_at, run_id",
            "audit": "SELECT * FROM audit_event WHERE case_id = ? ORDER BY id",
        }
        with self.connect() as connection:
            case = _row_dict(self._case_row(connection, case_id))
            return {"case": case, **{name: [_row_dict(row) for row in connection.execute(sql, (case_id,))] for name, sql in tables.items()}}

    def record(self, case_id: str, action: str, *, actor: str, params: Mapping[str, object]) -> None:
        with self.connect() as connection:
            self._case_row(connection, case_id)
            _audit(connection, case_id, action, target_type="case", target_id=case_id, actor=actor, params=params)

    def export_recorded(self, case_id: str, sha256: str) -> bool:
        with self.connect() as connection:
            return connection.execute(
                "SELECT 1 FROM audit_event WHERE case_id = ? AND action = 'case.exported' AND json_extract(params_json, '$.sha256') = ?",
                (case_id, sha256),
            ).fetchone() is not None

    def receive_case(
        self,
        *,
        case_id: str,
        rows: Mapping[str, object],
        case_root: str,
        actor: str,
        received: Mapping[str, object],
        places: Mapping[str, ImageOfCase],
        runs: Iterable[RunOfCase],
        snapshot: Callable[[Mapping[str, object], Mapping[str, object], str, Mapping[str, object]], Mapping[str, object]],
    ) -> dict[str, object]:
        """Add a case that came in a case file as a new one, whole or not at all.

        ``places`` names the images that came along by their citation on the other PC, ``snapshot(case, evidence, run_id, there)`` gives
        the options of a run from those that the other PC had fixed for it.

        WHY: provenance: the evidence keeps the hashes of the other PC but no place: a path that someone else wrote is not opened on
        this PC until the examiner names one. The audit trail of the other PC stays in the case file; here begins a new one.
        WHY: evidence: all of it is one transaction, so a PC that stops halfway never shows a case with some of its runs missing."""
        case = _text_row(rows.get("case"))
        wanted = (case.get("case_number") or "번호 없음")[:200]
        with self.connect() as connection:
            _begin_immediate(connection)
            used = {str(row[0]).lower() for row in connection.execute("SELECT case_number FROM case_record")}
            number, copy = wanted, 0
            while number.lower() in used:
                copy += 1
                number = f"{wanted} (가져옴{'' if copy == 1 else f' {copy}'})"
            now = now_iso()
            _insert(connection, "case_record", {
                "case_id": case_id, "case_root": case_root, "citation_prefix": self._unique_prefix(connection, case.get("citation_prefix") or number),
                "status": "closed" if case.get("status") == "closed" else "open", "created_at": case.get("created_at") or now, "updated_at": now,
                "case_number": number, "name": case.get("name") or number,
                **{key: case.get(key, "") for key in ("description", "examiner", "organization", "case_type", "requester")},
            })  # fmt: skip
            named = self._receive_evidence(connection, case_id, _rows(rows.get("evidence")), places, actor=actor, now=now)
            self._receive_notes(connection, case_id, _rows(rows.get("notes")), _rows(rows.get("note_history")), now=now)
            _audit(connection, case_id, "case.received", target_type="case", target_id=case_id, actor=actor,
                   params={**received, "case_number_there": wanted, "case_number": number, "evidence": named})
            added = self._case_payload(self._case_row(connection, case_id))
            snapshots = _rows(rows.get("runs"))
            fixed = {row.get("run_id", ""): row for row in snapshots}
            if len(fixed) != len(snapshots):
                raise CaseDatabaseError("사건 기록에 같은 처리 작업 번호가 두 번 있습니다")
            for run in runs:
                if run.evidence_there not in named:
                    raise CaseDatabaseError("어느 증거를 처리했는지 알 수 없는 처리 작업이 있습니다")
                citation_id = named[run.evidence_there]
                evidence = self._evidence_payload(connection.execute(f"{_EVIDENCE_SELECT} WHERE e.citation_id = ?", (citation_id,)).fetchone())
                # A different snapshot could drop or misattribute the examiner's forced-link reason.
                row = fixed.get(run.run_id_there)
                if row is None or row.get("evidence_citation_id") != run.evidence_there:
                    raise CaseDatabaseError("처리 작업의 번호나 증거가 사건 기록과 다릅니다")
                try:
                    there = json.loads(row.get("snapshot_json") or "{}")
                except (ValueError, RecursionError):
                    there = {}
                _insert(connection, "processing_snapshot", {
                    "run_id": run.run_id, "case_id": case_id, "evidence_citation_id": citation_id, "captured_at": row.get("captured_at") or now,
                    "snapshot_json": json_text(dict(snapshot(added, evidence, run.run_id, there if isinstance(there, dict) else {})), sort_keys=True),
                })  # fmt: skip
                _audit(connection, case_id, "run.received", target_type="run", target_id=run.run_id, actor=actor,
                       params={"evidence_citation_id": citation_id, "run_id_there": run.run_id_there, "earlier_runs_there": run.earlier_there})
            return added

    @staticmethod
    def _receive_evidence(
        connection: sqlite3.Connection, case_id: str, items: list[dict[str, str]], places: Mapping[str, ImageOfCase], *, actor: str, now: str
    ) -> dict[str, str]:
        """Add the evidence and say which citation each item has here."""
        named: dict[str, str] = {}
        numbers: set[str] = set()
        for item in items:
            there = item.get("citation_id", "")
            if not there or there in named:
                raise CaseDatabaseError("증거 목록에 번호가 없거나 겹치는 증거가 있습니다")
            citation_id = named[there] = _next_citation(connection, case_id, "evidence")
            evidence_number = item.get("evidence_number") or str(len(named))
            evidence_number = f"{evidence_number} ({len(named)})" if evidence_number in numbers else evidence_number
            numbers.add(evidence_number)
            size, status = item.get("size_bytes", ""), item.get("hash_status", "")
            # WHY: provenance: no hash runs here for a row that was being hashed there, and nothing would ever end it.
            status = "interrupted" if status == "hashing" else status if status in HASH_STATUS_LABELS else "not-requested"
            image, message, status_there = places.get(there), item.get("hash_message", ""), status
            if image is not None and image.stale_hash:
                # WHY: evidence: a match of another file must not stand beside this one; what was recorded there stays in the audit. A
                # mismatch is no less one because the file cannot be compared with the one that was hashed.
                if status == "mismatched":
                    message = f"{message}. {image.stale_hash}" if message else image.stale_hash
                else:
                    status, message = "not-requested", image.stale_hash
            _insert(connection, "evidence_source", {
                "citation_id": citation_id, "case_id": case_id, "display_name": item.get("display_name", ""), "original_path": "",
                "source_type": item["source_type"] if item.get("source_type") in EVIDENCE_TYPES else "export", "adapter_name": "case-file",
                "size_bytes": int(size) if size.isdecimal() and len(size) < 19 else None, "adapter_version": "1", "status": "registered",
                "added_at": item.get("added_at") or now, "evidence_number": evidence_number, "hash_status": status,
                "hash_verify": int(item.get("hash_verify") == "1"),
                **{key: item.get(key) or None for key in ("hash_md5", "hash_sha1", "hash_sha256")},
                **{key: item.get(key, "") for key in ("detected_format", "hash_expected", "hash_algorithm", "hash_reference")},
                "hash_message": message,
            })  # fmt: skip
            _audit(connection, case_id, "evidence.received", target_type="evidence_source", target_id=citation_id, actor=actor, params={
                "citation_id_there": there, "hash_status": status, "hash_status_there": status_there, "hash_message": message,
                **({"container_digests": {"sha256": image.container_sha256}} if image is not None and image.container_sha256 else {}),
                "hash_checked_at": item.get("hash_checked_at") or item.get("hash_checked_there_at") or None,
            })  # fmt: skip
            if image is not None:
                connection.execute("UPDATE evidence_source SET original_path = ? WHERE citation_id = ?", (image.path, citation_id))
                _audit(connection, case_id, "evidence.located", target_type="evidence_source", target_id=citation_id, actor=actor,
                       params={"path": image.path, "path_before": "", "from_case_file": True})
        if missing := set(places) - set(named):
            raise CaseDatabaseError(f"증거 목록에 없는 원본 이미지가 {len(missing)}개 있습니다")
        return named

    @staticmethod
    def _receive_notes(
        connection: sqlite3.Connection, case_id: str, notes: list[dict[str, str]], history: list[dict[str, str]], *, now: str
    ) -> None:
        here: dict[str, int] = {}
        for note in notes:
            there = note.get("id")
            if not there or there in here or "text" not in note:
                raise CaseDatabaseError("메모 번호가 없거나 겹치거나, 본문이 빠진 메모가 있습니다")
            cursor = connection.execute(
                "INSERT INTO case_note (case_id, author, created_at, updated_at, deleted_at, deleted_by, text) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (case_id, note.get("author", ""), note.get("created_at") or now, note.get("updated_at") or now, note.get("deleted_at") or None,
                 note.get("deleted_by", ""), note["text"]),
            )
            here[there] = int(cursor.lastrowid or 0)
        for event in history:
            note_id = here.get(event.get("note_id", ""))
            if note_id is None or "text" not in event:
                raise CaseDatabaseError("원래 메모를 찾을 수 없거나 본문이 빠진 메모 이력이 있습니다")
            _insert(connection, "case_note_history", {
                "note_id": note_id, "case_id": case_id, "at": event.get("at") or now,
                "action": event.get("action", ""), "actor": event.get("actor", ""), "text": event["text"],
            })  # fmt: skip

    def is_received(self, case_id: str) -> bool:
        with self.connect() as connection:
            return connection.execute("SELECT 1 FROM audit_event WHERE case_id = ? AND action = 'case.received'", (case_id,)).fetchone() is not None

    def case_in_folder(self, case_root: str) -> bool:
        """Whether a case came in with this folder (also one that was removed from the list since)."""
        with self.connect() as connection:
            return connection.execute("SELECT 1 FROM case_record WHERE case_root = ?", (case_root,)).fetchone() is not None

    def evidence_places(self) -> list[str]:
        """Where the evidence of every case in the list lies."""
        with self.connect() as connection:
            return [str(row[0]) for row in connection.execute(
                "SELECT e.original_path FROM evidence_source e JOIN case_record c ON c.case_id = e.case_id "
                "WHERE e.original_path <> '' AND c.status <> ?", (REMOVED_CASE_STATUS,)
            )]  # fmt: skip

    def locate_evidence(self, case_id: str, citation_id: str, *, path: str, actor: str, found: Mapping[str, object] | None = None) -> dict[str, object]:
        """Name the place of an evidence item of a received case, or another one; the size and the hashes that came with it stay."""
        remember_evidence(path)
        with self.connect() as connection:
            _begin_immediate(connection)
            self._case_row(connection, case_id)
            row = connection.execute("SELECT * FROM evidence_source WHERE case_id = ? AND citation_id = ?", (case_id, citation_id)).fetchone()
            if row is None:
                raise CaseNotFoundError("증거를 찾을 수 없습니다")
            if row["hash_status"] == "hashing":
                raise CaseDatabaseError("이 증거의 해시를 계산하고 있습니다. 끝난 뒤 위치를 바꾸세요")
            # WHY: evidence: a hash tells of the file that was read. Another file stands at the new place until it is hashed itself, and
            # it may be another image of the same size; what was known before is kept in the audit.
            finished = row["hash_status"] not in ("", "not-requested", "not-applicable")
            connection.execute(
                "UPDATE evidence_source SET original_path = ?, hash_status = ?, hash_message = ? WHERE citation_id = ?",
                (path, *(("not-requested", PLACE_NOT_HASHED) if finished else (row["hash_status"], row["hash_message"])), citation_id),
            )
            before = {key: row[key] for key in ("hash_status", "hash_md5", "hash_sha1", "hash_sha256", "hash_expected") if row[key]}
            _audit(connection, case_id, "evidence.located", target_type="evidence_source", target_id=citation_id, actor=actor,
                   params={"path": path, "path_before": row["original_path"] or "", "hash_before": before, **(found or {})})
            return self._evidence_payload(connection.execute(f"{_EVIDENCE_SELECT} WHERE e.citation_id = ?", (citation_id,)).fetchone())

    # --- evidence ------------------------------------------------------------

    @staticmethod
    def _evidence_payload(row: sqlite3.Row) -> dict[str, object]:
        data = _row_dict(row)
        status = str(data.get("hash_status") or "not-requested")
        expected = str(data.get("hash_expected") or "")
        if status == "computed" and data.get("source_type") == "e01" and not any(data.get(f"hash_{key}") for key in ("md5", "sha1", "sha256")):
            # WHY: earlier versions stored "computed" for evidence whose media nobody could read.
            status = MEDIA_NOT_HASHED
        # WHY: Evidence rows from before the algorithm column used the same expected digest length rule.
        compared = (
            str(data.get("hash_algorithm") or "") or EVIDENCE_HASH_LENGTHS.get(len(expected)) or None
            if status in ("matched", "mismatched")
            else None
        )
        return {
            "citation_id": data["citation_id"],
            "case_id": data["case_id"],
            "evidence_number": data.get("evidence_number") or "",
            "display_name": data.get("display_name") or "",
            "source_type": data.get("source_type") or "",
            "path": data.get("original_path") or "",
            "size_bytes": data.get("size_bytes"),
            "hash_verify": bool(data.get("hash_verify")),
            "hash_expected": expected,
            "hash_status": status,
            "hash_status_label": HASH_STATUS_LABELS.get(status, status),
            "hash_message": data.get("hash_message") or "",
            # WHY: Report the digest algorithm actually used (None if no comparison was made):
            # the seal labels a match with this one, not with SHA-256 (audit 2026-11-29 #9).
            "hash_compared_algorithm": compared,
            # WHY: which value the match/mismatch compared against: the EWF's own acquisition
            # hash or the examiner's entered value (None if no comparison was made).
            "hash_reference": (str(data.get("hash_reference") or "") or "user_expected")
            if status in ("matched", "mismatched")
            else None,
            "hashes": {
                key: data.get(f"hash_{key}")
                for key in ("md5", "sha1", "sha256")
                if data.get(f"hash_{key}")
            },
            "hash_checked_at": data.get("hash_checked_at") or data.get("hash_checked_there_at"),
            # WHY: provenance: a result that came in a case file was found on another PC; nothing was hashed here yet.
            "hash_from_other_pc": bool(data.get("hash_checked_there_at") and not data.get("hash_checked_at")),
            "added_at": data.get("added_at"),
        }

    def add_evidence(
        self,
        case_id: str,
        *,
        evidence_number: str,
        display_name: str,
        source_type: str,
        path: str,
        size_bytes: int | None,
        hash_verify: bool,
        hash_expected: str,
        hash_status: str,
        hash_message: str,
        actor: str,
    ) -> dict[str, object]:
        remember_evidence(path)
        with self.connect() as connection:
            self._case_row(connection, case_id)
            clash = connection.execute(
                "SELECT 1 FROM evidence_source WHERE case_id = ? AND evidence_number = ?", (case_id, evidence_number)
            ).fetchone()
            if clash:
                raise CaseConflictError(f"같은 증거 번호가 이미 있습니다: {evidence_number}")
            for number, existing in connection.execute(
                "SELECT evidence_number, original_path FROM evidence_source WHERE case_id = ?", (case_id,)
            ):
                if existing and same_local_path(str(existing), path):
                    raise CaseConflictError(f"같은 경로의 증거가 이미 있습니다: 증거 {number}")
            citation_id = _next_citation(connection, case_id, "evidence")
            connection.execute(
                """
                INSERT INTO evidence_source (
                    citation_id, case_id, display_name, source_type, original_path, staged_path,
                    size_bytes, detected_format, adapter_name, adapter_version, status, added_at,
                    evidence_number, hash_verify, hash_expected, hash_status, hash_message
                )
                VALUES (?, ?, ?, ?, ?, '', ?, ?, 'case-intake', '1', 'registered', ?, ?, ?, ?, ?, ?)
                """,
                (
                    citation_id,
                    case_id,
                    display_name,
                    source_type,
                    path,
                    size_bytes,
                    source_type,
                    now_iso(),
                    evidence_number,
                    1 if hash_verify else 0,
                    hash_expected,
                    hash_status,
                    hash_message,
                ),
            )
            _audit(
                connection, case_id, "evidence.added", target_type="evidence_source", target_id=citation_id,
                actor=actor, params={"evidence_number": evidence_number, "source_type": source_type, "path": path,
                                     "hash_verify": hash_verify},
            )
            return self._evidence_payload(
                connection.execute(f"{_EVIDENCE_SELECT} WHERE e.citation_id = ?", (citation_id,)).fetchone()
            )

    def list_evidence(self, case_id: str) -> list[dict[str, object]]:
        with self.connect() as connection:
            self._case_row(connection, case_id)
            rows = connection.execute(
                f"{_EVIDENCE_SELECT} WHERE e.case_id = ? ORDER BY e.id", (case_id,)
            ).fetchall()
            return [self._evidence_payload(row) for row in rows]

    def get_evidence(self, case_id: str, citation_id: str) -> dict[str, object]:
        with self.connect() as connection:
            self._case_row(connection, case_id)
            row = connection.execute(
                f"{_EVIDENCE_SELECT} WHERE e.case_id = ? AND e.citation_id = ?", (case_id, citation_id)
            ).fetchone()
            if row is None:
                raise CaseNotFoundError("증거를 찾을 수 없습니다")
            return self._evidence_payload(row)

    def find_evidence_by_path(self, case_id: str, path: str) -> dict[str, object] | None:
        with self.connect() as connection:
            for row in connection.execute(f"{_EVIDENCE_SELECT} WHERE e.case_id = ? ORDER BY e.id", (case_id,)):
                if row["original_path"] and same_local_path(str(row["original_path"]), path):
                    return self._evidence_payload(row)
            return None

    def set_evidence_hash(
        self,
        citation_id: str,
        *,
        status: str,
        message: str = "",
        digests: Mapping[str, str] | None = None,
        algorithm: str = "",
        reference: str = "",
        container_digests: Mapping[str, str] | None = None,
    ) -> None:
        """Store a hash outcome; ``algorithm`` names the digest compared with the expected value.

        ``reference`` ("ewf_embedded" / "user_expected") names what was compared against.
        ``container_digests``, when given, is kept in the audit trail only (evidence columns keep
        the digest scope that was actually compared: the decoded media for EWF, the file bytes
        otherwise) -- WHY: the container-byte digest is still evidence even when it is not the one
        the match compares.
        """
        digests = digests or {}
        # WHY: hash_checked_at is the time of the last finished hash, so the digests beside it are the ones that hash
        # gave; an earlier digest stays in its own audit event. A hash that starts or is cut off changes neither.
        finished = status in ("matched", "computed", "mismatched", "failed", MEDIA_NOT_HASHED)
        with self.connect() as connection:
            row = connection.execute(
                "SELECT case_id FROM evidence_source WHERE citation_id = ?", (citation_id,)
            ).fetchone()
            if row is None:
                return
            columns = {"hash_status": status, "hash_message": message, "hash_algorithm": algorithm, "hash_reference": reference}
            if finished:
                columns.update({f"hash_{name}": digests.get(name) for name in ("md5", "sha1", "sha256")})
            connection.execute(
                f"UPDATE evidence_source SET {', '.join(f'{name} = ?' for name in columns)} WHERE citation_id = ?",
                (*columns.values(), citation_id),
            )
            if status not in ("hashing",):
                params: dict[str, object] = {"status": status, "message": message, **dict(digests)}
                if algorithm:
                    params["compared_algorithm"] = algorithm
                if reference:
                    params["reference"] = reference
                if container_digests:
                    params["container_digests"] = dict(container_digests)
                _audit(
                    connection, str(row[0]), "evidence.hash", target_type="evidence_source", target_id=citation_id,
                    actor="rapidtriage", params=params,
                )

    def mark_interrupted_hashes(self, started_before: str) -> list[str]:
        """``hashing`` rows saved up to ``started_before`` have no worker any more: store ``interrupted``.

        The caller runs this before it adds a row of its own, so a row saved in the same tick of the
        Windows clock (about 15 ms) is one of the previous server."""
        message = "서버가 다시 시작되어 해시 계산이 끊겼습니다. 다시 계산하세요"
        with self.connect() as connection:
            _begin_immediate(connection)
            rows = connection.execute(
                "SELECT citation_id, case_id FROM evidence_source WHERE hash_status = 'hashing' AND added_at <= ?",
                (started_before,),
            ).fetchall()
            for citation_id, case_id in rows:
                connection.execute(
                    "UPDATE evidence_source SET hash_status = 'interrupted', hash_message = ? WHERE citation_id = ?",
                    (message, citation_id),
                )
                _audit(
                    connection, str(case_id), "evidence.hash", target_type="evidence_source",
                    target_id=str(citation_id), actor="rapidtriage",
                    params={"status": "interrupted", "message": message},
                )
        return [str(row[0]) for row in rows]

    def restart_hash(self, case_id: str, citation_id: str, *, actor: str) -> dict[str, object]:
        """Mark an evidence row ``hashing`` again (re-hash); the caller starts the worker."""
        with self.connect() as connection:
            _begin_immediate(connection)
            self._case_row(connection, case_id)
            row = connection.execute(
                "SELECT * FROM evidence_source WHERE case_id = ? AND citation_id = ?", (case_id, citation_id)
            ).fetchone()
            if row is None:
                raise CaseNotFoundError("증거를 찾을 수 없습니다")
            if row["hash_status"] == "hashing":
                raise CaseConflictError("이미 해시를 계산하고 있습니다")
            expected = str(row["hash_expected"] or "")
            connection.execute(
                "UPDATE evidence_source SET hash_verify = 1, hash_status = 'hashing', hash_message = ? "
                "WHERE citation_id = ?",
                ("다시 계산 중" + (" (기대값과 비교)" if expected else ""), citation_id),
            )
            _audit(
                connection, case_id, "evidence.hash.restart", target_type="evidence_source", target_id=citation_id,
                actor=actor, params={"previous_status": row["hash_status"]},
            )
            return self._evidence_payload(
                connection.execute(f"{_EVIDENCE_SELECT} WHERE e.citation_id = ?", (citation_id,)).fetchone()
            )

    # --- processing snapshots -----------------------------------------------

    def save_snapshot(
        self,
        *,
        run_id: str,
        case_id: str,
        evidence_citation_id: str,
        snapshot: Mapping[str, object],
        actor: str,
        action: str = "run.created",
        audit_params: Mapping[str, object] | None = None,
    ) -> dict[str, object]:
        captured_at = str(snapshot.get("captured_at") or now_iso())
        with self.connect() as connection:
            self._case_row(connection, case_id)
            existing = connection.execute(
                "SELECT case_id FROM processing_snapshot WHERE run_id = ?", (run_id,)
            ).fetchone()
            if existing is not None:
                raise CaseConflictError("이미 케이스에 연결된 처리 작업입니다")
            connection.execute(
                "INSERT INTO processing_snapshot (run_id, case_id, evidence_citation_id, captured_at, snapshot_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (run_id, case_id, evidence_citation_id, captured_at,
                 json_text(dict(snapshot), sort_keys=True)),
            )
            _audit(
                connection, case_id, action, target_type="run", target_id=run_id, actor=actor,
                params={"evidence_citation_id": evidence_citation_id, **dict(audit_params or {})},
            )
        return {"run_id": run_id, "case_id": case_id, "evidence_citation_id": evidence_citation_id,
                "captured_at": captured_at, "snapshot": dict(snapshot)}

    @staticmethod
    def _snapshot_payload(row: sqlite3.Row) -> dict[str, object]:
        try:
            snapshot = json.loads(str(row["snapshot_json"] or "{}"))
        except json.JSONDecodeError:
            snapshot = {}
        return {
            "run_id": row["run_id"],
            "case_id": row["case_id"],
            "evidence_citation_id": row["evidence_citation_id"],
            "captured_at": row["captured_at"],
            "snapshot": snapshot if isinstance(snapshot, dict) else {},
        }

    def snapshots_for_cases(self, cases: frozenset[str]) -> list[dict[str, object]]:
        """Select linked runs for permitted cases without consulting unrelated outputs."""
        values = sorted(cases)
        results: list[dict[str, object]] = []
        with self.connect() as connection:
            for start in range(0, len(values), 500):
                batch = values[start : start + 500]
                placeholders = ", ".join("?" for _ in batch)
                results.extend(self._snapshot_payload(row) for row in connection.execute(
                    f"SELECT * FROM processing_snapshot WHERE case_id IN ({placeholders})", batch
                ))
        return results

    def get_snapshot(self, run_id: str) -> dict[str, object] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM processing_snapshot WHERE run_id = ?", (run_id,)).fetchone()
            return self._snapshot_payload(row) if row is not None else None

    def list_snapshots(self, case_id: str | None = None) -> list[dict[str, object]]:
        with self.connect() as connection:
            if case_id is None:
                rows = connection.execute("SELECT * FROM processing_snapshot ORDER BY captured_at").fetchall()
            else:
                self._case_row(connection, case_id)
                rows = connection.execute(
                    "SELECT * FROM processing_snapshot WHERE case_id = ? ORDER BY captured_at", (case_id,)
                ).fetchall()
            return [self._snapshot_payload(row) for row in rows]

    # --- notes ---------------------------------------------------------------

    @staticmethod
    def _note_payload(row: sqlite3.Row) -> dict[str, object]:
        return {
            "id": int(row["id"]),
            "case_id": row["case_id"],
            "author": row["author"] or "",
            "text": row["text"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "deleted_at": row["deleted_at"],
            "deleted_by": row["deleted_by"] or "",
        }

    def add_note(self, case_id: str, *, text: str, author: str) -> dict[str, object]:
        timestamp = now_iso()
        with self.connect() as connection:
            self._case_row(connection, case_id)
            cursor = connection.execute(
                "INSERT INTO case_note (case_id, author, created_at, updated_at, text) VALUES (?, ?, ?, ?, ?)",
                (case_id, author, timestamp, timestamp, text),
            )
            note_id = int(cursor.lastrowid)
            connection.execute(
                "INSERT INTO case_note_history (note_id, case_id, action, actor, at, text) "
                "VALUES (?, ?, 'created', ?, ?, ?)",
                (note_id, case_id, author, timestamp, text),
            )
            _audit(connection, case_id, "note.created", target_type="case_note", target_id=str(note_id),
                   actor=author)
            return self._note_payload(
                connection.execute("SELECT * FROM case_note WHERE id = ?", (note_id,)).fetchone()
            )

    def delete_note(self, case_id: str, note_id: int, *, actor: str) -> dict[str, object]:
        timestamp = now_iso()
        with self.connect() as connection:
            self._case_row(connection, case_id)
            row = connection.execute(
                "SELECT * FROM case_note WHERE id = ? AND case_id = ?", (note_id, case_id)
            ).fetchone()
            if row is None:
                raise CaseNotFoundError("메모를 찾을 수 없습니다")
            if row["deleted_at"]:
                raise CaseConflictError("이미 삭제된 메모입니다")
            connection.execute(
                "UPDATE case_note SET deleted_at = ?, deleted_by = ?, updated_at = ? WHERE id = ?",
                (timestamp, actor, timestamp, note_id),
            )
            connection.execute(
                "INSERT INTO case_note_history (note_id, case_id, action, actor, at, text) "
                "VALUES (?, ?, 'deleted', ?, ?, ?)",
                (note_id, case_id, actor, timestamp, row["text"]),
            )
            _audit(connection, case_id, "note.deleted", target_type="case_note", target_id=str(note_id),
                   actor=actor)
            return self._note_payload(
                connection.execute("SELECT * FROM case_note WHERE id = ?", (note_id,)).fetchone()
            )

    def list_notes(self, case_id: str, *, include_deleted: bool = False) -> dict[str, object]:
        with self.connect() as connection:
            self._case_row(connection, case_id)
            rows = connection.execute(
                "SELECT * FROM case_note WHERE case_id = ? ORDER BY created_at DESC, id DESC", (case_id,)
            ).fetchall()
            history = connection.execute(
                "SELECT * FROM case_note_history WHERE case_id = ? ORDER BY id DESC LIMIT 500", (case_id,)
            ).fetchall()
            history_count = connection.execute(
                "SELECT COUNT(*) FROM case_note_history WHERE case_id = ?", (case_id,)
            ).fetchone()[0]
        notes = [self._note_payload(row) for row in rows]
        active = [note for note in notes if not note["deleted_at"]]
        return {
            "notes": notes if include_deleted else active,
            "count": len(active),
            "deleted_count": len(notes) - len(active),
            "history_count": int(history_count),
            "history": [
                {
                    "id": int(row["id"]),
                    "note_id": int(row["note_id"]),
                    "action": row["action"],
                    "actor": row["actor"] or "",
                    "at": row["at"],
                    "text": row["text"],
                }
                for row in history
            ],
        }

    # --- counts --------------------------------------------------------------

    def case_counts(self, case_ids: Iterable[str]) -> dict[str, dict[str, int]]:
        ids = list(case_ids)
        counts = {case_id: {"evidence_count": 0, "run_count": 0, "note_count": 0} for case_id in ids}
        if not ids:
            return counts
        marks = ",".join("?" for _ in ids)
        with self.connect() as connection:
            for table, key, extra in (
                ("evidence_source", "evidence_count", ""),
                ("processing_snapshot", "run_count", ""),
                ("case_note", "note_count", " AND deleted_at IS NULL"),
            ):
                for case_id, count in connection.execute(
                    f"SELECT case_id, COUNT(*) FROM {table} WHERE case_id IN ({marks}){extra} GROUP BY case_id", ids
                ):
                    counts[str(case_id)][key] = int(count)
        return counts
