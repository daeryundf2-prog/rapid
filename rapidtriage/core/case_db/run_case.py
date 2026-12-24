"""Which case of a run's case DB holds that run's verdicts and notes, wherever its folder is now.

The case ids in ``<output_dir>/rapidtriage-case.db`` come from the folder name or from the id a server
gave the run, and both change when the finished folder is opened elsewhere. What stays the same is
stored in the folder: the run summary names the case its persist step built, and every import receipt
(``run.imported``) names the output files it read. A case is this run's only when one of those says so;
any other case that holds verdicts is reported (:attr:`RunCase.others`), never attached.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..run.persist import CASE_DB_FILE_NAME, legacy_run_case_ids, run_case_id
from ..run_summary_file import recorded_output_dir, recorded_outputs
from .review_conflict import ACTIVE_MARK_SQL
from .run_attribution import (
    RUN_IMPORTED_ACTION,
    RUN_OUTPUTS_MOVED_ACTION,
    run_output_identity,
)


@dataclass(frozen=True)
class OtherCase:
    """A case of the same DB whose verdicts or notes the run does not show."""

    case_id: str
    marks: int
    notes: int
    same_run: bool


@dataclass(frozen=True)
class RunCase:
    database: Path
    case_id: str
    others: tuple[OtherCase, ...] = ()


def _params(row: tuple[object, ...] | None) -> Mapping[str, object]:
    try:
        params = json.loads(str(row[0])) if row is not None else {}
    except ValueError:
        params = {}
    return params if isinstance(params, Mapping) else {}


def _receipt(connection: sqlite3.Connection, case_id: str) -> Mapping[str, object]:
    """What the case's latest run import recorded about the run it read; nothing in a DB without the audit table."""
    if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_event'").fetchone() is None:
        return {}
    row = connection.execute(
        "SELECT params_json, id FROM audit_event WHERE case_id = ? AND action = ? ORDER BY id DESC LIMIT 1",
        (case_id, RUN_IMPORTED_ACTION),
    ).fetchone()
    params = _params(row)
    if row is None:
        return params
    # WHY: a resume in a moved folder that kept the earlier import records where the output files lie now in a
    # later run.outputs-moved event (run/persist.py); the receipt then names those files.
    moved = _params(
        connection.execute(
            "SELECT params_json FROM audit_event WHERE case_id = ? AND action = ? AND id > ? ORDER BY id DESC LIMIT 1",
            (case_id, RUN_OUTPUTS_MOVED_ACTION, row[1]),
        ).fetchone()
    )
    if moved.get("evidence_source_id") == params.get("evidence_source_id") and isinstance(moved.get("run_outputs"), Mapping):
        return {**params, "run_outputs": moved["run_outputs"]}
    return params


def _review_count(connection: sqlite3.Connection, table: str, where: str, case_id: str) -> int:
    """Rows of ``table`` for the case; none in a DB made before that table existed."""
    try:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table} WHERE case_id = ?{where}", (case_id,)).fetchone()[0])
    except sqlite3.OperationalError:
        return 0


def _latest_imports(connection: sqlite3.Connection) -> dict[str, int]:
    """The audit row id of each case's latest run import or outputs move; empty in a DB without the audit table."""
    try:
        rows = connection.execute(
            "SELECT case_id, MAX(id) FROM audit_event WHERE action IN (?, ?) GROUP BY case_id",
            (RUN_IMPORTED_ACTION, RUN_OUTPUTS_MOVED_ACTION),
        ).fetchall()
    except sqlite3.OperationalError:
        return {}
    return {str(case_id): int(latest) for case_id, latest in rows if latest is not None}


def _numbers(value: object) -> dict[str, int]:
    return {str(key): item for key, item in value.items() if isinstance(item, int)} if isinstance(value, Mapping) else {}


class _RunIdentity:
    """What the run summary says about the run, compared with an import receipt."""

    def __init__(self, summary: Mapping[str, object]) -> None:
        persisted = summary.get("case_db")
        self.persisted: Mapping[str, object] = persisted if isinstance(persisted, Mapping) else {}
        self.files = run_output_identity(recorded_outputs(summary))
        self.moved = bool(summary.get("recorded_output_dir"))
        safety = summary.get("safety")
        fingerprint = safety.get("input_fingerprint") if isinstance(safety, Mapping) else None
        self.fingerprint = str(fingerprint.get("fingerprint") or "") if isinstance(fingerprint, Mapping) else ""
        recorded = Path(recorded_output_dir(summary).replace("\\", "/"))
        built = str(self.persisted.get("case_id") or "")
        self.case_ids = dict.fromkeys(
            case_id for case_id in (built, run_case_id(recorded), *legacy_run_case_ids(recorded)) if case_id
        )

    def names_same_files(self, receipt: Mapping[str, object]) -> bool | None:
        """Whether the import read this run's output files; ``None`` when the receipt names none."""
        read = receipt.get("run_outputs")
        shared = self.files.keys() & read.keys() if isinstance(read, Mapping) else set()
        return all(str(read[name]) == self.files[name] for name in shared) if shared else None

    def contradicted_by(self, case_id: str, receipt: Mapping[str, object]) -> bool:
        """The receipt describes other evidence or other rows than this run's summary."""
        fingerprint = str(receipt.get("input_fingerprint") or "")
        if fingerprint and self.fingerprint and fingerprint != self.fingerprint:
            return True
        if case_id != self.persisted.get("case_id") or self.persisted.get("status") != "completed":
            return False
        built, read = _numbers(self.persisted.get("counts")), _numbers(receipt.get("counts"))
        return any(built[name] != read[name] for name in built.keys() & read.keys())

    def owns(self, case_id: str, receipt: Mapping[str, object]) -> bool:
        if self.contradicted_by(case_id, receipt):
            return False
        same_files = self.names_same_files(receipt)
        return bool(same_files) or (same_files is None and case_id in self.case_ids)


def find_run_case(summary: Mapping[str, object], run_id: str) -> RunCase:
    """The run's case DB and the case in it that is the run's (``run-<run_id>`` when none is yet)."""
    output_dir = Path(str(summary.get("output_dir") or "")).expanduser().resolve()
    database = output_dir / CASE_DB_FILE_NAME
    served = f"run-{run_id}"
    if not database.is_file():
        return RunCase(database, served)
    identity = _RunIdentity(summary)
    # WHY: in a folder that was not moved these ids are derived from the same place the case was made in,
    # also for a case DB that holds no import receipt.
    here = (served, run_case_id(output_dir), *legacy_run_case_ids(output_dir))
    try:
        connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return RunCase(database, served)
    try:
        stored = [str(row[0]) for row in connection.execute("SELECT case_id FROM case_record ORDER BY rowid DESC")]
        if not identity.moved and len(stored) == 1 and stored[0] in here:
            return RunCase(database, stored[0])
        receipts = {case_id: _receipt(connection, case_id) for case_id in stored}
        owned = [
            case_id
            for case_id in dict.fromkeys((*(() if identity.moved else here), *identity.case_ids, *stored))
            if case_id in receipts
            and ((not identity.moved and case_id in here) or identity.owns(case_id, receipts[case_id]))
        ]
        reviewed = {
            case_id: (
                _review_count(connection, "review_mark", f" AND {ACTIVE_MARK_SQL}", case_id),
                _review_count(connection, "case_memory_entry", "", case_id),
            )
            for case_id in stored
        }
        imported = _latest_imports(connection)
    except sqlite3.Error:
        return RunCase(database, served)
    finally:
        connection.close()
    chosen = owned[0] if owned else served
    # WHY: an empty case (one an earlier version made for a new folder name) gives way to a case of the same run that
    # holds verdicts or notes once a later import of the run went there, as a resume of a moved run does; a case the
    # run was imported into last keeps its source record even while empty.
    later = [
        case_id for case_id in owned if any(reviewed[case_id]) and imported.get(case_id, 0) > imported.get(chosen, 0)
    ]
    if chosen not in here or identity.moved:
        chosen = next((case_id for case_id in owned if any(reviewed[case_id])), chosen)
    elif not any(reviewed.get(chosen, (0, 0))) and later:
        chosen = later[0]
    return RunCase(
        database,
        chosen,
        tuple(
            OtherCase(case_id, *counts, same_run=case_id in owned)
            for case_id, counts in reviewed.items()
            if case_id != chosen and any(counts)
        ),
    )
