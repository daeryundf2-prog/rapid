"""Which case of a run's case DB holds that run's verdicts and notes, wherever its folder is now.

The case ids in ``<output_dir>/rapidtriage-case.db`` come from the folder name or from the id a server
gave the run, and both change when the finished folder is opened elsewhere. What stays the same is
stored in the folder: the run summary names the case its persist step built, and every import receipt
(``run.imported``) names the output files it read. A run resumed after a move keeps its receipt and records
where those files lie now (``run.outputs-moved``). A case is this run's only when one of those says so;
any other case that holds verdicts is reported (:attr:`RunCase.others`), never attached.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from ..local_paths import one_spelling
from ..run.persist import CASE_DB_FILE_NAME, legacy_run_case_ids, run_case_id
from ..run_summary_file import recorded_output_dir
from .output_contents import output_contents, same_contents
from .review_conflict import ACTIVE_MARK_SQL
from .run_attribution import (
    RUN_IMPORTED_ACTION,
    names_run_files,
    recorded_output_contents,
    recorded_run_outputs,
    run_files,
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


def _receipts(connection: sqlite3.Connection, case_ids: list[str]) -> dict[str, Mapping[str, object]]:
    """What the latest run import of each case recorded about the run it read; nothing in a DB without the audit table."""
    if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_event'").fetchone() is None:
        return {case_id: {} for case_id in case_ids}
    read = recorded_run_outputs(connection)
    return {case_id: _receipt(connection, case_id, read) for case_id in case_ids}


def _receipt(connection: sqlite3.Connection, case_id: str, read: Mapping[int, Mapping[str, str]]) -> Mapping[str, object]:
    row = connection.execute(
        # WHY: provenance: another run can be imported into this database, too; it does not say whose case this is.
        "SELECT params_json FROM audit_event WHERE case_id = ? AND action = ? "
        "ORDER BY COALESCE(json_valid(params_json) AND json_extract(params_json, '$.own_folder') = 0, 0), id DESC LIMIT 1",
        (case_id, RUN_IMPORTED_ACTION),
    ).fetchone()
    try:
        params = json.loads(row[0]) if row is not None else {}
    except ValueError:
        params = {}
    if not isinstance(params, Mapping):
        return {}
    source_id = params.get("evidence_source_id")
    if not isinstance(source_id, int) or source_id not in read:
        return params
    contents = recorded_output_contents(connection)
    sources = [int(found[0]) for found in connection.execute("SELECT id FROM evidence_source WHERE case_id = ?", (case_id,))]
    imports = [(read[found], contents[found]) for found in sources if found in read and found in contents]
    return {**params, "run_outputs": read[source_id], "imports": imports}


def _review_count(connection: sqlite3.Connection, table: str, where: str, case_id: str) -> int:
    """Rows of ``table`` for the case; none in a DB made before that table existed."""
    try:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table} WHERE case_id = ?{where}", (case_id,)).fetchone()[0])
    except sqlite3.OperationalError:
        return 0


def _numbers(value: object) -> dict[str, int]:
    return {str(key): item for key, item in value.items() if isinstance(item, int)} if isinstance(value, Mapping) else {}


class _RunIdentity:
    """What the run summary says about the run, compared with an import receipt."""

    def __init__(self, summary: Mapping[str, object]) -> None:
        persisted = summary.get("case_db")
        self.persisted: Mapping[str, object] = persisted if isinstance(persisted, Mapping) else {}
        self.files = run_files(summary)
        outputs = summary.get("outputs")
        self.outputs: Mapping[str, object] = outputs if isinstance(outputs, Mapping) else {}
        self._present: dict[str, str] | None = None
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
        return names_run_files(read, self.files) if isinstance(read, Mapping) else None

    def contradicted_by(self, case_id: str, receipt: Mapping[str, object]) -> bool:
        """The receipt describes other rows than this run's summary."""
        if case_id != self.persisted.get("case_id") or self.persisted.get("status") != "completed":
            return False
        built, read = _numbers(self.persisted.get("counts")), _numbers(receipt.get("counts"))
        return any(built[name] != read[name] for name in built.keys() & read.keys())

    def holds_present_outputs(self, receipt: Mapping[str, object]) -> bool:
        """An import of the case read what the output files of this folder hold now, whatever an earlier summary says of them."""
        for read, contents in receipt.get("imports") or ():  # type: ignore[union-attr]
            if not names_run_files(read, self.files):
                continue
            if self._present is None:
                self._present = output_contents(self.outputs)
            if same_contents(contents, self._present):
                return True
        return False

    def _of_other_evidence(self, receipt: Mapping[str, object]) -> bool:
        fingerprint = str(receipt.get("input_fingerprint") or "")
        return bool(fingerprint and self.fingerprint and fingerprint != self.fingerprint)

    def owns(self, case_id: str, receipt: Mapping[str, object]) -> bool:
        if self._of_other_evidence(receipt):
            return False
        if self.holds_present_outputs(receipt):
            return True
        if self.contradicted_by(case_id, receipt):
            return False
        same_files = self.names_same_files(receipt)
        return bool(same_files) or (same_files is None and case_id in self.case_ids)


def find_run_case(summary: Mapping[str, object], run_id: str) -> RunCase:
    """The run's case DB and the case in it that is the run's (``run-<run_id>`` when none is yet)."""
    database = one_spelling(Path(str(summary.get("output_dir") or "")).expanduser()) / CASE_DB_FILE_NAME
    served = f"run-{run_id}"
    if not database.is_file():
        return RunCase(database, served)
    try:
        connection = sqlite3.connect(f"{database.as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return RunCase(database, served)
    try:
        return run_case_in(connection, summary, run_id, new_case=served)
    except sqlite3.Error:
        return RunCase(database, served)
    finally:
        connection.close()


def run_case_in(connection: sqlite3.Connection, summary: Mapping[str, object], run_id: str, *, new_case: str) -> RunCase:
    """:func:`find_run_case` on the open case DB of the run; ``new_case`` is the id when no case is the run's yet.

    A case of the run without verdicts and notes gives way to another one with verdicts, or with notes when the
    folder was moved since: in the place it was made in, the first of ``here`` is the one the notes are written to."""
    output_dir = one_spelling(Path(str(summary.get("output_dir") or "")).expanduser())
    database = output_dir / CASE_DB_FILE_NAME
    identity = _RunIdentity(summary)
    # WHY: in a folder that was not moved these ids are derived from the same place the case was made in,
    # also for a case DB that holds no import receipt.
    here = () if identity.moved else (f"run-{run_id}", run_case_id(output_dir), *legacy_run_case_ids(output_dir))
    stored = [str(row[0]) for row in connection.execute("SELECT case_id FROM case_record ORDER BY rowid DESC")]
    if len(stored) == 1 and stored[0] in here:
        return RunCase(database, stored[0])
    receipts = _receipts(connection, stored)
    owned = [
        case_id
        for case_id in dict.fromkeys((*here, *identity.case_ids, *stored))
        if case_id in receipts and (case_id in here or identity.owns(case_id, receipts[case_id]))
    ]
    reviewed = {
        case_id: (
            _review_count(connection, "review_mark", f" AND {ACTIVE_MARK_SQL}", case_id),
            _review_count(connection, "case_memory_entry", "", case_id),
        )
        for case_id in stored
    }
    chosen = owned[0] if owned else new_case
    if not any(reviewed.get(chosen, ())):
        chosen = next((case_id for case_id in owned if reviewed[case_id][0] or (reviewed[case_id][1] and case_id not in here)), chosen)
    return RunCase(
        database,
        chosen,
        tuple(
            OtherCase(case_id, *counts, same_run=case_id in owned)
            for case_id, counts in reviewed.items()
            if case_id != chosen and any(counts)
        ),
    )
