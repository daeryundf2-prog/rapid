"""Read-only access to the original run's case database and the sources its notes cite."""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Mapping
from pathlib import Path

from ..case import CaseBookmarkError, source_row_sha256
from ..case_db.case_memory import UNRESOLVED_TARGET, MemorySource
from ..case_db.run_attribution import RUN_IMPORTED_ACTION
from ..case_db.run_locator import RunLocatorIndex, location_source
from ..emptied_results import is_row
from ..run.persist import legacy_run_case_ids, run_case_id
from ..run_summary_file import imported_run_id
from .matching import _find_row
from .rows import RUN_SUMMARY_FILE_NAME, _Rows


def _relink_source(
    original: _Rows,
    replay: _Rows,
    translated: Mapping[str, str],
    replay_outputs: Mapping[str, object],
    replay_index: RunLocatorIndex,
    source: Mapping[str, object],
) -> tuple[MemorySource | None, str]:
    """The replay's source for an original note's cited row (same content), or ``None`` and why."""
    if source.get("target_type") == UNRESOLVED_TARGET:
        return None, "unresolved-before"
    location = {key: str(source.get(key) or "") for key in ("collection", "kind", "locator")}
    cited = location_source(location)
    if cited is None:
        return None, "row-not-citable"
    output_name, pointer = cited
    if output_name not in translated or output_name not in replay_outputs:
        return None, f"output-missing: {output_name}"
    original_path, replay_path = Path(translated[output_name]), Path(str(replay_outputs[output_name]))
    # WHY: the note's own digest names the row it was written on: a rewritten original row is not followed.
    try:
        if not is_row(original_path, source_row_sha256(original.row(original_path, pointer)), source.get("row_sha256")):
            return None, "original-row-stale"
    except (OSError, CaseBookmarkError) as exc:
        return None, f"original-row-unreadable: {exc}"
    new_pointer, how = _find_row(original, replay, original_path, replay_path, pointer)
    if new_pointer is None:
        return None, how
    resolved = replay_index.resolve(location["collection"], new_pointer, location["kind"])
    if resolved is None:
        return None, "replay-row-not-in-case-db"
    try:
        row = replay.row(replay_path, new_pointer)
    except (OSError, CaseBookmarkError) as exc:
        return None, f"replay-row-unreadable: {exc}"
    return (
        MemorySource(
            collection=location["collection"],
            kind=location["kind"],
            locator=new_pointer,
            target_type=resolved[0],
            target_id=resolved[1],
            row_sha256=source_row_sha256(row),
            event_type=str(source.get("event_type") or ""),
            row_time=str(source.get("row_time") or ""),
        ),
        how,
    )


def _memory_case_ids(
    source: sqlite3.Connection, original: _Rows, outputs: Mapping[str, object]
) -> tuple[set[str], set[str]]:
    """Owners identified by the recorded run, and legacy imports with no provable API job id."""
    recorded = Path(original.recorded_output_dir.replace("\\", "/") or original.output_dir)
    owners: set[str] = set()
    for case_id in (run_case_id(recorded), *legacy_run_case_ids(recorded)):
        if source.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone():
            owners.add(case_id)
            break

    summary_path = str(outputs.get("summary") or "")
    uncertain: set[str] = set()
    if Path(summary_path.replace("\\", "/")) == recorded / RUN_SUMMARY_FILE_NAME:
        # WHY: use the original path spelling (the import provenance), even when replay runs on another OS or from a copy.
        owners.add(f"run-{imported_run_id(summary_path)}")
        for case_id, params_json in source.execute(
            "SELECT case_id, params_json FROM audit_event "
            "WHERE action = ? AND target_type = 'run-summary' AND target_id = ?",
            (RUN_IMPORTED_ACTION, summary_path),
        ):
            try:
                params = json.loads(params_json or "{}")
            except json.JSONDecodeError:
                params = {}
            job_id = params.get("api_run_id") if isinstance(params, Mapping) else None
            if job_id and case_id == f"run-{job_id}":
                owners.add(case_id)
            elif not job_id and re.fullmatch(r"run-[0-9a-f]{12}", case_id):
                # WHY: older imports record what was imported, but an independent case can
                # import the same summary. A generated-looking id alone cannot prove provenance.
                uncertain.add(case_id)
    known = {str(row[0]) for row in source.execute("SELECT case_id FROM case_record")}
    if not (owners | uncertain) & known:
        # WHY: provenance: a folder that was moved and processed again keeps the case under the name of its first place.
        uncertain = {str(row[0]) for row in source.execute("SELECT DISTINCT case_id FROM evidence_source WHERE adapter_name = 'run-output-import'")}
        if len(uncertain) == 1:
            return uncertain, set()
    return owners, uncertain - owners


def _open_read_only(database_path: Path) -> sqlite3.Connection:
    """The original case DB for reading, also from a folder the replay cannot write."""
    uri = database_path.resolve().as_uri()
    connection = sqlite3.connect(f"{uri}?mode=ro", uri=True)
    try:
        connection.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        return connection
    except sqlite3.OperationalError:
        connection.close()
        # WHY: a WAL-mode SQLite DB in a read-only folder cannot create its -shm file. With no
        # pending -wal content the main file holds every note, so it is read as immutable;
        # otherwise the notes are reported as unreadable instead of being skipped.
        wal = database_path.with_name(database_path.name + "-wal")
        if wal.exists() and wal.stat().st_size:
            raise
        return sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True)
    except BaseException:
        # WHY: a file that is not a SQLite DB raises DatabaseError here; an open handle would keep the
        # original evidence folder's case DB locked on Windows after it is reported unreadable.
        connection.close()
        raise
