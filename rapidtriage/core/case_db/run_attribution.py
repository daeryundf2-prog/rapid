"""Which imported acquisition (``evidence_source``) a run summary's rows came from.

One case DB can hold several imports (two acquisitions of one case, or a run
imported again into its own index). Index readers must answer for the run the
caller asked about, so every ``run.imported`` audit event records the
``evidence_source`` id it created and the run output files it read. A summary
is attributed to a source only when the output files they share are the same
paths; DBs written before this record can only be attributed when they hold a
single source of the same evidence root.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from pathlib import Path

RUN_IMPORTED_ACTION = "run.imported"
RUN_CASE_DB_NAME = "rapidtriage-case.db"

# Not row sources: the index itself and the summary that names it.
_IDENTITY_EXCLUDED_OUTPUTS = frozenset({"case_db", "summary"})


def run_output_identity(outputs: Mapping[str, object]) -> dict[str, str]:
    return {
        str(key): str(value)
        for key, value in outputs.items()
        if str(key) not in _IDENTITY_EXCLUDED_OUTPUTS and value not in (None, "")
    }


def run_import_attribution(evidence_source_id: int, outputs: Mapping[str, object]) -> dict[str, object]:
    """Audit params that bind an import to the run outputs it read."""
    return {"evidence_source_id": evidence_source_id, "run_outputs": run_output_identity(outputs)}


def _source_roots(summary: Mapping[str, object]) -> tuple[str, str]:
    source = summary.get("source")
    payload = source if isinstance(source, Mapping) else {}
    root = str(summary.get("root") or "")
    return str(payload.get("source_path") or root), str(payload.get("analysis_root") or root)


def _import_records(connection: sqlite3.Connection, case_id: str) -> list[tuple[str, Mapping[str, object]]]:
    """``(imported summary path, params)`` of the case's ``run.imported`` audit events."""
    records = []
    for target_id, params_json in connection.execute(
        "SELECT target_id, params_json FROM audit_event WHERE case_id = ? AND action = ?", (case_id, RUN_IMPORTED_ACTION)
    ):
        try:
            params = json.loads(params_json or "{}")
        except json.JSONDecodeError:
            params = {}
        records.append((str(target_id or ""), params if isinstance(params, Mapping) else {}))
    return records


def stopped_run_imports(connection: sqlite3.Connection, case_id: str) -> list[int]:
    """Evidence source ids of run imports that ended before their last step, the ``run.imported`` record.

    Versions that imported in several transactions left such rows behind. A case with an import record
    that does not name its evidence source (written before it was recorded) proves nothing: none is listed.
    """
    recorded = [params.get("evidence_source_id") for _summary, params in _import_records(connection, case_id)]
    if not all(isinstance(source_id, int) for source_id in recorded):
        return []
    return [
        int(row[0])
        for row in connection.execute(
            "SELECT id FROM evidence_source WHERE case_id = ? AND adapter_name = 'run-output-import' "
            "AND source_type NOT IN ('vsc-compare', 'worker-jsonl') ORDER BY id",
            (case_id,),
        )
        if int(row[0]) not in recorded
    ]


def replaced_stopped_imports(connection: sqlite3.Connection, case_id: str) -> tuple[list[int], list[int]]:
    """``(replaced, unfinished)``: stopped imports a later whole import of the same evidence replaces, and the others."""
    stopped = stopped_run_imports(connection, case_id)
    if not stopped:
        return [], []
    rows = connection.execute("SELECT id, original_path, staged_path FROM evidence_source WHERE case_id = ?", (case_id,)).fetchall()
    paths = {int(row[0]): (row[1], row[2]) for row in rows}
    replaced = [
        source_id
        for source_id in stopped
        if any(other > source_id and other not in stopped and paths[other] == paths[source_id] for other in paths)
    ]
    return replaced, [source_id for source_id in stopped if source_id not in replaced]


def stopped_import_warning(connection: sqlite3.Connection, case_id: str) -> str:
    """That an import of the case stopped and nothing replaced it: a part of its rows is missing (empty: none did)."""
    if not replaced_stopped_imports(connection, case_id)[1]:
        return ""
    return "가져오기가 끝나지 않은 처리 작업이 있어 일부 행이 이 케이스 DB에 없습니다. 그 처리 작업을 케이스 DB로 다시 가져오세요"


def run_is_imported(
    connection: sqlite3.Connection, case_id: str, summary: Mapping[str, object], *, api_run_id: str | None = None
) -> bool:
    """Whether the case holds a whole import of the run ``summary`` describes."""
    records = _import_records(connection, case_id)
    if not records:
        return False
    if attributed_evidence_source_id(connection, summary) is not None:
        return True
    outputs = summary.get("outputs")
    summary_path = str(outputs.get("summary") or "") if isinstance(outputs, Mapping) else ""
    if any((summary_path and path == summary_path) or (api_run_id and params.get("api_run_id") == api_run_id) for path, params in records):
        return True
    # WHY: a run folder moved since the import records other output paths; its own case DB still holds its evidence rows.
    database = next((str(row[2] or "") for row in connection.execute("PRAGMA database_list") if row[1] == "main"), "")
    output_dir = str(summary.get("output_dir") or "")
    return bool(database and output_dir) and Path(database) == Path(output_dir).expanduser().resolve() / RUN_CASE_DB_NAME


def attributed_evidence_source_id(connection: sqlite3.Connection, summary: Mapping[str, object]) -> int | None:
    """The ``evidence_source`` id holding ``summary``'s rows, or ``None`` when unprovable."""
    outputs = summary.get("outputs")
    wanted = run_output_identity(outputs) if isinstance(outputs, Mapping) else {}
    recorded: dict[int, dict[str, str]] = {}
    for (params_json,) in connection.execute(
        "SELECT params_json FROM audit_event WHERE action = ?", (RUN_IMPORTED_ACTION,)
    ):
        try:
            params = json.loads(params_json or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(params, Mapping):
            continue
        source_id = params.get("evidence_source_id")
        run_outputs = params.get("run_outputs")
        if isinstance(source_id, int) and isinstance(run_outputs, Mapping):
            recorded[source_id] = {str(key): str(value) for key, value in run_outputs.items()}
    matching = [
        source_id
        for source_id, run_outputs in recorded.items()
        if (shared := run_outputs.keys() & wanted.keys())
        and all(run_outputs[key] == wanted[key] for key in shared)
    ]
    if matching:
        # The same output files imported twice: the latest import reflects them.
        return max(matching)
    sources = connection.execute("SELECT id, original_path, staged_path, case_id FROM evidence_source").fetchall()
    if len(sources) != 1:
        return None
    source_id, original_path, staged_path, case_id = sources[0]
    if int(source_id) in recorded or int(source_id) in stopped_run_imports(connection, str(case_id)):
        return None
    if (str(original_path), str(staged_path)) != _source_roots(summary):
        return None
    return int(source_id)


def unread_import_warning(connection: sqlite3.Connection, case_id: str, source_id: int | None = None) -> str:
    """That an import (``source_id``, else any of the case) could not read some run outputs (empty: it read all)."""
    names: set[str] = set()
    for _summary, params in _import_records(connection, case_id):
        unread = params.get("unread_outputs")
        if isinstance(unread, list) and source_id in (None, params.get("evidence_source_id")):
            names.update(str(name) for name in unread)
    if not names:
        return ""
    return f"가져올 때 읽지 못한 결과 파일이 있어 그 안에 검색어가 있는지 확인하지 못했습니다: {', '.join(sorted(names))}"


def mixed_evidence_warning(connection: sqlite3.Connection, case_id: str, database_path: Path) -> str:
    """That a run's own case DB holds rows of more than one evidence source (empty: it does not).

    Versions before the output folder check let a second evidence source into the folder of the first.
    """
    if database_path.name != RUN_CASE_DB_NAME:
        return ""
    paths = [
        str(row[0])
        for row in connection.execute(
            "SELECT DISTINCT original_path FROM evidence_source WHERE case_id = ? AND original_path <> '' ORDER BY id", (case_id,)
        )
    ]
    if len(paths) < 2:
        return ""
    return (
        f"이 출력 폴더에서 서로 다른 증거 {len(paths)}개를 처리해 결과와 판정이 한 케이스 DB에 섞여 있습니다: {', '.join(paths)}. "
        "행마다 원본 경로를 확인하고, 증거마다 새 출력 폴더에 다시 처리하세요."
    )
