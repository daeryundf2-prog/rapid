"""Which imported acquisition (``evidence_source``) a run summary's rows came from.

One case DB can hold several imports (two acquisitions of one case, or a run
imported again into its own index). Index readers must answer for the run the
caller asked about, so every ``run.imported`` audit event records the
``evidence_source`` id it created and the run output files it read. A summary
is attributed to a source only when the output files they share are the same
paths, or the same files below the folder the run was made in when its folder
was copied, moved or renamed since. DBs written before this record can only be
attributed when they hold a single source of the same evidence root.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePath

from ..run_summary_file import RECORDED_OUTPUT_DIR_KEY, recorded_path

RUN_IMPORTED_ACTION = "run.imported"
RUN_OUTPUTS_MOVED_ACTION = "run.outputs-moved"
"""A resumed run in a moved folder kept its earlier import: the outputs now lie at the paths this event records."""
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
    found, _certain = _run_sources(connection, summary)
    if found:
        return any(_case_of(connection, source_id) == case_id for source_id in found)
    if attributed_evidence_source_id(connection, summary, case_id=case_id) is not None:
        return True
    outputs = summary.get("outputs")
    summary_path = str(outputs.get("summary") or "") if isinstance(outputs, Mapping) else ""
    if any((summary_path and path == summary_path) or (api_run_id and params.get("api_run_id") == api_run_id) for path, params in records):
        return True
    # WHY: an import record without output paths cannot name the evidence of a moved run folder; its own case DB still holds it.
    return _is_own_database(connection, summary) and any(not isinstance(params.get("run_outputs"), Mapping) for _path, params in records)


def _case_of(connection: sqlite3.Connection, source_id: int) -> str | None:
    row = connection.execute("SELECT case_id FROM evidence_source WHERE id = ?", (source_id,)).fetchone()
    return str(row[0]) if row is not None else None


def _is_own_database(connection: sqlite3.Connection, summary: Mapping[str, object]) -> bool:
    """Whether the open DB is the one in the run's own output folder."""
    database = next((str(row[2] or "") for row in connection.execute("PRAGMA database_list") if row[1] == "main"), "")
    output_dir = str(summary.get("output_dir") or "")
    if not database or not output_dir:
        return False
    return Path(database).resolve() == Path(output_dir).expanduser().resolve() / RUN_CASE_DB_NAME


def _folder_before_move(recorded: Mapping[str, str], wanted: Mapping[str, str], output_dir: Path) -> PurePath | None:
    """The folder that held the ``recorded`` files when they are the ``wanted`` files of ``output_dir``."""
    folders: set[PurePath] = set()
    for key in recorded.keys() & wanted.keys():
        try:
            relative = Path(wanted[key]).relative_to(output_dir).parts
        except ValueError:
            relative = ()
        if not relative:
            if recorded[key] != wanted[key]:
                return None
            continue
        path = recorded_path(recorded[key])
        if path.parts[-len(relative):] != relative:
            return None
        folders.add(path.parents[len(relative) - 1])
    return folders.pop() if len(folders) == 1 else None


def _run_sources(connection: sqlite3.Connection, summary: Mapping[str, object]) -> tuple[list[int], bool]:
    """``(evidence source ids, certain)`` of the imports of this run, by the output files each import recorded.

    Not certain: imports from more than one earlier folder could each be this moved run's.
    """
    outputs = summary.get("outputs")
    wanted = run_output_identity(outputs) if isinstance(outputs, Mapping) else {}
    recorded = _recorded_outputs(connection)
    same = [
        source_id
        for source_id, run_outputs in recorded.items()
        if (shared := run_outputs.keys() & wanted.keys()) and all(run_outputs[key] == wanted[key] for key in shared)
    ]
    output_dir = str(summary.get("output_dir") or "")
    if not output_dir:
        return same, True
    folders = {
        source_id: folder
        for source_id, run_outputs in recorded.items()
        if (folder := _folder_before_move(run_outputs, wanted, Path(output_dir))) is not None
    }
    made_in = summary.get(RECORDED_OUTPUT_DIR_KEY)
    if isinstance(made_in, str) and made_in:
        # WHY: versions before moved folders were recognised imported a renamed folder again, so its own case DB can
        # name the evidence rows of this run at both places.
        same = sorted({*same, *(source_id for source_id, folder in folders.items() if folder == recorded_path(made_in))})
    if same:
        return same, True
    if not folders or not _is_own_database(connection, summary):
        return [], True
    evidence = _source_roots(summary)[0]
    paths = {int(row[0]): str(row[1]) for row in connection.execute("SELECT id, original_path FROM evidence_source")}
    moved = [source_id for source_id in folders if paths.get(source_id) == evidence]
    return moved, len({folders[source_id] for source_id in moved}) <= 1


def outputs_moved(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> bool:
    """Whether the import recorded its output files at other paths than ``outputs``."""
    recorded, now = _recorded_outputs(connection).get(evidence_source_id, {}), run_output_identity(outputs)
    return any(recorded[key] != now[key] for key in recorded.keys() & now.keys())


def _recorded_outputs(connection: sqlite3.Connection) -> dict[int, dict[str, str]]:
    """``{evidence source id: run outputs}`` of every import that recorded both, at the last place recorded."""
    recorded: dict[int, dict[str, str]] = {}
    for (params_json,) in connection.execute(
        "SELECT params_json FROM audit_event WHERE action IN (?, ?) ORDER BY id", (RUN_IMPORTED_ACTION, RUN_OUTPUTS_MOVED_ACTION)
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
    return recorded


def attributed_evidence_source_id(
    connection: sqlite3.Connection, summary: Mapping[str, object], *, case_id: str | None = None
) -> int | None:
    """The ``evidence_source`` id holding ``summary``'s rows (in ``case_id`` when given), or ``None`` when unprovable."""
    matching, certain = _run_sources(connection, summary)
    if case_id is not None:
        matching = [source_id for source_id in matching if _case_of(connection, source_id) == case_id]
    if matching:
        # The same output files imported twice: the latest import reflects them.
        return max(matching) if certain else None
    sources = connection.execute("SELECT id, original_path, staged_path, case_id FROM evidence_source").fetchall()
    if len(sources) != 1:
        return None
    source_id, original_path, staged_path, source_case = sources[0]
    if case_id not in (None, str(source_case)):
        return None
    if int(source_id) in _recorded_outputs(connection) or int(source_id) in stopped_run_imports(connection, str(source_case)):
        return None
    if (str(original_path), str(staged_path)) != _source_roots(summary):
        return None
    return int(source_id)


def existing_run_case(connection: sqlite3.Connection, summary: Mapping[str, object], names: Sequence[str]) -> str | None:
    """The case of the run in its own case DB: the first of ``names`` that exists, else the one holding its rows.

    A case without verdicts and notes gives way to another case of the same run with verdicts, or with notes when
    that one has none of the ``names`` (the folder was renamed since). A DB without the import tables names no other case.
    """
    existing = {str(row[0]) for row in connection.execute("SELECT case_id FROM case_record")}
    found = [name for name in names if name in existing]
    try:
        sources, certain = _run_sources(connection, summary)
        if not found:
            source_id = attributed_evidence_source_id(connection, summary)
            found = [str(_case_of(connection, source_id))] if source_id is not None else []
        if certain:
            found += [case_id for source_id in sorted(sources) if (case_id := _case_of(connection, source_id)) is not None]
    except sqlite3.OperationalError:
        return found[0] if found else None
    if not found or _has_rows(connection, found[0], "review_mark") or _has_rows(connection, found[0], "case_memory_entry"):
        return found[0] if found else None
    for case_id in found:
        if _has_rows(connection, case_id, "review_mark") or (case_id not in names and _has_rows(connection, case_id, "case_memory_entry")):
            return case_id
    return found[0]


def _has_rows(connection: sqlite3.Connection, case_id: str, table: str) -> bool:
    if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone() is None:
        return False
    return connection.execute(f"SELECT 1 FROM {table} WHERE case_id = ? LIMIT 1", (case_id,)).fetchone() is not None


def superseded_rows(connection: sqlite3.Connection, case_id: str) -> dict[str, list[str]]:
    """``{table: earlier imports}`` whose rows a later import of the same evidence into the case holds again.

    A resumed run whose outputs changed (another program version, another output folder) is imported next to its
    earlier import. An import is named ``<evidence source id>``, for ``artifact`` ``<id>:<artifact type>``, and only
    where the later import holds at least as many rows, so that a cut or cancelled run hides nothing.
    """
    paths = {
        int(row[0]): str(row[1])
        for row in connection.execute("SELECT id, original_path FROM evidence_source WHERE case_id = ?", (case_id,))
    }
    groups: dict[tuple[str, str], list[int]] = {}
    whole: set[int] = set()
    for _summary, params in _import_records(connection, case_id):
        source_id, fingerprint = params.get("evidence_source_id"), params.get("input_fingerprint")
        if isinstance(source_id, int) and source_id in paths and fingerprint:
            groups.setdefault((paths[source_id], str(fingerprint)), []).append(source_id)
            if not params.get("unread_outputs"):
                whole.add(source_id)
    found: dict[str, list[str]] = {}
    for sources in groups.values():
        if len(sources) < 2:
            continue
        held = _rows_by_import(connection, case_id, sources)
        for (table, source_id, artifact_type), rows in held.items():
            if any(later > source_id and held.get((table, later, artifact_type), 0) >= rows for later in whole.intersection(sources)):
                found.setdefault(table, []).append(f"{source_id}:{artifact_type}" if table == "artifact" else str(source_id))
    return found


def _rows_by_import(connection: sqlite3.Connection, case_id: str, sources: Sequence[int]) -> dict[tuple[str, int, str], int]:
    """``{(table, evidence source id, artifact type): rows}``; of the documents only those with a text count."""
    held: dict[tuple[str, int, str], int] = {}
    wanted = f"case_id = ? AND evidence_source_id IN ({', '.join('?' for _ in sources)})"
    for table, group, rows in (
        ("file_record", "''", "COUNT(*)"),
        ("event", "''", "COUNT(*)"),
        ("indexed_document", "''", "SUM(body <> '')"),
        ("artifact", "artifact_type", "COUNT(*)"),
    ):
        for source_id, name, count in connection.execute(
            f"SELECT evidence_source_id, {group}, {rows} FROM {table} WHERE {wanted} GROUP BY 1, 2", (case_id, *sources)
        ):
            held[(table, int(source_id), str(name))] = int(count)
    return held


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
