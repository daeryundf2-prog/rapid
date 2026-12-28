"""Which imported acquisition (``evidence_source``) a run summary's rows came from.

One case DB can hold several imports (two acquisitions of one case, or a run
imported again into its own index). Index readers must answer for the run the
caller asked about, so every ``run.imported`` audit event records the
``evidence_source`` id it created and the run output files it read. A summary
is attributed to a source only when the output files they share are the same
paths, compared as the run recorded them and where they are now (its folder
may have been moved since). DBs written before this record can only be
attributed when they hold a single source of the same evidence root.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ..run_summary_file import recorded_outputs
from .output_contents import (
    import_proved_by_run,
    marks_whole_files,
    output_contents,
    same_contents,
)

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


def run_import_attribution(evidence_source_id: int, outputs: Mapping[str, object], contents: Mapping[str, str]) -> dict[str, object]:
    """Audit params that bind an import to the run outputs it read: their paths and marks of what they held."""
    return {"evidence_source_id": evidence_source_id, "run_outputs": run_output_identity(outputs), "output_contents": dict(contents)}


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


def import_receipt(connection: sqlite3.Connection, case_id: str, evidence_source_id: int) -> tuple[Mapping[str, object], str] | None:
    """What the import with this evidence source recorded about itself, and when."""
    for params_json, timestamp in connection.execute(
        "SELECT params_json, timestamp FROM audit_event WHERE case_id = ? AND action = ? ORDER BY id DESC", (case_id, RUN_IMPORTED_ACTION)
    ):
        params = json.loads(params_json or "{}")
        if isinstance(params, Mapping) and params.get("evidence_source_id") == evidence_source_id:
            return params, str(timestamp)
    return None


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
    """Whether the case holds a whole import of the rows the run's outputs hold now.

    WHY: provenance: an import without content marks does not say which rows it read, so it is not taken for this one."""
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        return False
    known = recorded_output_contents(connection)
    earlier = [known[source_id] for source_id in earlier_imports(connection, case_id, summary, api_run_id=api_run_id) if source_id in known]
    present = output_contents(outputs) if earlier else {}
    return any(same_contents(contents, present) for contents in earlier)


def earlier_imports(
    connection: sqlite3.Connection, case_id: str, summary: Mapping[str, object], *, api_run_id: str | None = None
) -> list[int]:
    """The evidence source ids of the case's imports of this run's folder, whatever its files held then; the latest last."""
    records = _import_records(connection, case_id)
    if not records:
        return []
    found = [source_id for source_id in _run_sources(connection, summary) if _case_of(connection, source_id) == case_id]
    if found:
        return sorted(found)
    single = attributed_evidence_source_id(connection, summary, case_id=case_id)
    if single is not None:
        return [single]
    outputs = summary.get("outputs")
    summary_paths = {str(place["summary"]) for place in (recorded_outputs(summary), outputs) if isinstance(place, Mapping) and place.get("summary")}
    # WHY: an import record without output paths cannot name the evidence of a moved run folder; its own case DB still holds it.
    own = _is_own_database(connection, summary)
    named = [
        params.get("evidence_source_id")
        for path, params in records
        if path in summary_paths
        or (api_run_id and params.get("api_run_id") == api_run_id)
        or (own and not isinstance(params.get("run_outputs"), Mapping))
    ]
    if named and not all(isinstance(source_id, int) for source_id in named):
        named = [row[0] for row in connection.execute("SELECT MAX(id) FROM evidence_source WHERE case_id = ?", (case_id,)) if row[0] is not None]
    return sorted(int(source_id) for source_id in named)  # type: ignore[arg-type]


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


def run_files(summary: Mapping[str, object]) -> tuple[dict[str, str], ...]:
    """The run's output files at the paths the run recorded, and at the ones they have now (its folder may have moved)."""
    outputs = summary.get("outputs")
    return run_output_identity(recorded_outputs(summary)), run_output_identity(outputs if isinstance(outputs, Mapping) else {})


def names_run_files(read: Mapping[str, object], files: Sequence[Mapping[str, str]]) -> bool | None:
    """Whether an import that read ``read`` read the run's ``files`` (:func:`run_files`); ``None`` when they share no output."""
    shared = read.keys() & files[0].keys()
    return any(all(str(read[name]) == place[name] for name in shared) for place in files) if shared else None


def _run_sources(connection: sqlite3.Connection, summary: Mapping[str, object]) -> list[int]:
    """The evidence source ids of the imports of this run, by the output files each import recorded."""
    files = run_files(summary)
    return [source_id for source_id, read in recorded_run_outputs(connection).items() if names_run_files(read, files)]


def outputs_moved(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> bool:
    """Whether the import recorded its output files at other paths than ``outputs``."""
    recorded, now = recorded_run_outputs(connection).get(evidence_source_id, {}), run_output_identity(outputs)
    return any(recorded[key] != now[key] for key in recorded.keys() & now.keys())


def recorded_run_outputs(connection: sqlite3.Connection) -> dict[int, dict[str, str]]:
    """``{evidence source id: run outputs}`` of every import that recorded both, at the last place recorded."""
    return _recorded_of_imports(connection, "run_outputs")


def recorded_output_contents(connection: sqlite3.Connection) -> dict[int, dict[str, str]]:
    """``{evidence source id: content marks}`` (:func:`~.output_contents.output_contents`) of every import that recorded them.

    WHY: provenance: a mark over parts of a large file fits a file with other rows too. Such an import counts as one
    without marks, whose rows the audit of its run proves."""
    return {source_id: marks for source_id, marks in _recorded_of_imports(connection, "output_contents").items() if marks_whole_files(marks)}


def imports_of_outputs(connection: sqlite3.Connection) -> dict[tuple[str, str], list[int]]:
    """``{(output name, content mark): the imports that read an output with this content}``, the latest last."""
    found: dict[tuple[str, str], list[int]] = {}
    for source_id, marks in _recorded_values(connection, "output_contents"):
        for name, mark in marks.items():
            sources = found.setdefault((name, mark), [])
            if source_id not in sources:
                sources.append(source_id)
    return found


class PresentImport(NamedTuple):
    """The import of a case whose rows are those of the output files now, else its latest one."""

    source_id: int | None
    confirmed: bool
    replaced: frozenset[str] = frozenset()
    """The outputs that hold something else than the import read, or may: it did not record what it read."""


def import_of_present_outputs(
    connection: sqlite3.Connection, case_id: str, outputs: Mapping[str, object], output_dir: Path | None = None
) -> PresentImport:
    sources = [int(row[0]) for row in connection.execute("SELECT id FROM evidence_source WHERE case_id = ? ORDER BY id DESC", (case_id,))]
    if not sources:
        return PresentImport(None, False)
    known, present = recorded_output_contents(connection), output_contents(outputs)
    held = next((source_id for source_id in sources if source_id in known and same_contents(known[source_id], present)), None)
    if held is not None:
        return PresentImport(held, True)
    latest = known.get(sources[0])
    if latest is None and _proved(connection, case_id, sources[0], outputs, present, output_dir):
        return PresentImport(sources[0], True)
    return PresentImport(sources[0], False, frozenset(name for name, mark in present.items() if latest is None or latest.get(name) != mark))


def _proved(
    connection: sqlite3.Connection, case_id: str, source_id: int, outputs: Mapping[str, object], present: Mapping[str, str], output_dir: Path | None
) -> bool:
    receipt = import_receipt(connection, case_id, source_id) if output_dir is not None else None
    return receipt is not None and import_proved_by_run(output_dir, outputs, present, case_id, *receipt)  # type: ignore[arg-type]


def _recorded_of_imports(connection: sqlite3.Connection, name: str) -> dict[int, dict[str, str]]:
    return dict(_recorded_values(connection, name))


def _recorded_values(connection: sqlite3.Connection, name: str) -> Iterator[tuple[int, dict[str, str]]]:
    """``(evidence source id, what an import event recorded under name)``, in the order it was recorded."""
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
        noted = params.get(name)
        if isinstance(source_id, int) and isinstance(noted, Mapping):
            yield source_id, {str(key): str(value) for key, value in noted.items()}


def searchable_source_id(connection: sqlite3.Connection, summary: Mapping[str, object]) -> int | None:
    """:func:`attributed_evidence_source_id`, unless its import read other rows than the output files hold now, or may have."""
    source_id = attributed_evidence_source_id(connection, summary)
    outputs = summary.get("outputs")
    if source_id is None or not isinstance(outputs, Mapping):
        return source_id
    contents, present = recorded_output_contents(connection).get(source_id), output_contents(outputs)
    if contents is not None:
        return source_id if same_contents(contents, present) else None
    case_id = _case_of(connection, source_id)
    folder = Path(str(summary.get("output_dir") or "")) if summary.get("output_dir") else None
    return source_id if case_id is not None and _proved(connection, case_id, source_id, outputs, present, folder) else None


def attributed_evidence_source_id(
    connection: sqlite3.Connection, summary: Mapping[str, object], *, case_id: str | None = None
) -> int | None:
    """The ``evidence_source`` id of the last import of ``summary``'s output files (in ``case_id`` when given), or ``None``
    when unprovable. The files may hold other rows since."""
    matching = _run_sources(connection, summary)
    if case_id is not None:
        matching = [source_id for source_id in matching if _case_of(connection, source_id) == case_id]
    if matching:
        # The same output files imported twice: the latest import reflects them.
        return max(matching)
    sources = connection.execute("SELECT id, original_path, staged_path, case_id FROM evidence_source").fetchall()
    if len(sources) != 1:
        return None
    source_id, original_path, staged_path, source_case = sources[0]
    if case_id not in (None, str(source_case)):
        return None
    if int(source_id) in recorded_run_outputs(connection) or int(source_id) in stopped_run_imports(connection, str(source_case)):
        return None
    if (str(original_path), str(staged_path)) != _source_roots(summary):
        return None
    return int(source_id)


def unread_import_warning(connection: sqlite3.Connection, case_id: str, source_id: int | None = None) -> str:
    """That an import (``source_id``, else any of the case) could not read some run outputs (empty: it read all)."""
    names: set[str] = set()
    for _summary, params in _import_records(connection, case_id):
        changed = params.get("changed_evidence")
        if changed and source_id in (None, params.get("evidence_source_id")):
            names.add(f"스캔 후 원본 변경 {len(changed)}건 (현재 해시·본문 결합 보류)")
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
