"""Verdicts, notes and report items made on rows of an earlier import of a run, which the present results do not hold.

A decision goes along to new results only when both imports read the same evidence, that is, when the state of the evidence
files (:mod:`..evidence_state`) is equal. Everything else stays on the earlier import. It is listed with
the reason, takes no part in a report, and an examiner who looked at the present row confirms it or sets it aside.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import NamedTuple

from ..analysis_state import STATE_FILE_NAME, read_analysis_state
from ..evidence_state import EvidenceState
from ..filetime import parse_iso_utc
from .base import now_iso
from .constants import ANALYSIS_ROW_TARGET
from .output_contents import row_files
from .review_conflict import ACTIVE_MARK_SQL
from .row_links import (
    ROW_TABLES,
    RowLinks,
    follow_rows,
    link_marked_rows,
)
from .run_attribution import (
    RUN_CASE_DB_NAME,
    import_receipt,
    names_run_files,
    recorded_run_outputs,
)
from .schema import has_table

ANSWER_TABLE = "earlier_decision_answer"
CONFIRMED, SET_ASIDE = "confirmed", "set-aside"
EVIDENCE_CHANGED = "이 판정을 한 뒤에 증거가 바뀌었습니다. 파일의 구성, 내용, 크기, 시각, 변경 기록 가운데 달라진 것이 있습니다"
METHOD_CHANGED = "증거 상태를 비교하는 방식이 달라 이전 판정 때와 같은 증거인지 확인할 수 없습니다"
UNFINISHED = "끝나지 않은 처리의 결과라 어떤 증거에서 나왔는지 확인할 수 없습니다"
COPY_NOT_HASHED = "다른 위치의 증거를 다시 처리했는데 모든 파일의 해시를 계산하지 않아 같은 증거인지 확인할 수 없습니다"
ANALYSED_BEFORE = "증거에 변경 기록이 생겼고 이 분석은 그 뒤의 처리보다 먼저 했습니다. 지금 증거와 같은 것을 분석했는지 확인할 수 없습니다"
NO_SINGLE_ROW = "증거는 같지만 지금 결과에 같은 행이 없거나 하나로 정해지지 않습니다"


def run_evidence(summary: Mapping[str, object], present_outputs_id: str) -> EvidenceState:
    """What a run read, from its summary; ``present_outputs_id`` names the outputs that are in the folder now."""
    stored = summary.get("evidence_state")
    if isinstance(stored, Mapping) and stored.get("outputs_id", present_outputs_id) != present_outputs_id:
        # WHY: evidence: a stopped run leaves the summary of the run before it beside outputs read from other evidence.
        return EvidenceState("", UNFINISHED)
    return EvidenceState.recorded(stored)


def why_not_same(before: EvidenceState, now: EvidenceState) -> str:
    """Why two imports are not proven to hold the same evidence (Korean); empty when they are."""
    for state in (now, before):
        if not state.digest:
            return state.reason
    if before.digest == now.digest:
        return ""
    if before.files_method == now.files_method:
        return EVIDENCE_CHANGED
    if before.files_method or not now.legacy_digest:
        return METHOD_CHANGED
    return "" if before.digest == now.legacy_digest else EVIDENCE_CHANGED


def why_not_same_runs(before: Mapping[str, object], now: Mapping[str, object], present_outputs_id: str) -> str:
    """:func:`why_not_same` for the summaries of two runs in different folders; ``present_outputs_id`` names the outputs of the first.

    WHY: provenance: a replay often reads a copy of the evidence. Name, size, time and SHA-256 of every file prove a copy the same."""
    earlier = run_evidence(before, present_outputs_id)
    if earlier.reason == UNFINISHED:
        return UNFINISHED
    contents = [state.get("content") for run in (before, now) if isinstance(state := run.get("evidence_state"), Mapping)]
    if len(contents) == 2 and contents[0] and contents[0] == contents[1]:
        return ""
    current = EvidenceState.recorded(now.get("evidence_state"))
    places = [source.get("source_path") if isinstance(source := run.get("source"), Mapping) else None for run in (before, now)]
    if earlier.digest and current.digest and places[0] != places[1] and not all(contents):
        return "" if earlier.digest == current.digest else COPY_NOT_HASHED
    return why_not_same(earlier, current)


def import_evidence(connection: sqlite3.Connection, case_id: str, source_id: int) -> EvidenceState:
    receipt = import_receipt(connection, case_id, source_id)
    return EvidenceState.recorded(receipt[0].get("evidence_state") if receipt is not None else None)


def with_legacy_digest(
    connection: sqlite3.Connection, case_id: str, evidence: EvidenceState, compute: Callable[[], str], *, bookmarks: bool
) -> EvidenceState:
    """``evidence`` with its ``legacy_digest`` when the case holds decisions and an import that can be compared by nothing else.

    WHY: performance: ``compute`` reads the whole evidence, so the digest recorded for the same evidence is used again."""
    earlier = [
        import_evidence(connection, case_id, int(row[0]))
        for row in connection.execute("SELECT id FROM evidence_source WHERE case_id = ? AND adapter_name = 'run-output-import' ORDER BY id", (case_id,))
    ]
    decided = bookmarks or any(
        has_table(connection, table) and connection.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in ("review_mark", "case_memory_source")
    )
    if not decided or not evidence.digest or not any(state.digest and not state.files_method for state in earlier):
        return evidence
    known = next((state.legacy_digest for state in earlier if state.legacy_digest and state.digest == evidence.digest and state.files_method == evidence.files_method), "")
    return evidence._replace(legacy_digest=known or compute())


def replaced_imports(connection: sqlite3.Connection, case_id: str, present: int | None = None) -> dict[int, int]:
    """``{import: the import of the same run folder that stands for the present results}`` of every other import of the case.

    That is the latest one, unless ``present`` names the import that read the outputs in the folder."""
    imports = [
        int(row[0])
        for row in connection.execute(
            "SELECT id FROM evidence_source WHERE case_id = ? AND adapter_name = 'run-output-import' "
            "AND source_type NOT IN ('vsc-compare', 'worker-jsonl') ORDER BY id",
            (case_id,),
        )
    ]
    if len(imports) < 2:
        return {}
    own = _own_imports(connection, case_id, imports)
    last = present if present in own else own[-1] if own else 0
    replaced = {source: last for source in own if source != last}
    outputs = recorded_run_outputs(connection)
    others = [source for source in imports if source not in own]
    for index, source in enumerate(others):
        later = [other for other in others[index + 1 :] if names_run_files(outputs.get(source, {}), (outputs.get(other, {}),))]
        if later:
            replaced[source] = later[-1]
    return replaced


def _own_imports(connection: sqlite3.Connection, case_id: str, imports: Iterable[int]) -> list[int]:
    """The imports of the run that this case DB belongs to, wherever the DB is now."""
    receipts = {source: receipt[0] for source in imports if (receipt := import_receipt(connection, case_id, source)) is not None}
    # WHY: provenance: versions before 2026-12-27 did not record it; beside the files of a run, their imports are of that run.
    # A later import names them, for a database that is copied without these files.
    unknown = _run_folder(connection) is not None
    named = {source for receipt in receipts.values() if receipt.get("own_folder") is True for source in receipt.get("own_imports") or []}  # type: ignore[attr-defined]
    return [source for source in imports if source in named or receipts.get(source, {}).get("own_folder", unknown) is True]


def own_folder_record(connection: sqlite3.Connection, case_id: str, database: Path, outputs: Mapping[str, object], source_id: int) -> dict[str, object]:
    """What an import records about the run that ``database`` belongs to."""
    if not is_run_folder_database(database, outputs):
        return {"own_folder": False}
    earlier = [int(row[0]) for row in connection.execute("SELECT id FROM evidence_source WHERE case_id = ? AND id < ? ORDER BY id", (case_id, source_id))]
    return {"own_folder": True, "own_imports": _own_imports(connection, case_id, earlier)}


def is_run_folder_database(database: Path, outputs: Mapping[str, object]) -> bool:
    """Whether ``database`` is the case DB in the output folder that holds ``outputs``."""
    folder = database.expanduser().resolve().parent
    return database.name == RUN_CASE_DB_NAME and any(path.resolve().is_relative_to(folder) for paths in row_files(outputs).values() for path in paths)


def _run_folder(connection: sqlite3.Connection) -> Path | None:
    """The output folder of the run whose own case DB is open."""
    database = next((Path(str(row[2])) for row in connection.execute("PRAGMA database_list") if row[1] == "main" and row[2]), None)
    if database is None or database.name != RUN_CASE_DB_NAME:
        return None
    # WHY: provenance: a DB of several runs can have this name too, but no records of a run lie beside it.
    return database.parent if any(database.parent.glob("rapidtriage-run-*.json")) else None


def _analysis_imports(connection: sqlite3.Connection, case_id: str, replaced: Mapping[int, int], targets: Iterable[str]) -> dict[str, tuple[int, int]]:
    """``{row of an analysis: (import it was made on, present import)}`` where both are not proven to have read the same evidence.

    WHY: evidence: no run makes an analysis again, so its rows stay those of the evidence at the time it was started."""
    folder = _run_folder(connection)
    if folder is None:
        return {}
    receipts = {source: import_receipt(connection, case_id, source) for source in {*replaced, *replaced.values()}}
    times = sorted((receipt[1], source) for source, receipt in receipts.items() if receipt is not None)
    made: dict[str, tuple[int, int] | None] = {}
    for target in targets:
        analysis = target.partition("/")[0]
        if analysis in made:
            continue
        state = read_analysis_state(folder / "analyses" / analysis / STATE_FILE_NAME) or {}
        started = parse_iso_utc(state.get("started_at") or state.get("created_at"))
        source = next((source for time, source in reversed(times) if started is not None and (at := parse_iso_utc(time)) is not None and at <= started), times[0][1] if times else 0)
        now = replaced.get(source)
        same = now is None or not why_not_same(import_evidence(connection, case_id, source), import_evidence(connection, case_id, now))
        made[analysis] = None if same or now is None else (source, now)
    return {target: left for target in targets if (left := made[target.partition("/")[0]]) is not None}


class EarlierDecision(NamedTuple):
    target_type: str
    target_id: str
    source_id: int
    present_import: int
    reason: str
    row_id: str
    """The row it stands on: its own, or the one of later results that the examiner confirmed it for."""
    notes_only: bool
    """Only the notes on the row are meant: there is no verdict, or the confirmed one stands on ``row_id`` by itself."""


def earlier_targets(connection: sqlite3.Connection, case_id: str, present: int | None = None) -> dict[tuple[str, str], tuple[int, int]]:
    """``{(target_type, target_id): (its import, the present import)}`` of the decisions that did not come along to the present
    results, answered ones too."""
    replaced = replaced_imports(connection, case_id, present)
    if not replaced:
        return {}
    named = f"SELECT target_type, target_id FROM review_mark WHERE case_id = :case AND {ACTIVE_MARK_SQL}"
    if has_table(connection, "case_memory_source"):
        named += (
            " UNION SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id "
            "WHERE e.case_id = :case AND e.state IN ('active', 'done')"
        )
    links, found = RowLinks(connection), {}
    targets = connection.execute(named, {"case": case_id}).fetchall()
    analysed = [str(row[1]) for row in targets if row[0] == ANALYSIS_ROW_TARGET]
    if analysed:
        found = {(ANALYSIS_ROW_TARGET, target): left for target, left in _analysis_imports(connection, case_id, replaced, analysed).items()}
    for target_type, target_id in targets:
        if target_type in ROW_TABLES and str(target_id).isdigit() and (left := _left_behind(connection, links, replaced, str(target_type), str(target_id))):
            found[str(target_type), str(target_id)] = left
    return found


def _left_behind(
    connection: sqlite3.Connection, links: RowLinks, replaced: Mapping[int, int], target_type: str, row_id: str
) -> tuple[int, int] | None:
    """``(import of the row, present import)`` when the present results do not hold the row, by itself or by its link."""
    # WHY: provenance: a linked decision has its own row and one in a later import; the results of either can be in the folder.
    rows = [connection.execute(f"SELECT evidence_source_id FROM {target_type} WHERE id = ?", (one,)).fetchone() for one in (links.current(target_type, row_id), row_id)]
    sources = [int(row[0]) for row in rows if row is not None and row[0] is not None]
    if sources and sources[0] in replaced and replaced[sources[0]] not in sources:
        return sources[0], replaced[sources[0]]
    return None


def carry_marks(connection: sqlite3.Connection, case_id: str, current: int) -> dict[str, object]:
    """Let the decisions on every earlier import that read the same evidence as ``current`` name its rows.

    WHY: evidence: results of a stopped run can lie between two imports of the same evidence, so each import is compared by itself.

    Returns ``{"linked": n, "not_linked": [{target_type, target_id, reason}]}``; the second part is the whole list."""
    now, answered = import_evidence(connection, case_id, current), _answered(connection, case_id)
    # WHY: evidence: a note stays on its old row when the examiner confirms it, so the confirmed row has to be followed for it.
    confirmed = [(target[0], row_id) for target, row_id in confirmed_rows(connection, case_id).items()]
    sources = {item[0] for item in earlier_targets(connection, case_id, current).values()}
    links = RowLinks(connection)
    rows = {(table, one) for table, row_id in confirmed for one in (row_id, links.current(table, row_id))}
    sources |= {row[0] for table, row_id in rows for row in connection.execute(f"SELECT evidence_source_id FROM {table} WHERE id = ?", (row_id,))} - {current}
    linked: set[tuple[str, str]] = set()
    for source in sorted(sources):
        if not why_not_same(import_evidence(connection, case_id, source), now):
            linked |= link_marked_rows(connection, case_id, source, current, linked_at=now_iso(), leave=answered, also=confirmed)
    left = [{"target_type": item.target_type, "target_id": item.target_id, "reason": item.reason} for item in earlier_decisions(connection, case_id)]
    links = RowLinks(connection)
    # WHY: evidence: a row takes one mark, so a later link can push an earlier one off; that mark is in the list.
    return {"linked": sum(_import_of(connection, table, links.current(table, one)) == current for table, one in linked), "not_linked": left}


def _import_of(connection: sqlite3.Connection, table: str, row_id: str) -> int:
    return int(connection.execute(f"SELECT evidence_source_id FROM {table} WHERE id = ?", (row_id,)).fetchone()[0])


def earlier_decisions(connection: sqlite3.Connection, case_id: str, present: int | None = None) -> list[EarlierDecision]:
    """The decisions the examiner has to look at again, each with the reason."""
    targets = earlier_targets(connection, case_id, present)
    if not targets:
        return []
    answered, links, replaced = _answered(connection, case_id), RowLinks(connection), replaced_imports(connection, case_id, present)
    marked, noted = (
        {(str(row[0]), str(row[1])) for row in connection.execute(sql, (case_id,))} if sql else set()
        for sql in (
            f"SELECT target_type, target_id FROM review_mark WHERE case_id = ? AND {ACTIVE_MARK_SQL}",
            "SELECT s.target_type, s.target_id FROM case_memory_source s JOIN case_memory_entry e ON e.id = s.entry_id "
            "WHERE e.case_id = ? AND e.state IN ('active', 'done')" if has_table(connection, "case_memory_source") else "",
        )
    )
    evidence: dict[int, EvidenceState] = {}
    found = []
    for target, (source, now) in targets.items():
        answer, row_id = answered.get(target, ("", target[1]))
        if answer:
            # WHY: evidence: an answer is about the results it was given on. Later results of other evidence ask again for the notes;
            # a confirmed verdict was written to the row itself and is asked for there.
            left = _left_behind(connection, links, replaced, target[0], row_id) if answer == CONFIRMED and target in noted else None
            if left is None:
                continue
            source, now = left
        for one in (source, now):
            if one not in evidence:
                evidence[one] = import_evidence(connection, case_id, one)
        reason = why_not_same(evidence[source], evidence[now]) or NO_SINGLE_ROW
        if target[0] == ANALYSIS_ROW_TARGET and reason == EVIDENCE_CHANGED:
            reason = ANALYSED_BEFORE
        found.append(EarlierDecision(*target, source, now, reason, row_id, bool(answer) or target not in marked))
    return found


def rows_to_confirm(connection: sqlite3.Connection, decisions: Iterable[EarlierDecision]) -> dict[tuple[str, str], str]:
    """``{(target_type, target_id): id of the row at the same place of the present results}``, where there is one.

    WHY: evidence: only a proposal for the examiner to look at; the content of the file can be another one."""
    links = RowLinks(connection)
    groups: dict[tuple[str, int, int], dict[int, list[tuple[str, str]]]] = {}
    for item in decisions:
        if item.target_type not in ROW_TABLES:
            continue
        row_id = int(links.current(item.target_type, item.row_id))
        groups.setdefault((item.target_type, item.source_id, item.present_import), {}).setdefault(row_id, []).append((item.target_type, item.target_id))
    found: dict[tuple[str, str], str] = {}
    for (table, source, present), rows in groups.items():
        for row_id, new_id in follow_rows(connection, table, rows, source, present, proposing=True).items():
            found.update(dict.fromkeys(rows[row_id], str(new_id)))
    return found


def confirmed_rows(connection: sqlite3.Connection, case_id: str) -> dict[tuple[str, str], str]:
    """The row that the examiner confirmed each earlier target for."""
    return {target: row_id for target, (answer, row_id) in _answered(connection, case_id).items() if answer == CONFIRMED}


def _answered(connection: sqlite3.Connection, case_id: str) -> dict[tuple[str, str], tuple[str, str]]:
    """``{(target_type, target_id): (answer, id of the confirmed row)}``."""
    if not has_table(connection, ANSWER_TABLE):
        return {}
    rows = connection.execute(f"SELECT target_type, target_id, answer, row_id FROM {ANSWER_TABLE} WHERE case_id = ?", (case_id,))
    return {(str(row[0]), str(row[1])): (str(row[2]), str(row[3])) for row in rows}


def original_decisions(connection: sqlite3.Connection, case_id: str, present: int | None) -> dict[tuple[str, str], EarlierDecision | str]:
    """For a replay: the decisions that are on no present row of this run, each with what waits or with the answer it got."""
    targets = earlier_targets(connection, case_id, present)
    if not targets:
        return {}
    answered = _answered(connection, case_id)
    waiting = {(item.target_type, item.target_id): item for item in earlier_decisions(connection, case_id, present)}
    return {target: waiting.get(target) or answered[target][0] for target in targets}


ANSWER_TABLE_SQL = (
    f"CREATE TABLE IF NOT EXISTS {ANSWER_TABLE} (case_id TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL, "
    "answer TEXT NOT NULL, row_id TEXT NOT NULL, actor TEXT NOT NULL, answered_at TEXT NOT NULL, PRIMARY KEY (case_id, target_type, target_id))"
)


def not_attached(connection: sqlite3.Connection, case_id: str, present: int | None = None) -> set[tuple[str, str]]:
    """The rows of earlier results whose notes no report cites: those that wait and those that the examiner set aside."""
    targets = set(earlier_targets(connection, case_id, present))
    if not targets:
        return targets
    waiting = {(item.target_type, item.target_id) for item in earlier_decisions(connection, case_id, present)}
    return waiting | {target for target, (answer, _row_id) in _answered(connection, case_id).items() if target in targets and answer == SET_ASIDE}


def record_answer(connection: sqlite3.Connection, case_id: str, target: tuple[str, str], answer: str, *, row_id: str, actor: str) -> None:
    """The examiner's answer to one listed decision; the decision itself stays as it was made."""
    connection.execute(ANSWER_TABLE_SQL)
    connection.execute(
        f"INSERT OR REPLACE INTO {ANSWER_TABLE} (case_id, target_type, target_id, answer, row_id, actor, answered_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (case_id, *target, answer, row_id, actor, now_iso())
    )
