"""Carrying case memory notes to a re-analysed run."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from ..case_db import CaseDatabase, CaseDatabaseError
from ..case_db.case_memory import (
    UNRESOLVED_TARGET,
    MemoryDraft,
    MemorySource,
    list_entries,
    memory_tables_present,
    relink_event,
    write_entries,
)
from ..case_db.review_conflict import mark_version
from ..case_db.run_locator import RunLocatorIndex
from ..run.persist import CASE_DB_FILE_NAME, run_case_id
from .original_run import _memory_case_ids, _open_read_only, _relink_source
from .rows import _Rows


def _carry_case_memory(
    original: _Rows,
    replay: _Rows,
    original_outputs: Mapping[str, object],
    replay_outputs: Mapping[str, object],
    replay_output: Path,
) -> list[dict[str, object]]:
    """Active case-memory notes into the replay's case DB, their cited rows re-linked by content.

    A note keeps its author, kind, text and claim level; the created event names the note it was
    carried from. A cited row found at another locator is re-linked there, one not found stays
    cited as ``unresolved`` (its original locator and digest kept); either way the carried note
    gets a ``source-relinked`` event listing each such row. Closed notes are not carried."""
    database_path = original.output_dir / CASE_DB_FILE_NAME
    if not database_path.is_file():
        return []
    try:
        source = _open_read_only(database_path)
    except sqlite3.Error as exc:
        return [{"citation_id": "", "carried": False, "reason": f"case-memory-unreadable: {exc}"}]
    source.row_factory = sqlite3.Row
    entries: list[dict[str, object]] = []
    found = None
    try:
        if not memory_tables_present(source):
            return []
        owners, uncertain = _memory_case_ids(source, original, original_outputs)
        by_case = {}
        for case_id in sorted(owners | uncertain):
            notes = list_entries(source, case_id, states=("active",))
            if notes:
                by_case[case_id] = notes
        if not by_case:
            return []
        if len(by_case) > 1 or uncertain.intersection(by_case):
            return [
                {"case_id": case_id, "citation_id": note["citation_id"], "carried": False, "reason": "source-case-ambiguous"}
                for case_id, notes in by_case.items() for note in notes
            ]
        # WHY: oldest first, so the replay numbers the carried notes in their original order and their citation provenance stays readable.
        found = next(iter(by_case.values()))
        found.reverse()
        replay_db = replay_output / CASE_DB_FILE_NAME
        if not replay_db.is_file():
            return [{"citation_id": note["citation_id"], "carried": False, "reason": "replay-case-db-missing"} for note in found]
        replay_case = run_case_id(replay_output)
        translated = {name: str(original.local(str(raw))) for name, raw in original_outputs.items() if raw}
        target_db = CaseDatabase(replay_db)
        with target_db.write_transaction() as connection:
            replay_index = RunLocatorIndex(connection, replay_case, replay_outputs, output_dir=replay_output, compares_rows=True)
            for note in found:
                entry: dict[str, object] = {"citation_id": note["citation_id"], "carried": False}
                entries.append(entry)
                sources: list[MemorySource] = []
                relinked: list[dict[str, object]] = []
                for cited in note["sources"]:  # type: ignore[union-attr]
                    carried, how = _relink_source(original, replay, translated, replay_outputs, replay_index, cited)
                    if carried is None:
                        carried = MemorySource(
                            collection=str(cited["collection"]), kind=str(cited["kind"]), locator=str(cited["locator"]),
                            target_type=UNRESOLVED_TARGET, target_id="", row_sha256=str(cited["row_sha256"]),
                            event_type=str(cited["event_type"]), row_time=str(cited["row_time"]),
                        )
                        relinked.append({"ordinal": cited["ordinal"], "from": cited["locator"], "status": "unresolved", "reason": how})
                    elif carried.locator != cited["locator"]:
                        relinked.append({"ordinal": cited["ordinal"], "from": cited["locator"], "to": carried.locator, "status": "relinked"})
                    sources.append(replace(carried, original_verdict=(str(cited["verdict_status"]), int(cited["verdict_version"]))))
                draft = MemoryDraft(
                    kind=str(note["kind"]), text=str(note["text"]), claim_level=str(note["claim_level"]), sources=sources,
                    valid_from=str(note["valid_from"]), valid_to=str(note["valid_to"]),
                )
                origin = {
                    "carried_from": {
                        "citation_id": note["citation_id"], "created_at": note["created_at"], "database": str(database_path),
                        "replay_verdict_versions": [mark_version(connection, replay_case, s.target_type, s.target_id) for s in sources],
                    },
                }
                connection.execute("SAVEPOINT carry_case_memory")
                try:
                    written = write_entries(
                        connection, replay_case, [draft], author=str(note["author"]),
                        session_ref=str(note["session_ref"]), payloads=[origin],
                    )[0]
                    if relinked:
                        relink_event(connection, replay_case, str(written["citation_id"]), actor="carryover", relinked=relinked)
                except CaseDatabaseError as exc:
                    connection.execute("ROLLBACK TO SAVEPOINT carry_case_memory")
                    connection.execute("RELEASE SAVEPOINT carry_case_memory")
                    entry["reason"] = f"replay-memory-failed: {exc}"
                    continue
                connection.execute("RELEASE SAVEPOINT carry_case_memory")
                entry.update(carried=True, replay_citation_id=written["citation_id"], relinked=relinked)
    except (sqlite3.Error, CaseDatabaseError) as exc:
        # WHY: the replay's SQLite transaction rolled back, so no note was carried; each one is
        # reported so the replay exit status cannot hide withheld case-memory evidence notes.
        if found is None:
            return [{"citation_id": "", "carried": False, "reason": f"case-memory-unreadable: {exc}"}]
        return [{"citation_id": note["citation_id"], "carried": False, "reason": f"replay-memory-failed: {exc}"} for note in found]
    finally:
        source.close()
    return entries
