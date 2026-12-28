"""The review and metadata conditions of a case search, applied to rows before the result limit cuts them."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field

from ...search_sources import (
    CASE_SEARCH_SOURCES,
    SearchSourceError,
    checked_search_sources,
)
from ..base import CaseDatabaseError
from ..constants import CASE_DB_SEARCH_SCAN_ROW_LIMIT
from ..earlier_decisions import earlier_decisions, earlier_targets
from ..helpers import metadata_matches, parse_metadata_filters
from ..review import normalize_review_status, normalize_verification_status
from ..row_links import RowLinks
from ..run_attribution import replaced_stopped_imports
from ..superseded import SUPERSEDED_TABLE, has_superseded_rows, superseded_row_count

_UNMARKED = {"status": "unreviewed", "verification_status": "unverified"}


@dataclass
class CaseRowFilter:
    """``where`` narrows a table in SQL (verdicts, imports a whole one replaced); ``accepts`` checks a match's metadata.

    ``superseded_count`` rows of earlier imports are left out because a later import holds the same row again;
    ``kept_ids`` are such rows that a verdict names, which are shown.
    """

    metadata: Mapping[str, str] = field(default_factory=dict)
    only_ids: dict[str, str] | None = None
    except_ids: dict[str, str] = field(default_factory=dict)
    replaced_sources: str = ""
    superseded_count: int = 0
    kept_ids: dict[str, str] = field(default_factory=dict)
    row_limit: int = CASE_DB_SEARCH_SCAN_ROW_LIMIT
    cut_sources: set[str] = field(default_factory=set)
    earlier_count: int = 0
    """Verdicts with the wanted status on earlier results that wait for the examiner; their rows are not found by the status."""

    def where(self, table: str) -> tuple[str, list[object]]:
        """``(" AND …", parameters)`` for a query over ``table``."""
        clauses: list[str] = []
        params: list[object] = []
        if self.only_ids is not None:
            clauses.append(f"{table}.id IN (SELECT value FROM json_each(?))")
            params.append(self.only_ids.get(table, "[]"))
        if table in self.except_ids:
            clauses.append(f"{table}.id NOT IN (SELECT value FROM json_each(?))")
            params.append(self.except_ids[table])
        if self.replaced_sources:
            clauses.append(f"COALESCE({table}.evidence_source_id, -1) NOT IN (SELECT value FROM json_each(?))")
            params.append(self.replaced_sources)
        if self.superseded_count:
            clauses.append(
                f"({table}.id NOT IN (SELECT row_id FROM {SUPERSEDED_TABLE} WHERE target_type = ?) "
                f"OR {table}.id IN (SELECT value FROM json_each(?)))"
            )
            params += [table, self.kept_ids.get(table, "[]")]
        return "".join(f" AND {clause}" for clause in clauses), params

    def accepts(self, match: Mapping[str, object]) -> bool:
        return not self.metadata or metadata_matches(match.get("metadata"), self.metadata)

    def within_budget(self, source: str, examined: int) -> bool:
        """Whether one more row of ``source`` may be read; ``cut_sources`` names the ones that were not read to the end."""
        if not self.metadata or examined < self.row_limit:
            return True
        self.cut_sources.add(source)
        return False


NO_ROW_FILTER = CaseRowFilter()


def checked_search_conditions(
    sources: Iterable[str] | None,
    metadata_filters: Iterable[str] | None,
    review_status: str | None,
    verification_status: str | None,
    *,
    allowed_sources: Collection[str] = CASE_SEARCH_SOURCES,
) -> tuple[set[str], dict[str, str], str | None, str | None]:
    """The checked conditions of a case search; one that names nothing known is refused, never dropped."""
    try:
        source_filter = checked_search_sources(sources, allowed_sources)
    except SearchSourceError as exc:
        raise CaseDatabaseError(str(exc)) from exc
    metadata = parse_metadata_filters(metadata_filters or [])
    if metadata_filters and not metadata:
        raise CaseDatabaseError("metadata filter must be KEY=VALUE: (empty)")
    return (
        source_filter,
        metadata,
        None if review_status is None else normalize_review_status(review_status),
        None if verification_status is None else normalize_verification_status(verification_status),
    )


def build_case_row_filter(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    metadata_filter: Mapping[str, str],
    review_status: str | None,
    verification_status: str | None,
) -> CaseRowFilter:
    replaced, _unfinished = replaced_stopped_imports(connection, case_id)
    links = RowLinks(connection)
    kept = _marked_rows(connection, case_id, links) if has_superseded_rows(connection) else {}
    row_filter = CaseRowFilter(
        metadata=metadata_filter,
        replaced_sources=json.dumps(replaced) if replaced else "",
        superseded_count=superseded_row_count(connection, case_id, kept),
        kept_ids=_id_lists(kept),
    )
    wanted = {
        column: value for column, value in (("status", review_status), ("verification_status", verification_status)) if value
    }
    if not wanted:
        return row_filter
    matching: dict[str, set[int]] = {}
    other: dict[str, set[int]] = {}
    earlier = earlier_targets(connection, case_id)
    waiting = {(item.target_type, item.target_id) for item in earlier_decisions(connection, case_id) if not item.notes_only} if earlier else set()
    for mark in connection.execute(
        "SELECT target_type, target_id, status, verification_status FROM review_mark WHERE case_id = ?", (case_id,)
    ):
        fits = all(str(mark[column] or _UNMARKED[column]) == value for column, value in wanted.items())
        table, target_id = str(mark["target_type"]), str(mark["target_id"])
        # WHY: evidence: a verdict on earlier results is not one on this evidence; its row is neither judged nor left to judge.
        row_filter.earlier_count += fits and (table, target_id) in waiting
        fits = fits and (table, target_id) not in earlier
        # WHY: a verdict names the evidence row of the import it was made on; a later import holds that row under a new id.
        for row_id in {target_id, links.current(table, target_id)}:
            if row_id.isdigit() and links.named(table, row_id) == target_id:
                (matching if fits else other).setdefault(table, set()).add(int(row_id))
    if all(_UNMARKED[column] == value for column, value in wanted.items()):
        row_filter.except_ids = _id_lists(other)
    else:
        row_filter.only_ids = _id_lists(matching)
    return row_filter


def _marked_rows(connection: sqlite3.Connection, case_id: str, links: RowLinks) -> dict[str, set[int]]:
    """``{table: row ids}`` that the verdicts of the case name now."""
    marks = connection.execute("SELECT target_type, target_id FROM review_mark WHERE case_id = ?", (case_id,))
    kept: dict[str, set[int]] = {}
    for table, target_id in ((str(row[0]), str(row[1])) for row in marks):
        current = links.current(table, target_id)
        if current.isdigit():
            kept.setdefault(table, set()).add(int(current))
    return kept


def _id_lists(ids: Mapping[str, Iterable[int]]) -> dict[str, str]:
    return {table: json.dumps(sorted(row_ids)) for table, row_ids in ids.items()}
