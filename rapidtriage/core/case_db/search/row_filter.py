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
from ..helpers import metadata_matches, parse_metadata_filters
from ..review import normalize_review_status, normalize_verification_status
from ..row_links import RowLinks
from ..run_attribution import replaced_stopped_imports, superseded_rows

_UNMARKED = {"status": "unreviewed", "verification_status": "unverified"}


@dataclass
class CaseRowFilter:
    """``where`` narrows a table in SQL (verdicts, imports a whole one replaced); ``accepts`` checks a match's metadata.

    ``superseded`` names the earlier imports whose rows a later one holds again; ``kept_ids`` are their rows with a
    verdict that no later row carries.
    """

    metadata: Mapping[str, str] = field(default_factory=dict)
    only_ids: dict[str, str] | None = None
    except_ids: dict[str, str] = field(default_factory=dict)
    replaced_sources: str = ""
    superseded: dict[str, str] = field(default_factory=dict)
    kept_ids: dict[str, str] = field(default_factory=dict)
    row_limit: int = CASE_DB_SEARCH_SCAN_ROW_LIMIT
    cut_sources: set[str] = field(default_factory=set)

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
        if table in self.superseded:
            source = f"COALESCE({table}.evidence_source_id, '')" + (f" || ':' || {table}.artifact_type" if table == "artifact" else "")
            clauses.append(
                f"(CAST({source} AS TEXT) NOT IN (SELECT value FROM json_each(?)) OR {table}.id IN (SELECT value FROM json_each(?)))"
            )
            params += [self.superseded[table], self.kept_ids.get(table, "[]")]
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
    superseded = superseded_rows(connection, case_id)
    row_filter = CaseRowFilter(
        metadata=metadata_filter,
        replaced_sources=json.dumps(replaced) if replaced else "",
        superseded={table: json.dumps(names) for table, names in superseded.items()},
        kept_ids=_unlinked_marks(connection, case_id, links) if superseded else {},
    )
    wanted = {
        column: value for column, value in (("status", review_status), ("verification_status", verification_status)) if value
    }
    if not wanted:
        return row_filter
    matching: dict[str, set[int]] = {}
    other: dict[str, set[int]] = {}
    for mark in connection.execute(
        "SELECT target_type, target_id, status, verification_status FROM review_mark WHERE case_id = ?", (case_id,)
    ):
        fits = all(str(mark[column] or _UNMARKED[column]) == value for column, value in wanted.items())
        table, target_id = str(mark["target_type"]), str(mark["target_id"])
        # WHY: a verdict names the evidence row of the import it was made on; a later import holds that row under a new id.
        for row_id in {target_id, links.current(table, target_id)}:
            if row_id.isdigit() and links.named(table, row_id) == target_id:
                (matching if fits else other).setdefault(table, set()).add(int(row_id))
    if all(_UNMARKED[column] == value for column, value in wanted.items()):
        row_filter.except_ids = _id_lists(other)
    else:
        row_filter.only_ids = _id_lists(matching)
    return row_filter


def _unlinked_marks(connection: sqlite3.Connection, case_id: str, links: RowLinks) -> dict[str, str]:
    """``{table: row ids}`` that a verdict names and no later import's row is linked to."""
    marks = connection.execute("SELECT target_type, target_id FROM review_mark WHERE case_id = ?", (case_id,))
    kept: dict[str, set[int]] = {}
    for table, target_id in ((str(row[0]), str(row[1])) for row in marks):
        if target_id.isdigit() and links.current(table, target_id) == target_id:
            kept.setdefault(table, set()).add(int(target_id))
    return _id_lists(kept)


def _id_lists(ids: Mapping[str, Iterable[int]]) -> dict[str, str]:
    return {table: json.dumps(sorted(row_ids)) for table, row_ids in ids.items()}
