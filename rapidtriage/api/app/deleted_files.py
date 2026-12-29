"""``GET /files?scope=deleted``: the deleted files of both files lists (``candidates``, then ``inventory``) as one page."""

from __future__ import annotations

from array import array
from collections.abc import Callable, Mapping, Sequence
from functools import partial

from fastapi import HTTPException

from ...core.files.deleted_rows import deleted_positions
from ...core.jobs import RunJobStore
from .analyses import RunScope, run_scope
from .files_ntfs import latest_parsed_ntfs_analysis, ntfs_deleted_entries, prefix_rows
from .fs_tree import SCOPES, files_output_key
from .helpers import get_named_output, get_output_path
from .index_cache import SingleFlightIndexCache
from .json_rows import LazyRows, large_output_index
from .triage_flags import FlagQuery, FlagsJoin, filter_files_rows

DELETED_SCOPE = "deleted"
_CACHE: SingleFlightIndexCache[dict[str, array]] = SingleFlightIndexCache(4)


def _file_lists(store: RunJobStore, run_id: str) -> dict[str, Sequence[object]]:
    index = large_output_index(get_output_path(store, run_id, "files"))
    if index is not None:
        return {scope: LazyRows(index, scope) for scope in SCOPES}
    payload = get_named_output(store, run_id, "files")
    return {scope: payload.get(scope) or [] for scope in SCOPES}


def _scope_of(store: RunJobStore, run_id: str) -> RunScope | None:
    try:
        return run_scope(store, run_id, require_ready=False)
    except HTTPException:
        return None


def _positions(store: RunJobStore, run_id: str, lists: Mapping[str, Sequence[object]]) -> dict[str, array]:
    # WHY: a listed row takes its unknown deletion from the NTFS analysis; without it the same file was deleted in one list only.
    joined = ntfs_deleted_entries(_scope_of(store, run_id), partial(prefix_rows, lists["candidates"], lists["inventory"]))
    key = files_output_key(run_id, get_output_path(store, run_id, "files"))
    return _CACHE.get_or_build(
        (*key, joined[0] if joined else None),
        lambda: deleted_positions(lists, joined[1] if joined else None),
    )


def deleted_file_count(store: RunJobStore, run_id: str, files_summary: Mapping[str, object]) -> int:
    """The rows of :func:`deleted_file_rows` without a filter."""
    recorded = files_summary.get("deleted_file_count")
    if isinstance(recorded, int):
        scope = _scope_of(store, run_id)
        if scope is None or latest_parsed_ntfs_analysis(scope) is None:
            return recorded
    # WHY: an evidence run older than deleted_file_count names its deleted files only in the rows.
    return sum(len(found) for found in _positions(store, run_id, _file_lists(store, run_id)).values())


def deleted_file_rows(
    store: RunJobStore,
    run_id: str,
    join: FlagsJoin,
    query: FlagQuery,
    *,
    categories: frozenset[str],
    row_filter: Callable[[Mapping[str, object]], bool | None] | None,
    offset: int,
    limit: int,
) -> tuple[dict[str, list[object]], int, int, dict[str, Sequence[object]]]:
    """``(page rows by list, matches in all, rows with an undecided time in all, the whole lists)``; every row keeps
    its place in its own list."""
    lists = _file_lists(store, run_id)
    positions = _positions(store, run_id, lists)
    page: dict[str, list[object]] = {}
    matched = undecided = 0
    for scope, rows in lists.items():
        room = limit - sum(len(found) for found in page.values())
        found, pagination = filter_files_rows(
            rows,
            collection=scope,
            join=join,
            query=query,
            categories=categories or None,
            offset=max(0, offset - matched),
            limit=max(1, room),
            restrict=positions[scope],
            row_filter=row_filter,
        )
        page[scope] = found if room > 0 else []
        matched += int(str(pagination["matched"]))
        undecided += int(str(pagination.get("time_undecided_rows", 0)))
    return page, matched, undecided, lists
