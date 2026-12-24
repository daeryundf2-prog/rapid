"""Result row pages of an analysis."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from fastapi import HTTPException

from ....core.analysis_state import STATE_FILE_NAME
from ..analyses import ACTIVE_STATUSES, ROWS_FILE_NAME
from ..analysis_kinds import korean_ocr_row_details
from ..artifact_filter import annotate_page_counts, filter_artifact_page
from ..artifact_sort import (
    STALE_INDEX_MESSAGE,
    SortState,
    StaleSortIndex,
    paginate_sorted_artifact_output,
    sort_descriptor,
)
from ..jsonl_records import iter_artifact_records, iter_record_range
from ..pagination import paginate_artifact_output
from ..triage_flags import FlagsJoin, flag_rows_source, flags_join, mark_flag_page
from .row_queries import AnalysisRowsQuery

# A running analysis's rows grow on every flush: a whole-kind sort index would
# be stale before it is ready (and each row count would be another cache entry).
RUNNING_SORT_REASON = "실행 중인 분석은 전체 정렬을 할 수 없습니다. 분석이 끝난 뒤 다시 정렬하세요."

PAGINATION_KEYS = (
    "collection",
    "offset",
    "limit",
    "returned",
    "total",
    "next_offset",
    "previous_offset",
    "has_more",
    "matched",
    "filtered",
    "path_contains",
    "artifact_types",
    "scanned",
    "truncated",
    "unreadable_rows",
)
# Sorted pages with a details filter collect the matching record indices first.
DETAIL_FILTER_SCAN_CAP = 5_000_000
# Matching-record sets of sorted, details-filtered pages (per rows file / row count / filter):
# the next page of the same view does not rescan the rows.
ALLOWED_RECORDS_CACHE_SIZE = 8
ALLOWED_RECORDS_CACHE_MAX_INDICES = 500_000
_ALLOWED_RECORDS_CACHE: dict[tuple[object, ...], tuple[set[int], bool]] = {}
SOURCE_ROW_RANGES_KEY = "source_row_ranges"


def _rows_page(
    run_id: str,
    kind: str,
    payload: dict[str, object],
    payload_path: Path,
    query: AnalysisRowsQuery,
    sort_key: str | None,
    row_filter: Callable[[Mapping[str, object]], bool] | None,
    join: FlagsJoin,
    ranged: Callable[[], Iterator[tuple[int, dict[str, object]]]] | None,
    truncation: dict[str, bool],
) -> dict[str, object]:
    """The page of flagged, sorted, filtered or plain rows (``sort_key`` ``None``: record order)."""
    offset, limit, needle, flag_query = query.offset, query.limit, query.path_contains, query.flag_query
    record_count = int(payload["record_count"])
    if flag_query.active and not sort_key:
        page = filter_artifact_page(
            payload,
            payload_path=payload_path,
            path_contains=needle,
            offset=offset,
            limit=limit,
            record_limit=record_count,
            rows_source=flag_rows_source(
                payload, payload_path, kind=kind, join=join, query=flag_query, record_limit=record_count
            ),
            row_filter=row_filter,
        )
        mark_flag_page(page, flag_query, record_count=record_count, other_filters=bool(needle or row_filter))
        return page
    if sort_key:
        page = paginate_sorted_artifact_output(
            payload,
            run_id=run_id,
            kind=kind,
            payload_path=payload_path,
            sort=sort_key,
            order=query.sort_order,
            offset=offset,
            limit=limit,
            cursor=None,
            path_contains=needle,
            locate=query.locate,
            record_limit=record_count,
            allowed_records=_allowed_records(
                join.require_index().matching(kind, flag_query.rule_ids, flag_query.grade) if flag_query.filtered else None,
                payload,
                payload_path,
                row_filter,
                record_count,
                ranged=ranged,
                cache_key=(
                    payload["records_path"],
                    record_count,
                    repr(sorted(query.detail_filters.items())),
                    query.in_use,
                    tuple(sorted(query.artifact_types)) if query.artifact_types else None,
                    query.text_tokens,
                ),
                truncation=truncation,
            ),
        )
        if flag_query.filtered:
            mark_flag_page(page, flag_query)
        return page
    if needle or row_filter is not None:
        # source= pages read only the row ranges of those sources (recorded when the
        # analysis wrote them): the $LogFile rows after 2 M MFT rows are reachable.
        return filter_artifact_page(
            payload,
            payload_path=payload_path,
            path_contains=needle,
            offset=offset,
            limit=limit,
            record_limit=record_count,
            rows_source=ranged() if ranged is not None else None,
            row_filter=row_filter,
        )
    return paginate_artifact_output(payload, payload_path=payload_path, offset=offset, limit=limit)


def analysis_rows(
    run_id: str,
    output_dir: Path,
    directory: Path,
    state: Mapping[str, object],
    query: AnalysisRowsQuery,
    applied_filters: dict[str, list[str]],
) -> dict[str, object]:
    """The ``GET .../rows`` response of the analysis ``state`` stored in ``directory``."""
    rows_path = directory / ROWS_FILE_NAME
    record_count = int(state.get("row_count") or 0)
    payload: dict[str, object] = {"records_path": str(rows_path), "record_count": record_count, "artifacts": []}
    payload_path = directory / STATE_FILE_NAME
    flag_kind = f"analysis:{directory.name}"
    join = flags_join(output_dir)
    row_filter = query.row_filter(str(state.get("kind") or ""))
    flag_query = query.flag_query
    running_sort = bool(query.sort_key) and state.get("status") in ACTIVE_STATUSES
    truncation: dict[str, bool] = {}
    if rows_path.is_file():
        ranged = source_range_rows(state, payload, payload_path, query.detail_filters, record_count)
        try:
            page = _rows_page(
                run_id,
                flag_kind,
                payload,
                payload_path,
                query,
                None if running_sort else query.sort_key,
                row_filter,
                join,
                ranged,
                truncation,
            )
        except StaleSortIndex as exc:
            raise HTTPException(status_code=409, detail=STALE_INDEX_MESSAGE) from exc
    elif record_count:
        raise HTTPException(
            status_code=404,
            detail=f"분석 결과 파일이 없어 기록된 {record_count:,}행을 확인할 수 없습니다: {rows_path}. 파일을 되돌리거나 분석을 다시 실행하세요",
        )
    else:
        page = {"artifacts": [], "pagination": {"offset": query.offset, "limit": query.limit, "returned": 0, "total": 0}}
    filtered = bool(query.path_contains) or flag_query.filtered or row_filter is not None
    if running_sort:
        unsupported = SortState("unsupported", 0.0, reason=RUNNING_SORT_REASON)
        page["sort"] = sort_descriptor(str(query.sort_key), query.sort_order, unsupported, query.locate, filtered=filtered)
    annotate_page_counts(page, payload, filtered=filtered)
    pagination = page.get("pagination") if isinstance(page.get("pagination"), dict) else {}
    rows = page.get("artifacts") or []
    if state.get("kind") == "ocr-batch":
        # Rows stored before row errors were Korean: Korean ``error``, original text in ``error_detail``.
        rows = [
            {**row, "details": korean_ocr_row_details(row["details"])}
            if isinstance(row, dict) and isinstance(row.get("details"), dict)
            else row
            for row in rows
        ]
    response: dict[str, object] = {
        "run_id": run_id,
        "analysis_id": state.get("analysis_id"),
        "kind": state.get("kind"),
        "status": state.get("status"),
        "rows": join.attach(rows, flag_kind),
        "flags_join": dict(join.info),
        "record_count": page.get("record_count"),
        "matched": page.get("matched"),
        "pagination": {key: pagination[key] for key in PAGINATION_KEYS if key in pagination},
        "applied_filters": applied_filters,
    }
    if query.sort_key or flag_query.sort:
        response["sort"] = page.get("sort")
    if flag_query.filtered:
        response["pagination"]["flags"] = flag_query.descriptor()
    if query.filters_details:
        response["pagination"]["details_filter"] = {
            **{key: sorted(values) for key, values in query.detail_filters.items()},
            **({"in_use": query.in_use} if query.in_use is not None else {}),
            # A sorted page whose matching-record scan stopped at DETAIL_FILTER_SCAN_CAP.
            **({"truncated": True, "scan_cap": DETAIL_FILTER_SCAN_CAP} if truncation.get("truncated") else {}),
        }
    return response


def source_range_rows(
    state: Mapping[str, object],
    payload: Mapping[str, object],
    payload_path,
    filters: Mapping[str, frozenset[str]],
    record_count: int,
) -> Callable[[], Iterator[tuple[int, dict[str, object]]]] | None:
    """Row source over the recorded ranges of the requested ``source=`` values (``None`` when the
    analysis summary has no ranges for every one of them: older analyses scan all rows)."""
    sources = filters.get("source")
    summary = state.get("summary") if isinstance(state.get("summary"), Mapping) else {}
    ranges = summary.get(SOURCE_ROW_RANGES_KEY) if isinstance(summary, Mapping) else None
    if not sources or not isinstance(ranges, Mapping):
        return None
    spans: list[tuple[int, int, int]] = []
    for source in sources:
        item = ranges.get(source)
        if not isinstance(item, Mapping):
            return None
        try:
            start, end, start_byte = int(item["start"]), int(item["end"]), int(item["start_byte"])
        except (KeyError, TypeError, ValueError):
            return None
        if end > start:
            spans.append((start, min(end, record_count), start_byte))
    merged: list[tuple[int, int, int]] = []
    for start, end, start_byte in sorted(set(spans)):
        if merged and start < merged[-1][1]:
            previous = merged[-1]
            merged[-1] = (previous[0], max(previous[1], end), previous[2])
        else:
            merged.append((start, end, start_byte))

    def rows() -> Iterator[tuple[int, dict[str, object]]]:
        for start, end, start_byte in merged:
            yield from iter_record_range(payload, payload_path=payload_path, start=start, end=end, start_byte=start_byte)

    return rows


def _allowed_records(
    flagged: list[int] | None,
    payload: Mapping[str, object],
    payload_path,
    row_filter: Callable[[Mapping[str, object]], bool] | None,
    record_count: int,
    *,
    ranged: Callable[[], Iterator[tuple[int, dict[str, object]]]] | None = None,
    cache_key: tuple[object, ...] | None = None,
    truncation: dict[str, bool] | None = None,
) -> list[int] | set[int] | None:
    """Record indices a sorted page may show: the 특이사항 set and/or the details-filter matches.

    The scan reads only the ``source=`` row ranges when known, stops at ``DETAIL_FILTER_SCAN_CAP``
    (``truncation["truncated"]``) and is cached per rows file, row count and filter.
    """
    if row_filter is None:
        return flagged
    cached = _ALLOWED_RECORDS_CACHE.get(cache_key) if cache_key is not None else None
    if cached is None:
        matching: set[int] = set()
        truncated = False
        rows = ranged() if ranged is not None else iter_artifact_records(payload, payload_path=payload_path, limit=record_count)
        for scanned, (record_index, row) in enumerate(rows):
            if scanned >= DETAIL_FILTER_SCAN_CAP:
                truncated = True
                break
            if row_filter(row):
                matching.add(record_index)
        cached = (matching, truncated)
        if cache_key is not None and len(matching) <= ALLOWED_RECORDS_CACHE_MAX_INDICES:
            if len(_ALLOWED_RECORDS_CACHE) >= ALLOWED_RECORDS_CACHE_SIZE:
                _ALLOWED_RECORDS_CACHE.pop(next(iter(_ALLOWED_RECORDS_CACHE)))
            _ALLOWED_RECORDS_CACHE[cache_key] = cached
    matching, truncated = cached
    if truncation is not None and truncated:
        truncation["truncated"] = True
    return matching if flagged is None else matching.intersection(flagged)
