"""Timeline rows and histogram routes."""

from __future__ import annotations

import time
from array import array
from collections.abc import Callable, Mapping, Sequence

from fastapi import APIRouter, Depends, HTTPException, Query

from ....core import telemetry
from ....core.jobs import RunJobStore
from ....core.timeline import event_types
from ..artifact_sort import SORT_ORDERS
from ..constants import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from ..evidence_sort import timeline_order
from ..helpers import get_named_output, get_output_path
from ..json_rows import LazyRows, StaleIndexError, file_revision, large_output_index
from ..list_view import parse_view, project_page
from ..pagination import page_offset, paginate_payload
from ..query_filters import strict_query_filters, with_applied_filters
from ..row_conditions import (
    MATCH_CACHE,
    NumberedRows,
    RowConditions,
    event_family,
    matched_indices,
    output_stamp,
    rows_at,
    rows_page,
)
from ..text_filter import (
    combine_predicates,
    nfc_fold,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)
from ..timeline_hist import (
    MAX_FAMILY_ROWS,
    MAX_SOURCE_ROWS,
    build_timeline_histogram,
    histogram_page_rows,
)
from .indexed_page import LOGGER, _indexed_page
from .row_filters import reject_geo, row_conditions_or_422

# WHY: a timeline output of a full evidence image is larger than the parsed-output cache holds, so each
# histogram request parsed the whole file again. The answer is small and follows the file revision.
TIMELINE_HISTOGRAM_CACHE_MAX_ENTRIES = 32
_TIMELINE_HISTOGRAM_CACHE: dict[tuple[object, ...], dict[str, object]] = {}


def record_timeline_entered(run_id: str, page: Mapping[str, object], latency_ms: int) -> None:
    """``timeline_entered`` of a first timeline page: event count bucket and server time only."""
    pagination = page.get("pagination") if isinstance(page.get("pagination"), Mapping) else {}
    count = pagination.get("matched", pagination.get("total"))
    if not isinstance(count, int):
        events = page.get("events")
        count = len(events) if isinstance(events, list) else None
    telemetry.record(
        "timeline_entered",
        {"event_count_bucket": telemetry.count_bucket(count), "latency_bucket": telemetry.latency_bucket(latency_ms)},
        run_id=run_id,
    )


def _timeline_rows_page(
    head: Mapping[str, object],
    events: Sequence[object],
    scope: tuple[object, ...] | None,
    conditions: RowConditions | None,
    sort_order: str | None,
    *,
    offset: int,
    limit: int,
    locate: int | None,
    extra_filter: Callable[[Mapping[str, object]], bool] | None = None,
    extra_key: tuple[object, ...] | None = None,
) -> dict[str, object]:
    """Filtered and/or sorted timeline page over ``events``; ``scope`` (run + timeline revision)
    prefixes the ``MATCH_CACHE`` keys (``None``: nothing is cached)."""

    def cache_key(*parts: object) -> tuple[object, ...] | None:
        return (*scope, *parts) if scope is not None else None

    def whole() -> tuple[NumberedRows, NumberedRows]:
        return enumerate(events), ()

    def match(conds: RowConditions) -> tuple[array, array]:
        # WHY: Drilldowns into different artifact families share the same timestamp scan.
        # The cached span is read in contiguous runs so indexed rows aren't decoded one at a time.
        base = conds.without_family()
        if conds.family is None or base is None:
            return matched_indices(whole, conds.predicate("timeline"), cache_key(conds.cache_key()))
        family = conds.family
        # WHY: Paging one family keeps its timestamp span available for the next drilldown.
        MATCH_CACHE.touch(cache_key(base.cache_key()))
        return narrowed(base, lambda row: event_family(row) in family, cache_key(conds.cache_key()))

    def narrowed(
        conds: RowConditions, keep: Callable[[Mapping[str, object]], bool | None], key: tuple[object, ...] | None
    ) -> tuple[array, array]:
        def source() -> tuple[NumberedRows, NumberedRows]:
            listed, unknown = match(conds)
            return rows_at(events, listed), rows_at(events, unknown)

        return matched_indices(source, keep, key)

    matched, undecided = match(conditions) if conditions is not None else (None, ())
    if extra_filter is not None:
        if conditions is None:
            matched, _ = matched_indices(whole, extra_filter, cache_key("extra", extra_key))
        else:
            matched, undecided = narrowed(conditions, extra_filter, cache_key("extra", conditions.cache_key(), extra_key))
    is_filtered = conditions is not None or extra_filter is not None
    if sort_order is None:
        positions: Sequence[int] = matched if matched is not None else range(len(events))
    else:
        ordered = MATCH_CACHE.get_or_compute(cache_key("order", sort_order), lambda: timeline_order(events, sort_order))
        if matched is None or not is_filtered:
            positions = ordered
        else:
            keep = set(matched)
            positions = MATCH_CACHE.get_or_compute(
                cache_key("order", sort_order, conditions.cache_key() if conditions is not None else None, extra_key),
                lambda: (item for item in ordered if item in keep),
            )
    rows, pagination = rows_page(
        events, positions, collection="events", offset=offset, limit=limit, filtered=is_filtered
    )
    if conditions is not None:
        pagination["conditions"] = conditions.describe()
        if undecided:
            pagination["time_undecided_rows"] = len(undecided)
    page = {key: value for key, value in head.items() if key != "events"}
    page["events"] = rows
    page["record_count"] = len(events)
    page["matched"] = pagination["matched"]
    page["pagination"] = pagination
    if sort_order is not None:
        sort_block: dict[str, object] = {"key": "timestamp", "order": sort_order, "status": "ready", "progress": 1}
        if locate is not None:
            sort_block["position"] = next((i for i, item in enumerate(positions) if item == locate), None)
        page["sort"] = sort_block
    return page


def _timeline_sort_order(sort: str | None, order: str | None) -> str | None:
    """``asc`` / ``desc`` of a timeline ``sort=timestamp`` (``None`` without ``sort``); else a Korean 422."""
    key = (sort or "").strip()
    if not key:
        return None
    head, _, suffix = key.rpartition(":")
    if head and suffix.lower() in SORT_ORDERS:
        key, order = head, order or suffix
    if key != "timestamp":
        raise HTTPException(status_code=422, detail="타임라인은 시각(timestamp) 정렬만 지원합니다")
    value = (order or "asc").strip().lower()
    if value not in SORT_ORDERS:
        raise HTTPException(status_code=422, detail="정렬 방향(order)은 asc 또는 desc여야 합니다")
    return value


def timeline_page(
    store: RunJobStore,
    run_id: str,
    conditions: RowConditions | None,
    sort_order: str | None,
    *,
    wanted_event_types: frozenset[str] | None,
    text_tokens: tuple[str, ...] | None,
    offset: int,
    limit: int,
    cursor: str | None,
    locate: int | None,
) -> dict[str, object]:
    """One ``GET /timeline`` page: row index first for a large output, else the parsed payload."""
    extra_filter = combine_predicates(
        (lambda row: any(nfc_fold(name) in wanted_event_types for name in event_types(row))) if wanted_event_types else None,
        (lambda row: row_matches_text(row, text_tokens, collection="timeline")) if text_tokens else None,
    )
    extra_key = (
        (tuple(sorted(wanted_event_types)) if wanted_event_types else None, text_tokens)
        if extra_filter is not None
        else None
    )
    if conditions is None and extra_filter is None and sort_order is None:
        indexed = _indexed_page(store, run_id, "timeline", "events", offset=offset, limit=limit, cursor=cursor)
        if indexed is not None:
            return indexed[0]
        return paginate_payload(get_named_output(store, run_id, "timeline"), "events", offset=offset, limit=limit, cursor=cursor)
    timeline_path = get_output_path(store, run_id, "timeline")
    index = large_output_index(timeline_path)
    if index is not None and index.count("events") is not None:
        # Large output: rows are read from the row index; a full pass streams it in chunks.
        try:
            return _timeline_rows_page(
                index.payload_with_placeholders(["events"]),
                LazyRows(index, "events"),
                ("timeline", run_id, index.stamp),
                conditions,
                sort_order,
                offset=offset,
                limit=limit,
                locate=locate,
                extra_filter=extra_filter,
                extra_key=extra_key,
            )
        except StaleIndexError:
            LOGGER.info("timeline of run %s changed while read through its row index; parsing it whole", run_id)
    stamp = output_stamp(timeline_path)
    head = get_named_output(store, run_id, "timeline")
    # Cache under the revision only when the payload read is that revision (not rewritten meanwhile).
    scope = ("timeline", run_id, stamp) if output_stamp(timeline_path) == stamp else None
    events = head.get("events") if isinstance(head.get("events"), list) else []
    return _timeline_rows_page(
        head,
        events,
        scope,
        conditions,
        sort_order,
        offset=offset,
        limit=limit,
        locate=locate,
        extra_filter=extra_filter,
        extra_key=extra_key,
    )


def register_timeline_routes(router: APIRouter, store: RunJobStore) -> None:
    """Timeline rows and their histogram."""

    @router.get("/api/runs/{run_id}/timeline")
    def get_run_timeline(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        family: list[str] = Query(default=[]),
        event_type: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        histogram_rows: bool = Query(default=False),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        order: str | None = Query(default=None),
        locate: int | None = Query(default=None, ge=0),
    ) -> dict[str, object]:
        """Paged timeline events.

        ``view=list`` returns the lean listing page (``list_view``: no report-grade page blocks).

        ``sort=timestamp`` (``order`` = ``asc`` | ``desc``, or a ``:asc``/``:desc`` suffix; needs
        ``limit > 0``) orders the whole timeline - after the row conditions, when given - in the
        console's own evidence-time order (``evidence_sort``: instants by UTC 100 ns ticks, then
        wall clocks of undetermined zone, then unparseable text, then events without a time;
        ``desc`` reverses it; ties keep record order). Rows carry ``record_index``; the page reports
        ``sort = {key, order, status: "ready", progress, position?}`` (``locate=<record_index>`` →
        ``position`` in the sorted, filtered order, ``null`` when filtered out). The order is cached
        per timeline revision. Another sort key or order is a Korean 422.

        Row conditions (plan r4 §2.3) as on ``GET /artifacts``: ``from``, ``to``, ``weekday``,
        ``hours``, ``offhours``, ``tz``, ``partial``, ``content`` (row time = the event's
        ``timestamp``; content by ``details.artifact_type`` and the referenced file's extension).
        With any of them (``limit > 0``) ``offset``/``limit`` count matches, every event carries
        ``record_index`` (its position in ``events``) and the page reports ``matched``,
        ``record_count`` and ``pagination.conditions``. A bad value is a Korean 422; so is ``geo``
        (events carry no coordinates). ``pagination.time_undecided_rows`` counts the events left out only because
        their unknown time zone decides about ``from``/``to`` (``row_conditions``). ``family`` (repeatable; timeline only) keeps the events of
        those families (``row_conditions.event_family``, the ``group=kind`` histogram keys: the
        console's 계열 개요 opens its busiest span with it). The matching positions are cached per
        (timeline revision, conditions) so later pages do not rescan the events
        (``row_conditions.MATCH_CACHE``).

        With ``histogram_rows=1`` (paged requests), a parallel list gives each row's UTC epoch
        second or exclusion reason and partial flag for charting grid-only predicates.

        An undeclared query parameter is a Korean 422 listing the supported ones (never
        ignored); every page echoes the filters it applied as ``applied_filters``.
        """
        started = time.perf_counter()

        offset = page_offset(offset, cursor)
        list_view = parse_view(view)
        reject_geo(geo)
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            family=family,
        )
        wanted_event_types = parse_type_values_or_422(event_type, param="event_type")
        text_tokens = parse_text_query_or_422(q)
        page = timeline_page(
            store,
            run_id,
            conditions,
            _timeline_sort_order(sort, order),
            wanted_event_types=wanted_event_types,
            text_tokens=text_tokens,
            offset=offset,
            limit=limit,
            cursor=cursor,
            locate=locate,
        )
        # The first page of a timeline view = the analyst entered the timeline.
        if offset == 0 and not cursor:
            record_timeline_entered(run_id, page, int((time.perf_counter() - started) * 1000))
        response = with_applied_filters(project_page(page, "events") if list_view else page, applied_filters)
        if histogram_rows:
            events = page.get("events")
            response["histogram_rows"] = histogram_page_rows(events if isinstance(events, list) else [], conditions)
        return response


    @router.get("/api/runs/{run_id}/timeline-histogram", dependencies=[Depends(strict_query_filters)])
    def get_run_timeline_histogram(
        run_id: str,
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        instants: str | None = Query(default=None, pattern="^1$"),
        group: str = Query(default="source", pattern="^(source|kind)$"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        family: list[str] = Query(default=[]),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Time buckets over timeline row conditions, grouped by source or event family.

        ``instants=1`` also reports excluded wall clocks as ``zone_undetermined_events`` and
        days recorded without a time as ``date_only_events`` for the console's quick ranges and family overview.
        """
        parse_view(view)  # The histogram is already compact for view=list callers.
        reject_geo(geo)
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            family=family,
            error_prefix="히스토그램 범위 시각 또는 행 조건 오류: ",
        )
        try:
            revision = file_revision(get_output_path(store, run_id, "timeline").stat())
        except OSError:
            revision = None
        cache_key = (
            run_id, revision, time_from, time_to, instants, group, tuple(weekday), hours, offhours, tz, partial,
            tuple(content), tuple(family),
        )
        cached = _TIMELINE_HISTOGRAM_CACHE.get(cache_key) if revision is not None else None
        if cached is not None:
            return cached
        payload = get_named_output(store, run_id, "timeline")
        histogram = build_timeline_histogram(
            payload,
            conditions=conditions,
            grid_scope=True,
            instants_only=instants == "1",
            group=group,
            max_source_rows=MAX_FAMILY_ROWS if group == "kind" else MAX_SOURCE_ROWS,
        )
        if revision is not None:
            if len(_TIMELINE_HISTOGRAM_CACHE) >= TIMELINE_HISTOGRAM_CACHE_MAX_ENTRIES:
                _TIMELINE_HISTOGRAM_CACHE.pop(next(iter(_TIMELINE_HISTOGRAM_CACHE)), None)
            _TIMELINE_HISTOGRAM_CACHE[cache_key] = histogram
        return histogram
