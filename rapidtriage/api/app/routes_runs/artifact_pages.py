"""Artifact row pages: filters, whole-kind sort, flags and paging across kinds."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field
from functools import cached_property

from fastapi import HTTPException

from ....core.artifact_profiles import payload_record_count
from ....core.case_db.search import case_search_hit_type
from ....core.eventlog_channels import ChannelFilter
from ....core.jobs import RunJob, RunJobStore
from ..artifact_filter import (
    annotate_page_counts,
    as_channel_filter,
    field_matching_records,
    filter_across_kinds,
    filter_artifact_page,
    kind_matches,
    mark_unreadable_rows,
    row_matcher,
)
from ..artifact_sort import (
    SORT_ORDERS,
    SortState,
    SortUnsupported,
    paginate_sorted_artifact_output,
    sort_descriptor,
    sort_max_records,
    sort_records_path,
    too_many_records,
)
from ..artifact_sort_merged import (
    MERGED_SORT_KEY,
    KindSource,
    merged_order,
    merged_page,
    merged_states,
)
from ..evidence_times import EvidenceFileTimes, RowChange
from ..helpers import get_job, get_output_path, run_not_finished_message
from ..jsonl_records import jsonl_records_path, payload_profiles
from ..list_view import project_artifact_row, project_page
from ..pagination import decode_pagination_cursor, paginate_artifact_output
from ..row_conditions import MATCH_CACHE, RowConditions, output_stamp
from ..text_filter import combine_predicates, nfc_fold, row_matches_text
from ..tree import live_run_block
from ..triage_flags import (
    FlagQuery,
    FlagsJoin,
    flag_rows_source,
    kind_rows_for_flags,
    mark_flag_page,
)
from .row_filters import _echo_conditions

ACTIVE_RUN_STATUSES = frozenset({"queued", "running"})


def _attach_artifact_flags(response: dict[str, object], join: FlagsJoin) -> None:
    """``flags`` and ``hit_type`` on every row of every kind page, and the response's ``flags_join``.

    ``hit_type`` (D26 #5) names what the row is: a parsed record
    (``artifact-record``), a ``detection`` made from records, or a parser
    ``summary`` -- one EventLog record is not three hits."""
    pages = response.get("artifacts")
    if isinstance(pages, dict):
        for kind_name, page in pages.items():
            if isinstance(page, dict) and isinstance(page.get("artifacts"), list):
                page["artifacts"] = join.attach(page["artifacts"], str(kind_name))
                for row in page["artifacts"]:
                    if isinstance(row, dict):
                        row["hit_type"] = case_search_hit_type({"source": "artifacts", "kind": row.get("artifact_type")})
    response["flags_join"] = dict(join.info)


# Event-log record fields: they select event records. A detection made from a
# record carries the same fields but is a derived row; it is listed only when
# its artifact_type (``eventlog-detection``) is asked for (D26 #5).
EVENT_RECORD_FIELDS = frozenset({"event_id", "record_id", "evtx_record_state", "logon_type", "provider_name", "user_name"})
EVENT_RECORD_TYPES = frozenset({"eventlog-event"})


def unknown_artifact_kinds(
    wanted: set[str],
    outputs: Mapping[str, object],
    live: Mapping[str, object] | None,
    *,
    plan_known: bool = False,
) -> list[str]:
    """Requested artifact kinds this run cannot serve (empty when every one is known).

    A finished run knows its kinds from the ``artifacts_<kind>`` outputs. A live run
    also has the plan's pending kinds (``live["pending_kinds"]``): a planned provider
    whose output has not appeared yet is not an unknown kind, and the same request
    succeeds once it finishes. While a live run has neither, the server cannot tell —
    an empty answer means "nothing contradicted this", never "the kind exists".
    """
    available = {name.removeprefix("artifacts_") for name in outputs if name.startswith("artifacts_")}
    if live is not None:
        available.update(str(item) for item in live.get("available_kinds") or [])
        available.update(str(item) for item in live.get("pending_kinds") or [])
        if not plan_known:
            # The plan has not been read, so the server holds part of the run's kind list: a
            # provider that has not written its output yet looks unknown. Say nothing rather
            # than answering 422 for a kind the run is going to produce.
            return []
    return sorted(wanted - available)


def _artifacts_list_view(response: dict[str, object]) -> dict[str, object]:
    pages = response.get("artifacts")
    if isinstance(pages, dict):
        response["artifacts"] = {
            kind: project_page(page, "artifacts", project_artifact_row) if isinstance(page, dict) else page
            for kind, page in pages.items()
        }
    return response


@dataclass(frozen=True)
class ArtifactFilters:
    """The parsed row filters of one ``GET /artifacts`` request."""

    path_contains: str | None
    artifact_types: frozenset[str] | None
    channels: ChannelFilter | None
    fields: Mapping[str, frozenset[str]] | None
    conditions: RowConditions | None
    text_tokens: tuple[str, ...] | None
    flag_query: FlagQuery
    shown: RowChange | None = field(default=None, repr=False, compare=False)
    """Gives a row the file times the list shows (``evidence_times.for_filters``)."""
    shown_revision: str = ""

    @property
    def selects_rows(self) -> bool:
        """Whether any filter other than the flag filters is set."""
        return bool(
            self.path_contains or self.artifact_types or self.channels or self.fields or self.conditions or self.text_tokens
        )

    @property
    def filtered(self) -> bool:
        return self.selects_rows or self.flag_query.filtered

    @cached_property
    def row_filter(self) -> Callable[[Mapping[str, object]], bool | None] | None:
        """The row conditions and text query as one predicate."""
        tokens, shown = self.text_tokens, self.shown
        accepts = combine_predicates(
            self.conditions.predicate("artifacts") if self.conditions is not None else None,
            (lambda row: row_matches_text(row, tokens, collection="artifacts")) if tokens else None,
        )
        return accepts if shown is None or accepts is None else lambda row: accepts(shown(row))  # type: ignore[arg-type]


def artifact_outputs(
    store: RunJobStore, run_id: str, job: RunJob, wanted_kinds: set[str]
) -> tuple[dict[str, object], dict[str, object] | None]:
    """The run's outputs and, while it is unfinished, its ``live`` block.

    409 when the run has nothing to browse; a kind the run cannot serve is a Korean 422.
    """
    live: dict[str, object] | None = None
    live_for_kinds: dict[str, object] | None = None
    live_plan_known = False
    if job.summary is None:
        # Live browsing (plan P2 §3.4): the provider kinds finished so far.
        live = live_run_block(store, run_id, job)
        # The states come from the plan: their presence is how far the kind list is known.
        plan_states = live.pop("kind_states", None) or {}
        live_plan_known = bool(plan_states)
        # A provider the plan already gave up on will never write its output: its kind is
        # unknown now, exactly as it is once the run finishes without that output.
        gave_up = {
            name
            for name, state in plan_states.items()
            if str((state or {}).get("state") or "") in {"skipped", "cancelled"}
        }
        if not live["available_kinds"] and job.status not in ACTIVE_RUN_STATUSES:
            raise HTTPException(status_code=409, detail=run_not_finished_message(job))
        outputs = {name: str(path) for name, path in store.provisional_outputs(run_id).items()}
        live_for_kinds = (
            {**live, "pending_kinds": [k for k in live.get("pending_kinds") or [] if k not in gave_up]} if gave_up else live
        )
    else:
        outputs = job.summary.get("outputs")
    if not isinstance(outputs, dict):
        raise HTTPException(status_code=409, detail="run has no outputs")
    # An unknown kind is a 422, not an empty page: a typo or a stale link must not look like
    # "this run has no such data" (the other filters already answer a bad value this way).
    unknown_kinds = unknown_artifact_kinds(wanted_kinds, outputs, live_for_kinds, plan_known=live_plan_known)
    if unknown_kinds:
        raise HTTPException(
            status_code=422,
            detail=(
                f"지원하지 않는 유형입니다: {', '.join(unknown_kinds)}"
                " (/tree 또는 artifacts?limit=1 응답의 유형 목록을 확인하세요)"
            ),
        )
    return outputs, live


def artifact_sort_request(sort: str | None, order: str | None, wanted_kinds: set[str]) -> tuple[str | None, str]:
    """``sort`` / ``order`` -> (key, direction); a sort needs one kind (400), except ``timestamp`` over named kinds."""
    sort_key = sort.strip() if sort and sort.strip() else None
    sort_order = (order or "").strip().lower() or None
    if not sort_key:
        return None, "asc"
    head, _, suffix = sort_key.rpartition(":")
    if head and suffix.lower() in SORT_ORDERS:
        sort_key = head
        sort_order = sort_order or suffix.lower()
    if len(wanted_kinds) != 1 and not (wanted_kinds and sort_key == MERGED_SORT_KEY):
        raise HTTPException(status_code=400, detail="sort requires exactly one kind")
    sort_order = sort_order or "asc"
    if sort_order not in SORT_ORDERS:
        raise HTTPException(status_code=400, detail="order must be asc or desc")
    return sort_key, sort_order


def _matching_records(
    store: RunJobStore, run_id: str, output_name: str, payload: dict[str, object], filters: ArtifactFilters
) -> tuple[set[int], set[int], bool, int]:
    """Record indices passing the field filters and ``row_filter``, and those only their unknown time zone
    leaves undecided, cached per output revision; whether the scan stopped at its row cap before the end of
    the kind, and how many recorded rows it could not read."""
    payload_path = get_output_path(store, run_id, output_name)
    conditions, text_tokens = filters.conditions, filters.text_tokens
    cache_key = (
        (
            "artifacts-sort",
            run_id,
            output_name,
            output_stamp(payload_path, jsonl_records_path(payload, payload_path)),
            repr(filters.fields),
            conditions.cache_key() if conditions is not None else None,
            text_tokens,
            filters.shown_revision,
        )
        if conditions is not None or text_tokens is not None
        else None
    )

    def scan() -> list[int]:
        truncation: dict[str, int] = {}
        undecided: set[int] = set()
        found = field_matching_records(
            payload,
            payload_path=payload_path,
            fields=filters.fields,
            row_filter=filters.row_filter,
            truncation=truncation,
            undecided=undecided,
        )
        head = [int(truncation.get("truncated", False)), truncation.get("unreadable_rows", 0), len(undecided)]
        return [*head, *undecided, *found]

    truncated, unreadable, count, *records = MATCH_CACHE.get_or_compute(cache_key, scan)
    return set(records[count:]), set(records[:count]), bool(truncated), unreadable


def _sorted_kind_page(
    store: RunJobStore,
    run_id: str,
    kind: str,
    payload: dict[str, object],
    filters: ArtifactFilters,
    join: FlagsJoin,
    *,
    sort_key: str,
    sort_order: str,
    offset: int,
    limit: int,
    cursor: str | None,
    locate: int | None,
) -> dict[str, object]:
    """One kind's page through its whole-kind sort index, narrowed to the matching records."""
    output_name = f"artifacts_{kind}"
    flag_query = filters.flag_query
    allowed_records: set[int] | None = (
        set(join.require_index().matching(kind, flag_query.rule_ids, flag_query.grade)) if flag_query.filtered else None
    )
    undecided: set[int] = set()
    truncated, unreadable = False, 0
    if filters.fields or filters.row_filter is not None:
        # The sort index has no field filter / row conditions: narrow it to the matching records.
        matching, undecided, truncated, unreadable = _matching_records(store, run_id, output_name, payload, filters)
        if allowed_records is not None:
            undecided &= allowed_records
        allowed_records = matching if allowed_records is None else allowed_records & matching
    payload_path = get_output_path(store, run_id, output_name)
    page = paginate_sorted_artifact_output(
        payload,
        run_id=run_id,
        kind=kind,
        payload_path=payload_path,
        sort=sort_key,
        order=sort_order,
        offset=offset,
        limit=limit,
        cursor=cursor,
        path_contains=filters.path_contains,
        locate=locate,
        artifact_types=filters.artifact_types,
        channels=filters.channels,
        allowed_records=allowed_records,
        file_times=EvidenceFileTimes.of_run(get_job(store, run_id).summary, run_id),
    )
    pagination = page.get("pagination")
    if undecided and isinstance(pagination, dict):
        count = len(undecided)
        if (filters.path_contains or filters.artifact_types or filters.channels) and page["sort"]["status"] == "ready":
            # WHY: the pager applies these artifact filters itself; the matching records do not know them.
            with suppress(SortUnsupported):
                _, count = _listed_records(KindSource(kind, payload, payload_path), filters, join)
        if count:
            pagination["time_undecided_rows"] = count
    if truncated and isinstance(pagination, dict) and pagination.get("filtered"):
        # WHY: evidence rows behind the scan cap were not tested, so the count of matches so far is not a total.
        pagination.update(total=None, truncated=True)
    mark_unreadable_rows(page, unreadable)
    if flag_query.filtered:
        mark_flag_page(page, flag_query)
    return _echo_conditions(page, filters.conditions)


def _flagged_kind_page(
    store: RunJobStore,
    run_id: str,
    kind: str,
    payload: dict[str, object],
    filters: ArtifactFilters,
    join: FlagsJoin,
    *,
    offset: int,
    limit: int,
) -> dict[str, object]:
    """One kind's page with a flag filter or the flags sort."""
    flag_query = filters.flag_query
    payload_path = get_output_path(store, run_id, f"artifacts_{kind}")
    page = filter_artifact_page(
        payload,
        payload_path=payload_path,
        path_contains=filters.path_contains,
        offset=offset,
        limit=limit,
        artifact_types=filters.artifact_types,
        channels=filters.channels,
        fields=filters.fields,
        row_filter=filters.row_filter,
        rows_source=flag_rows_source(payload, payload_path, kind=kind, join=join, query=flag_query),
    )
    pagination = page["pagination"]
    if isinstance(pagination, dict) and pagination["total"] is not None:
        expected = (
            len(join.require_index().matching(kind, flag_query.rule_ids, flag_query.grade))
            if flag_query.filtered
            else payload_record_count(payload)
        )
        mark_unreadable_rows(page, expected - int(pagination["scanned"]))
    mark_flag_page(
        page,
        flag_query,
        record_count=payload_record_count(payload),
        other_filters=filters.selects_rows,
    )
    return _echo_conditions(page, filters.conditions)


def _filtered_kind_page(
    store: RunJobStore,
    run_id: str,
    kind: str,
    payload: dict[str, object],
    filters: ArtifactFilters,
    *,
    offset: int,
    limit: int,
) -> dict[str, object]:
    """One kind's page of the rows passing the row filters, in record order."""
    payload_path = get_output_path(store, run_id, f"artifacts_{kind}")
    channels, conditions = filters.channels, filters.conditions
    page = filter_artifact_page(
        payload,
        match_cache_key=(
            "artifact-filter",
            output_stamp(payload_path),  # kind_matches adds the JSONL file's revision
            filters.path_contains,
            tuple(sorted(filters.artifact_types or ())),
            repr(channels.describe()) if channels is not None else None,
            repr(filters.fields),
            conditions.cache_key() if conditions is not None else None,
            filters.text_tokens,
            filters.shown_revision,
        ),
        payload_path=payload_path,
        path_contains=filters.path_contains,
        offset=offset,
        limit=limit,
        artifact_types=filters.artifact_types,
        channels=channels,
        fields=filters.fields,
        row_filter=filters.row_filter,
    )
    return _echo_conditions(page, conditions)


def artifact_kind_pages(
    store: RunJobStore,
    run_id: str,
    outputs: Mapping[str, object],
    wanted_kinds: set[str],
    filters: ArtifactFilters,
    join: FlagsJoin,
    *,
    sort_key: str | None,
    sort_order: str,
    offset: int,
    limit: int,
    cursor: str | None,
    locate: int | None,
) -> dict[str, dict[str, object]]:
    """``{kind: page}`` of the wanted kinds (none wanted: every kind), each paged on its own."""
    sources, pages = _kind_sources(store, run_id, outputs, sorted(wanted_kinds))
    for source in sources:
        kind, payload, path = source.kind, source.payload, source.payload_path
        try:
            if sort_key:
                pages[kind] = _sorted_kind_page(
                    store,
                    run_id,
                    kind,
                    payload,
                    filters,
                    join,
                    sort_key=sort_key,
                    sort_order=sort_order,
                    offset=offset,
                    limit=limit,
                    cursor=cursor,
                    locate=locate,
                )
            elif filters.flag_query.active:
                pages[kind] = _flagged_kind_page(store, run_id, kind, payload, filters, join, offset=offset, limit=limit)
            elif filters.selects_rows:
                pages[kind] = _filtered_kind_page(store, run_id, kind, payload, filters, offset=offset, limit=limit)
            else:
                try:
                    pages[kind] = paginate_artifact_output(payload, payload_path=path, offset=offset, limit=limit, cursor=cursor)
                except FileNotFoundError as exc:
                    records = jsonl_records_path(payload, path)
                    if len(wanted_kinds) == 1 or records is None or exc.filename != str(records):
                        raise
                    # WHY: a stored preview has no verified JSONL positions; keep it apart from citable rows.
                    pages[kind] = {
                        **payload, "artifacts": [], "preview": payload.get("artifacts") or [], "records_status": "missing-record-stream",
                        "pagination": {"offset": decode_pagination_cursor(cursor) if cursor else offset, "limit": limit,
                                       "total": payload_record_count(payload), "returned": 0, "has_more": False, "truncated": True},
                    }
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
        annotate_page_counts(pages[kind], payload, filtered=filters.filtered)
    return pages


def _sort_supported(pages: Mapping[str, Mapping[str, object]]) -> bool:
    statuses = [
        page["sort"].get("status")
        for page in pages.values()
        if isinstance(page, dict) and isinstance(page.get("sort"), dict)
    ]
    return bool(statuses) and all(status != "unsupported" for status in statuses)


def _kind_sources(
    store: RunJobStore, run_id: str, outputs: Mapping[str, object], kinds: list[str]
) -> tuple[list[KindSource], dict[str, dict[str, object]]]:
    """Separate missing outputs from readable kinds before paging, filtering or sorting."""
    missing: dict[str, dict[str, object]] = {}
    available = [name.removeprefix("artifacts_") for name in sorted(outputs) if name.startswith("artifacts_")]
    sources = []
    for item in [item for item in kinds if item in available] if kinds else available:
        name = f"artifacts_{item}"
        try:
            sources.append(KindSource(item, store.read_output(run_id, name), store.output_path(run_id, name)))
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="처리 작업 출력을 찾을 수 없습니다") from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            if len(kinds) == 1:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            # WHY: without the header even the recorded count is unknown; do not infer zero or guess a JSONL filename.
            missing[item] = {
                "artifacts": [], "records_status": "missing-output", "record_count": None, "matched": None,
                "pagination": {"returned": 0, "has_more": False, "truncated": True},
            }
    return sources, missing


def _include_missing_outputs(page: dict[str, object], missing: dict[str, dict[str, object]]) -> dict[str, object]:
    if missing:
        page["artifacts"].update(missing)
        page["cross_kind"].update(missing_kinds=list(missing), matched=None, record_count=None, truncated=True)
    return page


def time_sorted_across_kinds(
    store: RunJobStore,
    run_id: str,
    outputs: Mapping[str, object],
    filters: ArtifactFilters,
    join: FlagsJoin,
    *,
    kinds: list[str],
    order: str,
    offset: int,
    limit: int,
) -> dict[str, object]:
    """The matches of several kinds in one time order (``artifact_sort_merged``), as a ``cross_kind`` page with ``sort``.

    ``unreadable_rows`` counts recorded rows the files no longer give: what they held is unknown, so ``matched`` is no total.
    ``building`` pages have no rows; an ``unsupported`` sort answers in record order with the reason."""
    sources, missing = _kind_sources(store, run_id, outputs, kinds)
    try:
        state, indexes = merged_states(run_id, sources, EvidenceFileTimes.of_run(get_job(store, run_id).summary, run_id))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    allowed: list[set[int] | None] = [None] * len(sources)
    undecided = 0
    if state.status == "ready":
        try:
            listings = [_listed_records(source, filters, join) for source in sources]
            allowed = [records for records, _ in listings]
            undecided = sum(count for _, count in listings)
        except SortUnsupported as exc:
            state = SortState("unsupported", 0.0, reason=str(exc))
    descriptor = sort_descriptor(MERGED_SORT_KEY, order, state)
    if state.status == "unsupported":
        page = _artifacts_across_kinds(
            store, run_id, outputs, filters, join, kinds=kinds, offset=offset, limit=limit, after=None
        )
        page["cross_kind"]["sort"] = descriptor
        return page
    counts = {source.kind: payload_record_count(source.payload) for source in sources}
    rows: dict[str, list[object]] = {source.kind: [] for source in sources}
    listed: list[list[object]] = []
    matched: int | None = None
    unreadable = 0
    if state.status == "ready":
        unreadable = sum(
            max(0, count - (index.total - len(index.invalid))) for count, index in zip(counts.values(), indexes, strict=True)
        )
        key = (run_id, tuple(counts), repr(filters), repr(join.info) if filters.flag_query.filtered else None)
        merged = merged_order(key, indexes, order, allowed)
        rows, listed = merged_page(sources, indexes, merged, offset=offset, limit=limit)
        matched = len(merged[1])
    has_more = matched is not None and offset + len(listed) < matched
    page = {
        "artifacts": {kind: {"artifacts": rows[kind], "record_count": count} for kind, count in counts.items()},
        "cross_kind": {
            "collection": "artifacts",
            "kinds": list(counts),
            "offset": offset,
            "limit": limit,
            "returned": len(listed),
            "order": listed,
            "record_count": sum(counts.values()),
            "matched": None if unreadable else matched,
            "has_more": has_more,
            "next_offset": offset + len(listed) if has_more else None,
            "next_after": None,
            **({"unreadable_rows": unreadable, "truncated": not has_more} if unreadable else {}),
            **({"time_undecided_rows": undecided} if undecided else {}),
            "sort": descriptor,
        },
    }
    return _include_missing_outputs(page, missing)


def _listed_records(source: KindSource, filters: ArtifactFilters, join: FlagsJoin) -> tuple[set[int] | None, int]:
    """Record indices of ``source`` that pass the filters (``None`` when nothing filters its rows), and how many rows
    only their unknown time zone leaves undecided."""
    flag_query = filters.flag_query
    flagged = (
        set(join.require_index().matching(source.kind, flag_query.rule_ids, flag_query.grade)) if flag_query.filtered else None
    )
    if not filters.selects_rows:
        return flagged, 0
    records_path = sort_records_path(source.payload, source.payload_path)
    if records_path is None:
        return set(), 0
    conditions = filters.conditions
    found = kind_matches(
        (
            "artifact-merged",
            source.kind,
            str(source.payload_path),
            filters.path_contains,
            tuple(sorted(filters.artifact_types or ())),
            repr(filters.channels.describe()) if filters.channels is not None else None,
            repr(filters.fields),
            conditions.cache_key() if conditions is not None else None,
            filters.text_tokens,
            filters.shown_revision,
        ),
        records_path,
        payload_profiles(source.payload),
        row_matcher(
            nfc_fold(filters.path_contains) if filters.path_contains else "",
            filters.artifact_types,
            as_channel_filter(filters.channels),
            filters.fields,
            filters.row_filter,
        ),
        sort_max_records(),
    )
    if found is None:
        raise too_many_records(payload_record_count(source.payload), sort_max_records())
    records = set(found.records)
    if flagged is None:
        return records, len(found.undecided)
    return records & flagged, len(flagged.intersection(found.undecided))


def _may_hold(payload: Mapping[str, object], types: frozenset[str] | None) -> bool:
    """Whether the kind has a row of ``types`` by its own per-type counts (yes when it recorded none)."""
    summary = payload.get("summary")
    counted = summary.get("artifact_type_counts") if isinstance(summary, Mapping) else None
    return types is None or not isinstance(counted, Mapping) or not types.isdisjoint(counted)


def _artifacts_across_kinds(
    store: RunJobStore,
    run_id: str,
    outputs: Mapping[str, object],
    filters: ArtifactFilters,
    join: FlagsJoin,
    *,
    kinds: list[str],
    offset: int,
    limit: int,
    after: str | None,
) -> dict[str, object]:
    """The matches of every wanted kind paged as one collection."""
    available, missing = _kind_sources(store, run_id, outputs, kinds)
    sources = [
        (item.kind, item.payload, item.payload_path)
        for item in available
        if _may_hold(item.payload, filters.artifact_types)
    ]
    flag_query, conditions = filters.flag_query, filters.conditions
    rows_for, recorded_for = kind_rows_for_flags(join, flag_query) if flag_query.filtered else (None, None)
    try:
        page = filter_across_kinds(
            sources,
            path_contains=filters.path_contains,
            artifact_types=filters.artifact_types,
            channels=filters.channels,
            offset=offset,
            limit=limit,
            after=after,
            rows_for=rows_for,
            recorded_for=recorded_for,
            extra={
                **({"flags": flag_query.descriptor()} if flag_query.filtered else {}),
                **({"conditions": conditions.describe()} if conditions is not None else {}),
            }
            or None,
            fields=filters.fields,
            row_filter=filters.row_filter,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return _include_missing_outputs(page, missing)
