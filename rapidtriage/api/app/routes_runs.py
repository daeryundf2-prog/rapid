"""Run lifecycle and run-output browsing API routes."""

from __future__ import annotations

import datetime as dt
import functools
import json
import logging
import re
import time
from array import array
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
)
from starlette.concurrency import run_in_threadpool

from ...core import telemetry
from ...core.artifact_profiles import payload_record_count
from ...core.case_db.run_locator import canonical_run_case
from ...core.case_db.search import case_search_hit_type
from ...core.columnar_store import query_columnar_artifact_records
from ...core.e01_lazy import ensure_lazy_trees_below
from ...core.eventlog_channels import ChannelFilter
from ...core.extract import DEFAULT_EXTRACT_MANIFEST_NAME, ExtractError, run_extract
from ...core.extract_zip import ExtractZipError, verified_extract_zip
from ...core.indicators import (
    IndicatorSummaryError,
    build_indicator_ti_enrichment_package,
)
from ...core.jobs import (
    ACTIVE_JOB_STATUSES,
    RunControlConflict,
    RunJob,
    RunJobStore,
    RunOutputDirBusy,
    confined_run_output_dir,
)
from ...core.run.plan import plan_counts_brief
from ...core.visible_capabilities import build_visible_capability_response
from .analyses import run_scope
from .analysis_kinds import cross_case_eligibility
from .artifact_family_chart import FamilySelection, count_artifact_families
from .artifact_filter import (
    FILES_COLLECTIONS,
    annotate_page_counts,
    field_matching_records,
    files_page_base,
    filter_across_kinds,
    filter_artifact_page,
    filter_files_by_category,
    normalize_channel_filter,
    parse_field_filters,
)
from .artifact_sort import SORT_ORDERS, paginate_sorted_artifact_output
from .case_access import request_case_access
from .case_workspace import checked_local_path, checked_run_summary_path
from .dashboard import (
    build_run_briefing,
    build_run_dashboard,
    notes_output_dir,
    read_case_notes,
    write_case_notes,
)
from .evidence_sort import timeline_order
from .files_ntfs import join_files_page, ntfs_si_modified_resolver
from .finished_runs import get_finished_job
from .fs_tree import (
    FS_INDEX_CACHE,
    build_fs_index,
    files_output_key,
    files_restriction,
    files_roots,
    parse_bool,
    parse_folder_path,
    parse_special,
    special_restriction,
    stable_files_payload,
)
from .helpers import (
    allowed_source_roots,
    default_case_path,
    direct_read_stats_payload,
    enrich_summary_counts,
    get_job,
    get_job_payload,
    get_named_output,
    get_output_path,
    read_run_artifacts_for_capabilities,
    run_not_finished_message,
    run_output_dir_or_none,
    run_progress_payload,
    served_run_output_dir,
    server_actor,
    validate_run_evidence_source,
)
from .json_rows import (
    PREFETCH_ROWS_MAX,
    JsonLayoutError,
    JsonRowIndex,
    LazyRows,
    PrefetchedRows,
    StaleIndexError,
    file_revision,
    large_output_index,
)
from .list_view import parse_view, project_artifact_row, project_page
from .models import (
    RunCaseNotesRequest,
    RunCreateRequest,
    RunExtractRequest,
    RunImportRequest,
    RunRetryRequest,
)
from .pagination import (
    DEFAULT_PAGE_LIMIT,
    DOCS_MATCHED_REQUIRES_ALL,
    MAX_PAGE_LIMIT,
    docs_page,
    paginate_artifact_output,
    paginate_payload,
    with_record_index,
)
from .query_filters import strict_query_filters, with_applied_filters
from .row_conditions import (
    MATCH_CACHE,
    RowConditions,
    event_family,
    matched_indices,
    needs_ntfs_time,
    output_stamp,
    parse_row_conditions,
    rows_at,
    rows_page,
)
from .run_inputs import check_retry_paths, run_request_from_body
from .run_wait import RunWaits
from .runops import (
    build_run_output_preview,
    build_run_viewer_workflow_validation,
)
from .search_index_service import search_index_available
from .text_filter import (
    combine_predicates,
    file_row_extension,
    filter_indexed_rows,
    nfc_fold,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)
from .timeline_hist import (
    MAX_FAMILY_ROWS,
    MAX_SOURCE_ROWS,
    build_timeline_histogram,
    histogram_page_rows,
)
from .tree import build_run_issues, build_run_tree, live_run_block
from .triage_flags import (
    FlagQuery,
    FlagsJoin,
    filter_files_rows,
    flag_rows_source,
    flags_join,
    is_flags_sort,
    kind_rows_for_flags,
    mark_flag_page,
    parse_flag_query,
)

LOGGER = logging.getLogger(__name__)
ACTIVE_RUN_STATUSES = frozenset({"queued", "running"})
# Runs whose list row carries ``progress`` (interrupted: the last plan state).
PROGRESS_RUN_STATUSES = frozenset({"queued", "running", "interrupted"})
CURRENT_TASKS_MAX = 3
EXTRACT_ZIP_MAX_BYTES = 2 * 1024 * 1024 * 1024
EXTRACT_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSE_FLAGS = frozenset({"", "0", "false", "no", "off"})


def _flag_param(name: str, raw: str | None) -> bool:
    text = (raw or "").strip().lower()
    if text in _TRUE_FLAGS:
        return True
    if text in _FALSE_FLAGS:
        return False
    raise HTTPException(status_code=422, detail=f"{name} 값은 1 또는 0이어야 합니다")


def row_conditions_or_422(
    *,
    time_from: str | None,
    time_to: str | None,
    weekday: list[str],
    hours: str | None,
    offhours: str | None,
    tz: str | None,
    partial: str | None,
    content: list[str],
    geo: str | None = None,
    family: list[str] | None = None,
    error_prefix: str = "",
) -> RowConditions | None:
    """``from``/``to``/``weekday``/``hours``/``offhours``/``tz``/``partial``/``content``/``geo``/``family`` -> conditions (Korean 422)."""
    try:
        return parse_row_conditions(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=_flag_param("offhours", offhours),
            tz=tz,
            partial=_flag_param("partial", partial),
            content=content,
            geo=geo,
            family=family or (),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"{error_prefix}{exc}")


GEO_ARTIFACTS_ONLY = (
    "geo(위치 상자) 조건은 아티팩트 목록(/artifacts)에서만 쓸 수 있습니다 — 파일·타임라인 행에는 좌표가 없습니다"
)


def reject_geo(geo: str | None) -> None:
    """``/files`` and ``/timeline`` take no ``geo`` (the console sends it to ``/artifacts`` only)."""
    if geo is not None and geo.strip():
        raise HTTPException(status_code=422, detail=GEO_ARTIFACTS_ONLY)


def _echo_conditions(page: dict[str, object], conditions: RowConditions | None) -> dict[str, object]:
    """Report the applied row conditions in a filtered page's ``pagination`` (``conditions``)."""
    pagination = page.get("pagination")
    if conditions is not None and isinstance(pagination, dict):
        pagination["conditions"] = conditions.describe()
    return page


def compact_run_progress(progress: Mapping[str, object] | None) -> dict[str, object] | None:
    """Stage, provider counts, and running provider kinds from run progress.

    Run plan (P2 §3.4): ``plan_counts`` (group/task totals and task counts by
    status), ``heartbeat_at``, ``live``/``stale`` and ``current`` (up to three
    running tasks with ``rows_so_far``).
    """
    if not isinstance(progress, Mapping):
        return None
    running = progress.get("running") if isinstance(progress.get("running"), list) else []
    plan = progress.get("plan") if isinstance(progress.get("plan"), Mapping) else None
    current: list[dict[str, object]] = []
    if plan is not None:
        for group in plan.get("groups") or []:
            for task in (group.get("tasks") or []) if isinstance(group, Mapping) else []:
                if isinstance(task, Mapping) and task.get("status") == "running" and len(current) < CURRENT_TASKS_MAX:
                    current.append(
                        {
                            "task": task.get("id"),
                            "label": task.get("label"),
                            "group": group.get("id"),
                            "group_label": group.get("label"),
                            "rows_so_far": int(task.get("rows_so_far") or 0),
                            "started_at": task.get("started_at"),
                        }
                    )
    return {
        "status": progress.get("status"),
        "stage": progress.get("stage"),
        "completed_count": progress.get("completed_count"),
        "total_count": progress.get("total_count"),
        "error_count": progress.get("error_count"),
        "running": [
            str(item.get("kind")) if isinstance(item, Mapping) else str(item)
            for item in running
        ],
        "updated_at": progress.get("updated_at"),
        "heartbeat_at": progress.get("heartbeat_at"),
        "live": bool(progress.get("live")),
        "stale": bool(progress.get("stale")),
        "plan_counts": plan_counts_brief(plan),
        "plan_outcome": plan.get("outcome") if plan is not None else None,
        "current": current,
    }


CAPABILITY_RESPONSE_CACHE_MAX_ENTRIES = 16
_CAPABILITY_RESPONSE_CACHE: dict[tuple[object, ...], dict[str, object]] = {}
# WHY: a timeline output of a full evidence image is larger than the parsed-output cache holds, so each
# histogram request parsed the whole file again. The answer is small and follows the file revision.
TIMELINE_HISTOGRAM_CACHE_MAX_ENTRIES = 32
_TIMELINE_HISTOGRAM_CACHE: dict[tuple[object, ...], dict[str, object]] = {}


def capability_response_cache_key(run_id: str, summary: Mapping[str, object]) -> tuple[object, ...]:
    """Run id plus (path, mtime_ns, size) of every artifacts output and the summary JSON."""
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    stamps: list[tuple[str, int, int]] = []
    for name in sorted(outputs):
        if not (str(name).startswith("artifacts_") or name == "summary"):
            continue
        path = Path(str(outputs[name]))
        try:
            stat = path.stat()
            stamps.append((str(path), stat.st_mtime_ns, stat.st_size))
        except OSError:
            stamps.append((str(path), -1, -1))
    return (run_id, tuple(stamps))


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

    def match(conds: RowConditions) -> array:
        # WHY: Drilldowns into different artifact families share the same timestamp scan.
        # The cached span is read in contiguous runs so indexed rows aren't decoded one at a time.
        base = conds.without_family()
        if conds.family is None or base is None:
            return matched_indices(events, conds.predicate("timeline"), cache_key(conds.cache_key()))
        family = conds.family
        # WHY: Paging one family keeps its timestamp span available for the next drilldown.
        MATCH_CACHE.touch(cache_key(base.cache_key()))
        return MATCH_CACHE.get_or_compute(
            cache_key(conds.cache_key()),
            lambda: (
                index
                for index, row in rows_at(events, match(base))
                if isinstance(row, Mapping) and event_family(row) in family
            ),
        )

    matched = match(conditions) if conditions is not None else None
    if extra_filter is not None:
        if matched is None:
            matched = matched_indices(events, extra_filter, cache_key("extra", extra_key))
        else:
            base_key = conditions.cache_key() if conditions is not None else None
            matched = MATCH_CACHE.get_or_compute(
                cache_key("extra", base_key, extra_key),
                lambda: (
                    index
                    for index, row in rows_at(events, matched)
                    if isinstance(row, Mapping) and extra_filter(row)
                ),
            )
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


def _indexed_page(
    store: RunJobStore,
    run_id: str,
    output_name: str,
    collection: str,
    *,
    offset: int,
    limit: int,
    cursor: str | None,
    placeholders: Sequence[str] = (),
    base: Callable[[dict[str, object]], dict[str, object]] | None = None,
) -> tuple[dict[str, object], JsonRowIndex] | None:
    """Unfiltered page of ``collection`` read through the row index of a large output.

    ``None`` when the output is small enough for the parsed-output cache, has no index
    (``json_rows``) or ``limit`` asks for the whole payload: the caller pages the parsed
    payload. The page equals ``paginate_payload`` over the parsed payload (same key order).
    """
    if limit <= 0:
        return None
    try:
        index = large_output_index(get_output_path(store, run_id, output_name))
    except OSError:
        index = None
    total = index.count(collection) if index is not None else None
    if index is None or (total is None and collection in index.keys()):
        return None  # no index, or the collection is not an array: page the parsed payload
    try:
        payload = index.payload_with_placeholders([collection, *placeholders])
        page = paginate_payload(
            base(payload) if base is not None else payload,
            collection,
            offset=offset,
            limit=limit,
            cursor=cursor,
            row_window=(lambda start, count: index.rows(collection, start, start + count)) if total else (lambda _start, _count: []),
            window_total=total or 0,
        )
    except JsonLayoutError:
        LOGGER.info("row index of %s is stale; parsing the whole output", output_name)
        return None
    return page, index


def _artifacts_list_view(response: dict[str, object]) -> dict[str, object]:
    pages = response.get("artifacts")
    if isinstance(pages, dict):
        response["artifacts"] = {
            kind: project_page(page, "artifacts", project_artifact_row) if isinstance(page, dict) else page
            for kind, page in pages.items()
        }
    return response


def _files_path_restriction(
    payload: Mapping[str, object],
    full_payload: Callable[[], Mapping[str, object]],
    key: tuple[object, ...] | None,
    collection: str,
    path_prefix: str | None,
    recursive: str | None,
    special: str | None,
) -> tuple[Sequence[int] | None, dict[str, object] | None]:
    """Row positions of the fs-tree folder / special node (``None`` = no such filter).

    ``payload`` needs only the output's top-level values; ``full_payload`` (with the rows)
    is read only when the fs-tree index of this files revision is not built yet."""
    wanted_special = parse_special(special)
    if path_prefix is None and wanted_special is None:
        if recursive is not None and recursive.strip():
            raise HTTPException(status_code=422, detail="recursive는 path_prefix와 함께 써야 합니다")
        return None, None
    deep = parse_bool(recursive, "recursive")
    restrict: Sequence[int] | None = None
    folder: str | None = None
    assert key is not None  # WHY: Folder row identity depends on the output revision in the scoped payload's key.
    index = FS_INDEX_CACHE.get_or_build(key, lambda: build_fs_index(key, full_payload()))
    if path_prefix is not None:
        parts = parse_folder_path(path_prefix, files_roots(payload))
        restrict = files_restriction(index, collection, parts, recursive=deep)
        folder = "/".join(parts)
    if wanted_special is not None:
        special_rows = special_restriction(index, collection, wanted_special)
        restrict = special_rows if restrict is None else sorted(set(restrict).intersection(special_rows))
    return restrict, {"path": folder, "recursive": deep, "special": wanted_special, "rows": len(restrict or [])}


def _files_record_index(page: Mapping[str, object], collection: str, limit: int) -> dict[str, object]:
    """An unfiltered files page whose rows carry ``record_index`` (position in that list of
    rapidtriage-files.json, locator ``/<scope>/<n>``)."""
    page = dict(page)
    pagination = page.get("pagination") if limit > 0 and isinstance(page.get("pagination"), dict) else {}
    rows = page.get(collection) if isinstance(page.get(collection), list) else []
    page[collection] = with_record_index(rows, int(pagination.get("offset") or 0))
    return page


def _files_page_tail(
    store: RunJobStore,
    run_id: str,
    page: dict[str, object],
    collection: str,
    candidates: Sequence[object],
    inventory: Sequence[object] | None,
    join: FlagsJoin,
) -> dict[str, object]:
    """Counts, NTFS join and flags of a ``GET /files`` page (``candidates``/``inventory`` = full lists)."""
    page["scope"] = collection
    page["candidate_count"] = len(candidates)
    page["inventory_count"] = len(inventory) if inventory is not None else None
    if inventory is None:
        page["inventory_note"] = (
            "이 처리 작업의 files 출력에 inventory가 없습니다(parser-quality r2 이전 처리 작업이거나 inventory 기록 비활성). "
            "선택 범주 밖 파일(기타 포함)은 후보 목록에 없습니다."
        )
    try:
        run = run_scope(store, run_id, require_ready=False)
    except HTTPException:
        run = None  # no usable output dir: serve the rows without the NTFS join
    # Volume-prefix detection samples the scope's own full list.
    joined = join_files_page(run, page, (inventory or []) if collection == "inventory" else candidates, collection=collection)
    if isinstance(joined.get(collection), list):
        joined[collection] = join.attach(joined[collection], f"files:{collection}")
    joined["flags_join"] = dict(join.info)
    return joined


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
        (lambda row: nfc_fold(row.get("event_type")) in wanted_event_types) if wanted_event_types else None,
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
    def row_filter(self) -> Callable[[Mapping[str, object]], bool] | None:
        """The row conditions and text query as one predicate."""
        tokens = self.text_tokens
        return combine_predicates(
            self.conditions.predicate("artifacts") if self.conditions is not None else None,
            (lambda row: row_matches_text(row, tokens, collection="artifacts")) if tokens else None,
        )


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
    """``sort`` / ``order`` -> (key, direction); a sort needs exactly one kind (400)."""
    sort_key = sort.strip() if sort and sort.strip() else None
    sort_order = (order or "").strip().lower() or None
    if not sort_key:
        return None, "asc"
    head, _, suffix = sort_key.rpartition(":")
    if head and suffix.lower() in SORT_ORDERS:
        sort_key = head
        sort_order = sort_order or suffix.lower()
    if len(wanted_kinds) != 1:
        raise HTTPException(status_code=400, detail="sort requires exactly one kind")
    sort_order = sort_order or "asc"
    if sort_order not in SORT_ORDERS:
        raise HTTPException(status_code=400, detail="order must be asc or desc")
    return sort_key, sort_order


def _matching_records(
    store: RunJobStore, run_id: str, output_name: str, payload: dict[str, object], filters: ArtifactFilters
) -> set[int]:
    """Record indices passing the field filters and ``row_filter``, cached per output revision."""
    payload_path = get_output_path(store, run_id, output_name)
    conditions, text_tokens = filters.conditions, filters.text_tokens
    cache_key = (
        (
            "artifacts-sort",
            run_id,
            output_name,
            output_stamp(payload_path, payload.get("records_path")),
            repr(filters.fields),
            conditions.cache_key() if conditions is not None else None,
            text_tokens,
        )
        if conditions is not None or text_tokens is not None
        else None
    )
    return set(
        MATCH_CACHE.get_or_compute(
            cache_key,
            functools.partial(
                field_matching_records,
                payload,
                payload_path=payload_path,
                fields=filters.fields,
                row_filter=filters.row_filter,
            ),
        )
    )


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
    if filters.fields or filters.row_filter is not None:
        # The sort index has no field filter / row conditions: narrow it to the matching records.
        matching = _matching_records(store, run_id, output_name, payload, filters)
        allowed_records = matching if allowed_records is None else allowed_records & matching
    page = paginate_sorted_artifact_output(
        payload,
        run_id=run_id,
        kind=kind,
        payload_path=get_output_path(store, run_id, output_name),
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
    )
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
    payloads: dict[str, dict[str, object]] = {}
    pages: dict[str, dict[str, object]] = {}
    for name in sorted(outputs):
        if not name.startswith("artifacts_"):
            continue
        kind = name.removeprefix("artifacts_")
        if wanted_kinds and kind not in wanted_kinds:
            continue
        try:
            payload = payloads[kind] = store.read_output(run_id, name)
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
                pages[kind] = paginate_artifact_output(
                    payload,
                    payload_path=get_output_path(store, run_id, name),
                    offset=offset,
                    limit=limit,
                    cursor=cursor,
                )
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
    for kind, page in pages.items():
        if isinstance(page, dict):
            annotate_page_counts(page, payloads[kind], filtered=filters.filtered)
    return pages


def _sort_supported(pages: Mapping[str, Mapping[str, object]]) -> bool:
    statuses = [
        page["sort"].get("status")
        for page in pages.values()
        if isinstance(page, dict) and isinstance(page.get("sort"), dict)
    ]
    return bool(statuses) and all(status != "unsupported" for status in statuses)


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
    available = [name.removeprefix("artifacts_") for name in sorted(outputs) if name.startswith("artifacts_")]
    ordered = [item for item in kinds if item in available] if kinds else available
    sources = []
    for item in ordered:
        name = f"artifacts_{item}"
        try:
            sources.append((item, store.read_output(run_id, name), get_output_path(store, run_id, name)))
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))
    flag_query, conditions = filters.flag_query, filters.conditions
    try:
        return filter_across_kinds(
            sources,
            path_contains=filters.path_contains,
            artifact_types=filters.artifact_types,
            channels=filters.channels,
            offset=offset,
            limit=limit,
            after=after,
            rows_for=kind_rows_for_flags(join, flag_query) if flag_query.filtered else None,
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


@dataclass(frozen=True)
class FilesQuery:
    """One parsed ``GET /files`` request."""

    collection: str
    categories: frozenset[str]
    flag_query: FlagQuery
    conditions: RowConditions | None
    extensions: frozenset[str] | None
    text_tokens: tuple[str, ...] | None
    path_prefix: str | None
    recursive: str | None
    special: str | None
    offset: int
    limit: int
    cursor: str | None

    @property
    def by_folder(self) -> bool:
        return self.path_prefix is not None or self.special is not None

    @property
    def filters_rows(self) -> bool:
        """Whether a condition, extension, text or flag filter has to look at the rows."""
        return (
            self.flag_query.active
            or self.conditions is not None
            or self.extensions is not None
            or self.text_tokens is not None
        )

    @property
    def unfiltered(self) -> bool:
        return not (
            self.filters_rows or self.categories or self.by_folder or (self.recursive and self.recursive.strip())
        )


def files_page(store: RunJobStore, run_id: str, query: FilesQuery) -> dict[str, object]:
    """The ``GET /files`` page of ``query``; an output rewritten while its row index is read is parsed whole."""
    # Same errors as reading the output (404 / 409 / 403), without parsing it.
    get_output_path(store, run_id, "files")
    join = flags_join(run_output_dir_or_none(get_job(store, run_id)))
    if query.unfiltered:
        indexed = _indexed_page(
            store,
            run_id,
            "files",
            query.collection,
            offset=query.offset,
            limit=query.limit,
            cursor=query.cursor,
            placeholders=FILES_COLLECTIONS,
            base=lambda payload: files_page_base(payload, query.collection),
        )
        if indexed is not None:
            # Large output: the page came from the row index; the full lists stay unparsed.
            page, index = indexed
            try:
                page = _files_record_index(page, query.collection, query.limit)
                return _files_page_tail(store, run_id, page, query.collection, *_indexed_lists(index), join)
            except StaleIndexError:
                LOGGER.info("files of run %s changed while read through its row index; parsing them whole", run_id)
    try:
        return _files_listing(store, run_id, query, join, use_index=True)
    except StaleIndexError:
        LOGGER.info("files of run %s changed while read through its row index; parsing them whole", run_id)
        return _files_listing(store, run_id, query, join, use_index=False)


def _indexed_lists(index: JsonRowIndex) -> tuple[LazyRows, LazyRows | None]:
    """The candidate and inventory lists of a large files output, read through its row index."""
    return LazyRows(index, "candidates"), LazyRows(index, "inventory") if index.count("inventory") is not None else None


def _list_rows(payload: Mapping[str, object], collection: str) -> list[object]:
    rows = payload.get(collection)
    return rows if isinstance(rows, list) else []


def _files_listing(
    store: RunJobStore, run_id: str, query: FilesQuery, join: FlagsJoin, *, use_index: bool
) -> dict[str, object]:
    """A ``GET /files`` page other than the unfiltered row-index page; with ``use_index`` a
    folder / special node of a large output reads its rows through the row index (a row index
    gone stale meanwhile raises :class:`StaleIndexError`: the caller retries without it)."""
    collection, offset, limit = query.collection, query.offset, query.limit
    # A folder / special node of a large output: its rows are read through the row index.
    big = (
        large_output_index(get_output_path(store, run_id, "files"))
        if use_index and limit > 0 and query.by_folder and not query.filters_rows
        else None
    )
    if big is not None and big.count(collection) is None:
        big = None
    key = None
    if big is not None:
        payload = big.payload_with_placeholders(FILES_COLLECTIONS)
        key = files_output_key(run_id, big.path, big.revision)
    elif query.by_folder:
        key, payload = stable_files_payload(store, run_id)
    else:
        payload = get_named_output(store, run_id, "files")
    restrict, path_filter = _files_path_restriction(
        payload,
        (lambda: {**payload, **{name: LazyRows(big, name) for name in FILES_COLLECTIONS if big.count(name) is not None}})
        if big is not None
        else (lambda: payload),
        key,
        collection,
        query.path_prefix,
        query.recursive,
        query.special,
    )
    # WHY: The page offset applies directly to the ordered folder index only when no category or other filter needs to scan the selection.
    prefetch = restrict
    if big is not None and restrict is not None and not query.categories:
        prefetch = restrict[offset : offset + limit]
    if big is not None and (prefetch is None or len(prefetch) > PREFETCH_ROWS_MAX):
        current, payload = stable_files_payload(store, run_id)
        if current != key:
            raise StaleIndexError("files changed while applying a folder filter")
        big = None
    row_filter = _files_row_filter(store, run_id, query, payload)
    if query.flag_query.active or restrict is not None:
        rows: Sequence[object] = (
            PrefetchedRows(big, collection, prefetch or ()) if big is not None else _list_rows(payload, collection)
        )
        page = _selected_files_page(payload, rows, query, join, restrict, row_filter)
        if path_filter is not None:
            page["path_filter"] = path_filter
        _echo_conditions(page, query.conditions)
    elif query.categories or row_filter is not None:
        page = _echo_conditions(
            filter_files_by_category(
                payload, query.categories, offset=offset, limit=limit, collection=collection, row_filter=row_filter
            ),
            query.conditions,
        )
    else:
        page = _files_record_index(
            paginate_payload(files_page_base(payload, collection), collection, offset=offset, limit=limit, cursor=query.cursor),
            collection,
            limit,
        )
    if big is not None:
        candidates, inventory = _indexed_lists(big)
    else:
        candidates = _list_rows(payload, "candidates")
        inventory = payload.get("inventory") if isinstance(payload.get("inventory"), list) else None
    return _files_page_tail(store, run_id, page, collection, candidates, inventory, join)


def _files_row_filter(
    store: RunJobStore, run_id: str, query: FilesQuery, payload: Mapping[str, object]
) -> Callable[[Mapping[str, object]], bool] | None:
    """The row conditions, extensions and text query as one predicate (``None`` when none is set)."""
    conditions, extensions, text_tokens = query.conditions, query.extensions, query.text_tokens
    condition_filter = None
    if conditions is not None:
        rows = _list_rows(payload, query.collection)
        ntfs_time = None
        if conditions.uses_time and any(needs_ntfs_time(row) for row in rows):
            # Acquisition copies take their time from the NTFS join: resolve it per row while
            # filtering (only when the join is "joined") instead of joining the whole list.
            try:
                time_scope = run_scope(store, run_id, require_ready=False)
            except HTTPException:
                time_scope = None
            ntfs_time = ntfs_si_modified_resolver(time_scope, rows) if time_scope is not None else None
        condition_filter = conditions.predicate("files", ntfs_time)
    return combine_predicates(
        condition_filter,
        (lambda row: file_row_extension(row) in extensions) if extensions else None,
        (lambda row: row_matches_text(row, text_tokens, collection="files")) if text_tokens else None,
    )


def _selected_files_page(
    payload: Mapping[str, object],
    rows: Sequence[object],
    query: FilesQuery,
    join: FlagsJoin,
    restrict: Sequence[int] | None,
    row_filter: Callable[[Mapping[str, object]], bool] | None,
) -> dict[str, object]:
    """The page of a flag query and/or a folder / special node (``restrict``: its row positions)."""
    collection, flag_query = query.collection, query.flag_query
    page_rows, pagination = filter_files_rows(
        rows,
        collection=collection,
        join=join,
        query=flag_query,
        categories=query.categories or None,
        offset=query.offset,
        limit=query.limit,
        restrict=restrict,
        row_filter=row_filter,
    )
    page = files_page_base(payload, collection)
    page[collection] = page_rows
    page["record_count"] = len(rows)
    page["matched"] = pagination["matched"]
    page["pagination"] = pagination
    if flag_query.active:
        mark_flag_page(
            page,
            flag_query,
            record_count=len(rows),
            other_filters=bool(query.categories or query.conditions or row_filter) or restrict is not None,
        )
    return page


def _extract_items(
    request: RunExtractRequest, roots: Sequence[Path]
) -> tuple[list[dict[str, object]], dict[str, list[dict[str, str]]]]:
    """The files to extract and the selected records per file; a path outside ``roots`` is a 403."""
    items: list[dict[str, object]] = []
    requested: dict[str, list[dict[str, str]]] = {}
    if sum(len(row.requested_records) for row in request.rows) > 10000:
        raise HTTPException(status_code=422, detail="선택 행은 한 번에 10,000개까지 가능합니다.")
    for row in request.rows:
        try:
            resolved = Path(row.path).expanduser().resolve()
        except OSError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not any(resolved.is_relative_to(root) for root in roots):
            raise HTTPException(
                status_code=403,
                detail=f"path is outside the run's allowed source roots: {row.path}",
            )
        item: dict[str, object] = {"path": str(resolved)}
        if row.requested_records:
            requested.setdefault(str(resolved), []).extend(r.model_dump() for r in row.requested_records)
        if row.locator:
            item["locator"] = row.locator
        items.append(item)
    return items, requested


def extract_rows(store: RunJobStore, run_id: str, request: RunExtractRequest) -> dict[str, Any]:
    """Copy the selected rows' source files into a new ``<output>/extract/<name>`` folder."""
    job = get_finished_job(store, run_id)
    output_dir = served_run_output_dir(job)
    roots = allowed_source_roots(job.summary, job=job)
    items, requested = _extract_items(request, roots)
    name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    if request.output_name:
        if not EXTRACT_NAME_PATTERN.fullmatch(request.output_name):
            raise HTTPException(
                status_code=400,
                detail="output_name may only contain letters, digits, '.', '_' and '-'",
            )
        name = f"{request.output_name}-{name}"
    target = output_dir / "extract" / name
    run_request = job.request
    try:
        manifest = run_extract(
            output_dir,
            target,
            payload={"command": "files", "candidates": items},
            read_only=bool(run_request and run_request.read_only),
            max_extract_size_bytes=int(run_request.max_extract_size_bytes) if run_request else 0,
            max_file_count=int(run_request.max_file_count) if run_request else 0,
        )
    except ExtractError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except OSError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    if requested:
        manifest["run_id"] = run_id
        manifest["case_id"] = canonical_run_case(job.summary, run_id)[1]
        manifest["requested_records_basis"] = "client selection, not verified source offsets; whole files"
        for entry in [*manifest["entries"], *manifest["skipped"]]:
            entry["requested_records"] = requested.get(entry["original_path"], [])
    # Who exported originals (the server's actor; GAP-5); the manifest is the export's record.
    manifest["requested_by"] = server_actor() or "local-user"
    (target / DEFAULT_EXTRACT_MANIFEST_NAME).write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    manifest["name"] = name
    manifest["download_url"] = f"/api/runs/{run_id}/extract/{name}/file"
    return manifest


def register_lifecycle_routes(router: APIRouter, store: RunJobStore, run_waits: RunWaits) -> None:
    """Create, import, list, read, remove, cancel and retry runs."""

    @router.post("/api/runs", status_code=202)
    async def create_run(request: RunCreateRequest) -> dict[str, Any]:
        def queue_run() -> str:
            run_request = run_request_from_body(request)
            validate_run_evidence_source(run_request.approved_root or run_request.root, run_request.approved_inputs)
            try:
                return store.submit(run_request, owner=server_actor()).run_id
            except RunOutputDirBusy as exc:
                raise HTTPException(status_code=409, detail=str(exc))

        run_id = await run_in_threadpool(queue_run)
        if request.wait:
            await run_waits.wait(store, run_id)
        # Read after the wait: a run that ended right after the cap is reported as ended (PR #89 review P3).
        payload = await run_in_threadpool(lambda: store.get(run_id).to_dict(include_summary=request.wait))
        if request.wait:
            payload["wait_timed_out"] = payload["status"] in ACTIVE_JOB_STATUSES
        return payload


    @router.post("/api/runs/import", status_code=201)
    def import_run(request: RunImportRequest) -> dict[str, Any]:
        # Output roots only: an imported run's folder is written to (extract,
        # notes, reports, analyses), so it may never be an evidence folder. The
        # summary file inside it is checked too and read bounded (audit 1129 #4).
        summary_path = checked_run_summary_path(request.output_dir, label="가져올 처리 작업 출력 폴더")
        try:
            job = store.import_completed_run(summary_path, owner=server_actor())
        except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # WHY: an imported run's on-demand E01 tree reads its evidence from the image only while a
        # provider serves it; server startup starts one per stored run, an import starts its own.
        output_dir = job.output_dir()
        if output_dir is not None and output_dir.is_dir():
            ensure_lazy_trees_below(output_dir)
        return job.to_dict(include_summary=True)


    @router.get("/api/runs")
    def list_runs(request: Request) -> dict[str, Any]:
        runs = []
        access = request_case_access(request)
        for job in store.list():
            if access is not None and job.run_id not in access.listed_runs:
                continue
            row = job.to_dict()
            # Cross-case dialog filter (plan P1 §3.2 cross-case): one stat, no DB open.
            row.update(cross_case_eligibility(job))
            row["search_index_available"] = search_index_available(job)
            if job.status in PROGRESS_RUN_STATUSES:
                # Compact live progress for the run card (full payload on
                # GET /api/runs/{run_id}); finished runs skip the file read.
                row["progress"] = compact_run_progress(run_progress_payload(job))
            direct_read = direct_read_stats_payload(job)
            if direct_read is not None:
                row["direct_read"] = direct_read
            runs.append(row)
        return {"runs": runs}


    @router.get("/api/runs/{run_id}")
    def get_run(run_id: str) -> dict[str, Any]:
        payload = get_job_payload(store, run_id, include_summary=True)
        # Live per-provider progress (rapidtriage-run-progress.json); null
        # until the run has written it.
        job = get_job(store, run_id, allow_unconfined_import=True)
        payload["progress"] = run_progress_payload(job)
        payload.update(cross_case_eligibility(job))
        payload["search_index_available"] = search_index_available(job)
        direct_read = direct_read_stats_payload(job)
        if direct_read is not None:
            payload["direct_read"] = direct_read
        return payload


    @router.delete("/api/runs/{run_id}", status_code=204)
    def delete_run(run_id: str) -> None:
        """Removes the run from the list (its folder stays); the store records who removed it.

        409 while the run is queued/running (its status and output folder claim stay)."""
        try:
            store.remove(run_id, actor=server_actor())
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))


    @router.post("/api/runs/{run_id}/cancel")
    def cancel_run(run_id: str) -> dict[str, Any]:
        """"모두 취소" (= ``plan/control`` ``cancel_all``); the response adds the current ``plan``."""
        try:
            payload = store.cancel(run_id, by=server_actor()).to_dict(include_summary=True)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RunControlConflict as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["plan"] = store.plan_view(run_id)
        return payload


    @router.post("/api/runs/{run_id}/retry", status_code=202)
    def retry_run(run_id: str, body: RunRetryRequest | None = None) -> dict[str, Any]:
        """Run a failed/cancelled/interrupted run again; ``{resume: true}`` = "이어서 실행" (completed tasks reused).

        A fresh retry writes a new output folder (``<folder>-retry-<id>`` next to an explicit one);
        409 (Korean) while another queued/running run writes into the target folder."""
        resume = bool(body.resume) if body is not None else False
        checked_request = check_retry_paths(
            get_job(store, run_id),
            resume=resume,
            lookup=lambda previous_id: next((item for item in store.list() if item.run_id == previous_id), None),
        )
        try:
            payload = store.retry(run_id, resume=resume, owner=server_actor(), checked_request=checked_request).to_dict(include_summary=True)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        payload["retry_mode"] = "resume" if resume else "fresh"
        return payload


def register_result_routes(router: APIRouter, store: RunJobStore) -> None:
    """Summary, capabilities and the raw output files of a run."""

    @router.get("/api/runs/{run_id}/summary")
    def get_run_summary(run_id: str) -> dict[str, object]:
        job = get_finished_job(store, run_id)
        try:
            case_path = default_case_path(store, run_id)
        except HTTPException:
            case_path = None
        return enrich_summary_counts(job.summary, case_path=case_path)


    @router.get("/api/runs/{run_id}/capabilities")
    def get_run_capabilities(run_id: str) -> dict[str, object]:
        job = get_finished_job(store, run_id)
        # Completed run outputs are immutable; reuse the response until any
        # artifacts output (or the summary) changes on disk.
        cache_key = capability_response_cache_key(run_id, job.summary)
        cached = _CAPABILITY_RESPONSE_CACHE.get(cache_key)
        if cached is not None:
            return cached
        response = build_visible_capability_response(
            run_summary=job.summary,
            artifacts=read_run_artifacts_for_capabilities(store, run_id, job.summary),
        )
        if len(_CAPABILITY_RESPONSE_CACHE) >= CAPABILITY_RESPONSE_CACHE_MAX_ENTRIES:
            _CAPABILITY_RESPONSE_CACHE.pop(next(iter(_CAPABILITY_RESPONSE_CACHE)))
        _CAPABILITY_RESPONSE_CACHE[cache_key] = response
        return response


    @router.get("/api/runs/{run_id}/viewer-workflow-validation")
    def get_run_viewer_workflow_validation(run_id: str) -> dict[str, object]:
        job = get_finished_job(store, run_id)
        return build_run_viewer_workflow_validation(store, run_id, job.summary)


    @router.get("/api/runs/{run_id}/outputs/{output_name}")
    def get_run_output(run_id: str, output_name: str) -> dict[str, object]:
        try:
            return store.read_output(run_id, output_name)
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업 출력을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/preview")
    def preview_run_output(run_id: str, output_name: str) -> dict[str, object]:
        path = get_output_path(store, run_id, output_name)
        return build_run_output_preview(run_id=run_id, output_name=output_name, output_path=path)


    @router.get("/api/runs/{run_id}/output-files")
    def get_run_output_files(run_id: str) -> dict[str, object]:
        try:
            return {"files": store.output_files(run_id)}
        except KeyError:
            raise HTTPException(status_code=404, detail="처리 작업을 찾을 수 없습니다")
        except RuntimeError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))


    @router.get("/api/runs/{run_id}/outputs/{output_name}/file")
    def download_run_output(run_id: str, output_name: str) -> FileResponse:
        path = get_output_path(store, run_id, output_name)
        return FileResponse(path, filename=path.name)


def register_overview_routes(router: APIRouter, store: RunJobStore) -> None:
    """Tree, dashboard, briefing, case notes and issues of a run."""

    @router.get("/api/runs/{run_id}/tree")
    def get_run_tree(run_id: str) -> dict[str, object]:
        return build_run_tree(store, run_id)


    @router.get("/api/runs/{run_id}/dashboard")
    def get_run_dashboard(run_id: str) -> dict[str, object]:
        """접수 dashboard: run profile keywords, evidence source + partitions, export history."""
        return build_run_dashboard(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/briefing")
    def get_run_briefing(run_id: str) -> dict[str, object]:
        """접수 브리핑: 특이사항·처리 문제 집계를 한국어 한 줄씩 요약(새 파싱 없음)."""
        return build_run_briefing(store, run_id, get_job(store, run_id))


    @router.get("/api/runs/{run_id}/case-notes")
    def get_run_case_notes(run_id: str) -> dict[str, object]:
        job = get_job(store, run_id)
        return {"run_id": run_id, **read_case_notes(notes_output_dir(job))}


    @router.put("/api/runs/{run_id}/case-notes")
    def put_run_case_notes(run_id: str, request: RunCaseNotesRequest) -> dict[str, object]:
        job = get_job(store, run_id)
        try:
            saved = write_case_notes(
                notes_output_dir(job),
                examiner=request.examiner.strip(),
                summary=request.summary.strip(),
                updated_by=server_actor(),
            )
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc))
        return {"run_id": run_id, **saved}


    @router.get("/api/runs/{run_id}/issues")
    def get_run_issues(run_id: str) -> dict[str, object]:
        return build_run_issues(store, run_id)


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
        (events carry no coordinates). ``family`` (repeatable; timeline only) keeps the events of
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

        ``instants=1`` also reports excluded wall clocks as ``zone_undetermined_events``
        for the console's quick ranges and family overview.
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


def register_indicator_routes(router: APIRouter, store: RunJobStore) -> None:
    """Indicators and their threat-intelligence enrichment."""

    @router.get("/api/runs/{run_id}/indicators")
    def get_run_indicators(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        indicator_type: list[str] = Query(default=[], alias="type"),
        q: str | None = Query(default=None),
        view: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged indicators with optional server-side ``type`` and ``q`` filters."""
        list_view = parse_view(view)
        wanted_types = parse_type_values_or_422(indicator_type, param="type")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "indicators")
        if wanted_types is None and text_tokens is None:
            page = paginate_payload(payload, "indicators", offset=offset, limit=limit, cursor=cursor)
            return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("type")) in wanted_types) if wanted_types else None,
            (lambda row: row_matches_text(row, text_tokens, collection="indicators")) if text_tokens else None,
        )
        assert predicate is not None
        all_rows = payload.get("indicators") if isinstance(payload.get("indicators"), list) else []
        rows, pagination = filter_indexed_rows(
            all_rows, collection="indicators", predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in payload.items() if key != "indicators"}
        page["indicators"] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        return with_applied_filters(project_page(page, "indicators") if list_view else page, applied_filters)


    @router.get("/api/runs/{run_id}/indicators/ti-enrichment")
    def get_run_indicator_ti_enrichment(
        run_id: str,
        ti_feed: list[str] = Query(default=[]),
        include_unmatched: bool = Query(False),
        limit: int = Query(250, ge=1, le=1000),
    ) -> dict[str, object]:
        payload = get_named_output(store, run_id, "indicators")
        try:
            return build_indicator_ti_enrichment_package(
                payload,
                ti_feeds=[
                    Path(checked_local_path(path, label="TI 피드", confine_to_analysis_roots=True)).resolve()
                    for path in ti_feed
                ],
                include_unmatched=include_unmatched,
                limit=limit,
            )
        except IndicatorSummaryError as exc:
            raise HTTPException(status_code=400, detail=str(exc))


def register_artifact_routes(router: APIRouter, store: RunJobStore) -> None:
    """Artifact family counts and artifact rows."""

    @router.get("/api/runs/{run_id}/artifact-family-counts", dependencies=[Depends(strict_query_filters)])
    def get_artifact_family_counts(
        run_id: str,
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Count grid rows by parser catalog family in a completed run, before pagination."""
        job = get_finished_job(store, run_id)
        outputs = job.summary.get("outputs")
        if not isinstance(outputs, dict):
            raise HTTPException(status_code=409, detail="처리 작업의 출력 목록을 찾을 수 없습니다")
        conditions = row_conditions_or_422(
            time_from=time_from, time_to=time_to, weekday=weekday, hours=hours,
            offhours=offhours, tz=tz, partial=partial, content=content, geo=geo,
        )
        return count_artifact_families(store, run_id, outputs, conditions.predicate("artifacts") if conditions else None)


    @router.get("/api/runs/{run_id}/artifacts")
    def get_run_artifacts(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        kind: list[str] = Query(default=[]),
        path_contains: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        order: str | None = Query(default=None),
        locate: int | None = Query(default=None, ge=0),
        artifact_type: list[str] = Query(default=[]),
        catalog_family: list[str] = Query(default=[]),
        after: str | None = Query(default=None),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        browser: list[str] = Query(default=[]),
        service: list[str] = Query(default=[]),
        event_id: list[str] = Query(default=[]),
        record_id: list[str] = Query(default=[]),
        evtx_record_state: list[str] = Query(default=[]),
        logon_type: list[str] = Query(default=[]),
        provider_name: list[str] = Query(default=[]),
        user_name: list[str] = Query(default=[]),
        channel: list[str] = Query(default=[]),
        channel_group: list[str] = Query(default=[]),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Page per-kind artifact rows; every row carries its JSONL ``record_index``.

        ``view=list`` (the console grid) returns lean kind pages (``list_view``): row
        ``details`` without the nested parser profiles / manifests (dropped keys in
        ``details_omitted``) and no report-grade page blocks. The same request without
        ``view`` (e.g. ``kind=<kind>&offset=<record_index>&limit=1``) gives the full row.

        Row conditions (plan r4 §2.3, ``row_conditions``): ``from``/``to`` (inclusive ISO-8601
        bounds on the row time; no offset = ``tz``), ``weekday`` (repeatable or comma-joined
        ``mon``..``sun``), ``hours`` (``HH-HH`` local window, wraps midnight: ``18-09``),
        ``offhours=1`` (업무 외 시간: ``hours`` default ``18-09`` OR ``weekday`` default
        ``sat,sun``), ``tz`` (``UTC`` | ``+09:00`` | IANA name; default UTC), ``partial=1`` (부분
        결과: parser error / truncation / decrypt failure / partial coverage rows), ``content``
        (repeatable: document, image, video, audio, archive, executable, database, mail) and
        ``geo=lat_min,lon_min,lat_max,lon_max`` (rows whose coordinates fall in the box). They
        AND with every other filter, need ``limit > 0``, compose like ``artifact_type``
        (streaming; across kinds when zero or several ``kind`` are given; with ``sort`` the sorted
        index is narrowed to the matching records) and are echoed as ``conditions`` in the
        pagination; a bad value is a 422 with a Korean message.

        ``browser`` / ``service`` (repeatable, exact, case-sensitive) keep only
        rows whose ``details.browser`` / ``details.service`` equals one of the
        values (``browser=ie-edge-legacy``: the WebCacheV01 rows;
        ``service=Slack``: one desktop messenger app). They compose with every
        other filter like ``artifact_type`` (``limit > 0``; an empty, over-long
        or control-character value is a 422 with a Korean message); the
        pagination reports ``fields``. ``/tree`` gives the matching counts
        (``field_type_counts``). The event-log record fields ``event_id``,
        ``record_id``, ``evtx_record_state`` (``live`` / ``slack-recovered``…),
        ``logon_type``, ``provider_name`` and ``user_name`` filter the same way
        (exact ``details.<field>``; rows without the field never match:
        ``kind=eventlog&event_id=1102`` keeps the 1102 event records only:
        without an ``artifact_type`` these fields imply
        ``artifact_type=eventlog-event`` (echoed in ``applied_filters``); the
        detections made from them are listed with
        ``artifact_type=eventlog-detection``). Every row carries ``hit_type``.

        A query parameter this route does not declare is a Korean 422 listing
        the supported ones (D26 #5: never ignored as if the rows were
        filtered); every response echoes the filters it applied as
        ``applied_filters`` (``{name: [values]}``, paging/sort parameters left out).

        ``channel`` (repeatable; plan r3-os-depth §3.2 O2) keeps only rows whose
        ``details.channel`` equals one of the values exactly (event-log
        channel names such as ``Security`` or
        ``Microsoft-Windows-PowerShell/Operational``; ``/tree`` lists them per
        channel group). It composes like ``artifact_type`` (streaming filter,
        ``limit > 0``, across kinds when zero or several ``kind`` are given;
        rows without a channel never match). An empty, over-long (> 256
        characters) or control-character value, or more than 256 values, is a
        422 with a Korean message. ``channel_group`` (repeatable) selects
        whole channel groups of ``core.eventlog_channels`` (``security``,
        ``system``, ``application``, ``powershell``, ``defender``,
        ``firewall``, ``task-scheduler``, ``storage``, ``user-pnp``,
        ``office-alerts``, ``rdp``, ``other``, ``none`` = no channel,
        ``services`` = System rows of the Service Control Manager); it is
        OR-ed with ``channel`` (unknown ids are a Korean 422).

        ``catalog_family`` (repeatable, OR) selects the same parser-type families as
        ``/artifact-family-counts``, including ``__unclassified__`` for missing or unmapped types.

        Different filter kinds (``artifact_type``, ``path_contains``,
        ``channel``/``channel_group``, ``browser``, ``service``, ``flag``) AND
        together; repeated values of one kind OR.

        특이사항 (plan viewer-families §3.1): every row carries ``flags`` (the
        newest completed ``triage-flags`` set; ``[]`` when none) and the
        response reports ``flags_join = {status: joined|no_source|too_large|
        skipped, source?, analysis_id?, generated_at?, catalog_version?,
        reason?}``. ``flag`` (repeatable rule id: any of) and ``flag_grade``
        (``A``/``B``/``C``: strongest flag at least that grade) filter
        server-side (``limit > 0``; unknown ids / grades are a 422, no flag set
        a 409); they compose with ``kind``, ``artifact_type``,
        ``path_contains`` and ``sort`` (zero or several kinds page across
        kinds like ``artifact_type``). ``sort=flags`` (one kind) orders A, B,
        C rows first (record order inside a grade) and then the unflagged rows.

        ``artifact_type`` (repeatable) keeps only rows of those types: a
        streaming filter (with ``limit > 0``) composable with ``kind``,
        ``sort`` and ``path_contains``; its pagination reports
        ``scanned``/``truncated`` like ``path_contains``. Every kind page
        reports ``record_count`` (unfiltered) and ``matched`` (filtered count,
        exact when the scan reached the end of the kind, else ``null``).

        With ``artifact_type`` and/or ``path_contains`` and zero or several
        ``kind`` (no ``sort``),
        ``offset``/``limit`` page the matches across kinds as one collection
        (kind order: as requested, else alphabetical), scanning at most
        ``CROSS_KIND_SCAN_CAP`` rows per request; the response adds
        ``cross_kind`` = ``{kinds, offset, limit, returned, order, record_count,
        matched, has_more, next_offset, next_after, scanned, truncated}`` and
        each kind page holds only its rows of that window. Pass
        ``after=<next_after>`` to continue behind the last consumed row.

        ``sort`` (``timestamp`` | ``details.<name>``, optionally suffixed
        ``:asc``/``:desc``; an explicit ``order`` wins over the suffix) sorts
        the whole kind through an in-memory index built in the background (see
        ``artifact_sort``); it requires exactly one ``kind``. ``order``
        without ``sort`` is ignored. ``locate=<record_index>`` adds
        ``sort.position`` (that record's 0-based position in the sorted order).
        """
        list_view = parse_view(view)
        job = get_job(store, run_id)
        wanted_kinds = {item.strip() for item in kind if item.strip()}
        outputs, live = artifact_outputs(store, run_id, job, wanted_kinds)
        wanted_types = frozenset(item.strip() for item in artifact_type if item.strip()) or None
        try:
            wanted_channels = normalize_channel_filter(channel, channel_group)
            fields = parse_field_filters(
                {
                    "browser": browser,
                    "service": service,
                    "event_id": event_id,
                    "record_id": record_id,
                    "evtx_record_state": evtx_record_state,
                    "logon_type": logon_type,
                    "provider_name": provider_name,
                    "user_name": user_name,
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc))
        if wanted_types is None and fields and EVENT_RECORD_FIELDS & set(fields):
            wanted_types = EVENT_RECORD_TYPES
            applied_filters = {**applied_filters, "artifact_type": sorted(EVENT_RECORD_TYPES)}
        conditions = row_conditions_or_422(
            time_from=time_from,
            time_to=time_to,
            weekday=weekday,
            hours=hours,
            offhours=offhours,
            tz=tz,
            partial=partial,
            content=content,
            geo=geo,
        )
        if catalog_family:
            conditions = replace(conditions or RowConditions(), catalog_family=FamilySelection.parse(catalog_family))
        text_tokens = parse_text_query_or_422(q)
        flag_sort = is_flags_sort(sort)
        flag_query = parse_flag_query(flag, flag_grade, sort_flags=flag_sort)
        if flag_sort and len(wanted_kinds) != 1:
            raise HTTPException(status_code=400, detail="특이사항 정렬(sort=flags)은 kind를 하나만 지정할 때 쓸 수 있습니다")
        filters = ArtifactFilters(
            path_contains=path_contains.strip() if path_contains and path_contains.strip() else None,
            artifact_types=wanted_types,
            channels=wanted_channels,
            fields=fields,
            conditions=conditions,
            text_tokens=text_tokens,
            flag_query=flag_query,
        )
        join = flags_join(run_output_dir_or_none(job))
        sort_key, sort_order = (None, "asc") if flag_sort else artifact_sort_request(sort, order, wanted_kinds)
        if filters.filtered and not sort_key and not flag_sort and len(wanted_kinds) != 1:
            response = _artifacts_across_kinds(
                store,
                run_id,
                outputs,
                filters,
                join,
                kinds=list(dict.fromkeys(item.strip() for item in kind if item.strip())),
                offset=offset,
                limit=limit,
                after=after,
            )
            _attach_artifact_flags(response, join)
            if live is not None:
                response["live"] = live
            response["applied_filters"] = applied_filters
            return _artifacts_list_view(response) if list_view else response
        artifacts = artifact_kind_pages(
            store,
            run_id,
            outputs,
            wanted_kinds,
            filters,
            join,
            sort_key=sort_key,
            sort_order=sort_order,
            offset=offset,
            limit=limit,
            cursor=cursor,
            locate=locate,
        )
        response: dict[str, object] = {"artifacts": artifacts, "applied_filters": applied_filters}
        _attach_artifact_flags(response, join)
        if live is not None:
            response["live"] = live
        if sort_key:
            response["sort_supported"] = _sort_supported(artifacts)
        return _artifacts_list_view(response) if list_view else response


def register_extract_routes(router: APIRouter, store: RunJobStore) -> None:
    """Extraction of selected rows' source files."""

    @router.post("/api/runs/{run_id}/extract")
    def extract_run_rows(run_id: str, request: RunExtractRequest) -> dict[str, Any]:
        return extract_rows(store, run_id, request)


    @router.get("/api/runs/{run_id}/extract/{name}/file")
    def download_run_extract(run_id: str, name: str) -> FileResponse:
        job = get_finished_job(store, run_id)
        if name in {".", ".."} or not EXTRACT_NAME_PATTERN.fullmatch(name):
            raise HTTPException(status_code=400, detail="invalid extract name")
        try:
            base = confined_run_output_dir(job) / "extract"
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        folder = base / name
        # Only an extract folder directly under ``<output>/extract`` (never the run output itself).
        # WHY: ``base`` sits on the resolved output folder, so an ``extract`` link out of the run's artifact folder never matches.
        if not folder.is_dir() or folder.is_symlink() or folder.resolve().parent != base:
            raise HTTPException(status_code=404, detail="extract not found")
        try:
            archive = verified_extract_zip(folder, max_bytes=EXTRACT_ZIP_MAX_BYTES)
        except ExtractZipError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
        return FileResponse(archive, filename=f"{name}.zip", media_type="application/zip")


def register_columnar_routes(router: APIRouter, store: RunJobStore) -> None:
    """Rows of the optional Parquet sidecar."""

    @router.get("/api/runs/{run_id}/columnar-artifacts")
    def get_run_columnar_artifacts(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(200, ge=1, le=1000),
        artifact_family: str | None = Query(default=None),
        artifact_type: str | None = Query(default=None),
        keyword: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Query the opt-in columnar sidecar Parquet with bounded pagination.

        Serves the run's ``columnar_artifacts`` output through DuckDB with
        parameterized family/type/keyword filters. When the sidecar was not
        produced (no ``--columnar-store``) the endpoint 404s on the missing
        output; when duckdb is not installed it returns 200 with
        ``status=skipped`` so callers fall back to the JSONL/JSON outputs.
        An undeclared query parameter is a Korean 422; ``applied_filters`` echoes the filters.
        """
        get_finished_job(store, run_id)
        try:
            path = get_output_path(store, run_id, "columnar_artifacts")
        except HTTPException as exc:
            if exc.status_code == 404:
                raise HTTPException(
                    status_code=404,
                    detail=(
                        "run output not found: columnar_artifacts; "
                        "rerun 'rapidtriage run --columnar-store' to produce the sidecar"
                    ),
                ) from exc
            raise
        return with_applied_filters(
            query_columnar_artifact_records(
                parquet_path=path,
                offset=offset,
                limit=limit,
                artifact_family=artifact_family,
                artifact_type=artifact_type,
                keyword=keyword,
            ),
            applied_filters,
        )


def register_file_routes(router: APIRouter, store: RunJobStore) -> None:
    """File rows."""

    @router.get("/api/runs/{run_id}/files")
    def get_run_files(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        category: list[str] = Query(default=[]),
        scope: str = Query("candidates", pattern="^(candidates|inventory)$"),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        path_prefix: str | None = Query(default=None),
        recursive: str | None = Query(default=None),
        special: str | None = Query(default=None),
        time_from: str | None = Query(default=None, alias="from"),
        time_to: str | None = Query(default=None, alias="to"),
        weekday: list[str] = Query(default=[]),
        hours: str | None = Query(default=None),
        offhours: str | None = Query(default=None),
        tz: str | None = Query(default=None),
        partial: str | None = Query(default=None),
        content: list[str] = Query(default=[]),
        geo: str | None = Query(default=None),
        extension: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
        view: str | None = Query(default=None),
    ) -> dict[str, object]:
        """Paged file rows joined with the newest ``ntfs-meta`` analysis.

        ``view=list`` (the console grid) returns the lean listing page (``list_view``): the
        rows and paging/join blocks without the output's duplicate / hash-cache /
        report-grade blocks (dropped keys in ``view_omitted``).

        파일 시스템 탐색기 (plan r4 §2.2): ``path_prefix`` = a folder of
        ``GET /fs-tree`` (relative to the volume root, ``/`` separators,
        ``""`` = root; same validation: Korean 422/403/404) keeps the rows
        directly in that folder, or the whole subtree with ``recursive=1``;
        ``matched`` then equals the folder's ``direct_file_count`` /
        ``file_count`` of ``/fs-tree`` for the same ``scope``. ``special`` =
        ``orphan`` | ``unallocated`` | ``slack`` keeps the rows of that fs-tree
        special node. Both need ``limit > 0``, compose with ``category`` and
        ``flag``/``sort=flags``, and the page reports ``path_filter = {path,
        recursive, special, rows}``.

        Row conditions (plan r4 §2.3) as on ``GET /artifacts``: ``from``, ``to``, ``weekday``,
        ``hours``, ``offhours``, ``tz``, ``partial``, ``content`` (``limit > 0``; compose with
        ``category``, ``flag``/``flag_grade``, ``sort=flags``). The row time is the 수정 time:
        ``fs_modified_at``, else for an acquisition copy the NTFS ``$SI`` modified time, looked up
        per row in the NTFS join index only while the predicate runs and only when the list has
        such rows and the join status is ``joined`` (an acquisition copy without the join has no
        time and never matches), else ``modified_at``. ``content`` maps to the scan categories
        (문서 documents · 이미지 images · 압축 archives · 실행 executables · DB databases · 메일
        emails; 영상/음성 by extension). ``geo`` is a Korean 422 (files carry no coordinates).
        The page reports ``pagination.conditions``.

        특이사항: rows carry ``flags`` (kind ``files:<scope>``) and the page
        reports ``flags_join`` like ``GET /artifacts``; ``flag``/``flag_grade``
        filter and ``sort=flags`` (the only sort here; others are a 422)
        orders A, B, C, unflagged (``limit > 0``; composes with ``category``).

        ``scope`` picks the files-output list: ``candidates`` (default; files
        of the selected categories) or ``inventory`` (every other scanned file,
        incl. ``other``, parser-quality r2). The page holds only that list,
        under its own key, and reports ``scope``, ``candidate_count`` and
        ``inventory_count`` (``null`` when the output has no inventory: run
        before r2 or inventory disabled; ``inventory_note`` then says so).

        Every row gains ``ntfs`` (``entry_number``, ``created_at``,
        ``accessed_at``, ``mft_modified_at``, ``in_use``) or ``null``,
        ``filesystem`` (``"NTFS"`` when joined) and ``source_image``; the page
        reports ``ntfs_join = {analysis_id|null, status: joined|no_analysis|
        no_volume_prefix|too_large|skipped, matched, total, analysis_total|null,
        volume_prefix|null, prefix_method|null, partition|null, reason?}``
        (``matched``/``total`` over this page's rows only; ``analysis_total`` =
        all rows of the joined analysis; ``partition`` = its partition start
        sector; ``reason`` = Korean explanation when not joined). The deletion
        state (``recovery.deletion_state`` of candidates, ``deletion_state`` of
        inventory rows) follows the row's final ``is_deleted``.

        ``category`` (repeatable) keeps rows whose ``categories`` list holds
        any of them (an inventory row without categories counts as
        ``other``); ``offset``/``limit`` then count matches and the page
        reports ``record_count``, ``matched``, ``scanned``, ``truncated``.
        Every row carries ``record_index``: its position in that list of the
        files output (locator ``/candidates/<n>`` or ``/inventory/<n>``),
        filtered or not.

        An undeclared query parameter is a Korean 422 listing the supported
        ones; every page echoes the filters it applied as ``applied_filters``.
        """
        list_view = parse_view(view)
        categories = frozenset(item.strip() for item in category if item.strip())
        sort_flags = is_flags_sort(sort)
        if sort and sort.strip() and not sort_flags:
            # Only sort=flags exists here; other values are ignored (as before this parameter existed).
            LOGGER.info("GET /files ignores unsupported sort=%r", sort[:64])
        flag_query = parse_flag_query(flag, flag_grade, sort_flags=sort_flags)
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
        )
        query = FilesQuery(
            collection=scope,
            categories=categories,
            flag_query=flag_query,
            conditions=conditions,
            extensions=parse_type_values_or_422(extension, param="extension", normalize_ext=True),
            text_tokens=parse_text_query_or_422(q),
            path_prefix=path_prefix,
            recursive=recursive,
            special=special,
            offset=offset,
            limit=limit,
            cursor=cursor,
        )
        page = files_page(store, run_id, query)
        page["applied_filters"] = applied_filters
        return project_page(page, scope) if list_view else page


def register_document_routes(router: APIRouter, store: RunJobStore) -> None:
    """Document rows and the text report."""

    @router.get("/api/runs/{run_id}/docs")
    def get_run_docs(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        all_candidates: bool = Query(default=False, alias="all"),
        matched: bool | None = Query(default=None),
        kind: list[str] = Query(default=[]),
        q: str | None = Query(default=None),
        applied_filters: dict[str, list[str]] = Depends(strict_query_filters),
    ) -> dict[str, object]:
        """Paged document listing.

        Default: pages ``results`` (the keyword hits), exactly the pre-r1
        contract, so shipped clients keep working. ``all=1`` pages
        ``candidates`` instead (every document the docs step saw, each with
        ``record_index``/``matched``/``text_status``…); with ``all=1``,
        ``matched=0``/``matched=1`` filter those candidates. ``matched=0``
        without ``all=1`` is a 400. Every page reports ``candidate_count``
        (all candidates) and ``matched_count`` (keyword hits). An undeclared query parameter is a Korean
        422 listing the supported ones; ``applied_filters`` echoes the filters.
        """
        if matched is False and not all_candidates:
            raise HTTPException(status_code=400, detail=DOCS_MATCHED_REQUIRES_ALL)
        wanted_kinds = parse_type_values_or_422(kind, param="kind")
        text_tokens = parse_text_query_or_422(q)
        payload = get_named_output(store, run_id, "docs")
        if wanted_kinds is None and text_tokens is None:
            return with_applied_filters(
                docs_page(payload, all_candidates=all_candidates, matched=matched, offset=offset, limit=limit, cursor=cursor),
                applied_filters,
            )
        base = docs_page(payload, all_candidates=all_candidates, matched=matched, offset=0, limit=0)
        collection = "candidates" if all_candidates else "results"
        omitted = ("results", "manifest") if all_candidates else ("candidates", "manifest")
        all_rows = base.get(collection) if isinstance(base.get(collection), list) else []
        predicate = combine_predicates(
            (lambda row: nfc_fold(row.get("kind")) in wanted_kinds) if wanted_kinds else None,
            (lambda row: row_matches_text(row, text_tokens, collection="docs")) if text_tokens else None,
        )
        assert predicate is not None
        rows, pagination = filter_indexed_rows(
            all_rows, collection=collection, predicate=predicate, offset=offset, limit=limit
        )
        page = {key: value for key, value in base.items() if key not in (*omitted, collection)}
        page[collection] = rows
        page["record_count"] = len(all_rows)
        page["matched"] = pagination["matched"]
        page["pagination"] = pagination
        page["omitted_fields"] = list(omitted)
        return with_applied_filters(page, applied_filters)


    @router.get("/api/runs/{run_id}/report", response_class=PlainTextResponse)
    def get_run_report(run_id: str) -> str:
        path = get_output_path(store, run_id, "report")
        return path.read_text(encoding="utf-8")


def build_runs_router(
    store: RunJobStore,
    run_waits: RunWaits,
) -> APIRouter:
    router = APIRouter()
    register_lifecycle_routes(router, store, run_waits)
    register_result_routes(router, store)
    register_overview_routes(router, store)
    register_timeline_routes(router, store)
    register_indicator_routes(router, store)
    register_artifact_routes(router, store)
    register_extract_routes(router, store)
    register_columnar_routes(router, store)
    register_file_routes(router, store)
    register_document_routes(router, store)
    return router
