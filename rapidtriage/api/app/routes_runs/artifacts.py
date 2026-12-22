"""Artifact row, family count and columnar sidecar routes."""

from __future__ import annotations

from dataclasses import replace

from fastapi import APIRouter, Depends, HTTPException, Query

from ....core.columnar_store import query_columnar_artifact_records
from ....core.jobs import RunJobStore
from ..artifact_family_chart import FamilySelection, count_artifact_families
from ..artifact_filter import normalize_channel_filter, parse_field_filters
from ..finished_runs import get_finished_job
from ..helpers import get_job, get_output_path, run_output_dir_or_none
from ..list_view import parse_view
from ..pagination import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from ..query_filters import strict_query_filters, with_applied_filters
from ..row_conditions import RowConditions
from ..text_filter import parse_text_query_or_422
from ..triage_flags import flags_join, is_flags_sort, parse_flag_query
from .artifact_pages import (
    EVENT_RECORD_FIELDS,
    EVENT_RECORD_TYPES,
    ArtifactFilters,
    _artifacts_across_kinds,
    _artifacts_list_view,
    _attach_artifact_flags,
    _sort_supported,
    artifact_kind_pages,
    artifact_outputs,
    artifact_sort_request,
)
from .row_filters import row_conditions_or_422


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
