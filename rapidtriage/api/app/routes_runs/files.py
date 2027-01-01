"""File row pages and their route."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query

from ....core.jobs import RunJobStore
from ..analyses import run_scope
from ..artifact_filter import (
    FILES_COLLECTIONS,
    files_page_base,
    filter_files_by_category,
    filter_indexed_files_by_category,
)
from ..deleted_files import DELETED_SCOPE, deleted_file_rows
from ..evidence_response import EvidencePath
from ..files_ntfs import join_files_page, ntfs_si_modified_resolver
from ..fs_tree import (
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
from ..helpers import get_job, get_named_output, get_output_path, run_output_dir_or_none
from ..json_rows import (
    PREFETCH_ROWS_MAX,
    JsonRowIndex,
    LazyRows,
    PrefetchedRows,
    StaleIndexError,
    large_output_index,
)
from ..list_view import parse_view, project_page
from ..pagination import (
    DEFAULT_PAGE_LIMIT,
    MAX_PAGE_LIMIT,
    paginate_payload,
    with_record_index,
)
from ..query_filters import strict_query_filters
from ..row_conditions import RowConditions, needs_ntfs_time
from ..text_filter import (
    combine_predicates,
    file_row_extension,
    parse_text_query_or_422,
    parse_type_values_or_422,
    row_matches_text,
)
from ..triage_flags import (
    FlagQuery,
    FlagsJoin,
    filter_files_rows,
    flags_join,
    is_flags_sort,
    mark_flag_page,
    parse_flag_query,
)
from .indexed_page import LOGGER, _indexed_page
from .row_filters import _echo_conditions, reject_geo, row_conditions_or_422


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


def _deleted_page(store: RunJobStore, run_id: str, query: FilesQuery) -> dict[str, object]:
    """The ``scope=deleted`` page: each row is joined and flagged as the row of the list it is in."""
    if query.by_folder or (query.recursive and query.recursive.strip()):
        raise HTTPException(status_code=422, detail="scope=deleted는 path_prefix·special과 함께 쓸 수 없습니다")
    join = flags_join(run_output_dir_or_none(get_job(store, run_id)))
    payload = get_named_output(store, run_id, "files") if query.conditions is not None else {}
    found, matched, undecided, lists = deleted_file_rows(
        store,
        run_id,
        join,
        query.flag_query,
        categories=query.categories,
        row_filter=_files_row_filter(store, run_id, replace(query, collection="candidates"), payload),
        offset=query.offset,
        limit=query.limit,
    )
    page: dict[str, object] = {}
    rows: list[object] = []
    for scope, listed in found.items():
        part = _files_page_tail(store, run_id, {scope: listed}, scope, lists["candidates"], lists["inventory"], join)
        rows.extend(part.pop(scope))  # type: ignore[arg-type]
        page = {**part, **page}
    page.update({DELETED_SCOPE: rows, "scope": DELETED_SCOPE, "record_count": matched, "matched": matched})
    page["pagination"] = {
        "collection": DELETED_SCOPE,
        "offset": query.offset,
        "limit": query.limit,
        "returned": len(rows),
        "total": matched,
        "matched": matched,
        "has_more": query.offset + len(rows) < matched,
        "filtered": True,
        "truncated": False,
        **({"time_undecided_rows": undecided} if undecided else {}),
    }
    if query.flag_query.active:
        mark_flag_page(page, query.flag_query, record_count=matched, other_filters=True)
    return _echo_conditions(page, query.conditions)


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
    folder / special node or a category-only filter of a large output reads its rows through the
    row index (a row index gone stale meanwhile raises :class:`StaleIndexError`: the caller retries
    without it)."""
    collection, offset, limit = query.collection, query.offset, query.limit
    # WHY: A large output keeps the row positions of each category beside its byte offsets, so such a page reads only its own rows.
    category_only = bool(query.categories) and not query.by_folder
    big = (
        large_output_index(get_output_path(store, run_id, "files"))
        if use_index and limit > 0 and (query.by_folder or category_only) and not query.filters_rows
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
    if big is not None and not category_only and (prefetch is None or len(prefetch) > PREFETCH_ROWS_MAX):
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
            filter_indexed_files_by_category(
                payload, query.categories, index=big, offset=offset, limit=limit, collection=collection
            )
            if big is not None and row_filter is None
            else filter_files_by_category(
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
) -> Callable[[Mapping[str, object]], bool | None] | None:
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
    row_filter: Callable[[Mapping[str, object]], bool | None] | None,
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


def register_file_routes(router: APIRouter, store: RunJobStore) -> None:
    """File rows."""

    @router.get("/api/runs/{run_id}/files")
    def get_run_files(
        run_id: str,
        offset: int = Query(0, ge=0),
        limit: int = Query(DEFAULT_PAGE_LIMIT, ge=1, le=MAX_PAGE_LIMIT),
        cursor: str | None = Query(default=None),
        category: list[str] = Query(default=[]),
        scope: str = Query("candidates", pattern="^(candidates|inventory|deleted)$"),
        flag: list[str] = Query(default=[]),
        flag_grade: str | None = Query(default=None),
        sort: str | None = Query(default=None),
        path_prefix: Annotated[EvidencePath | None, Query()] = None,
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
        filter and ``sort=flags`` orders A, B, C, unflagged.
        Legacy ``sort=name`` retains record order and reports this in
        ``pagination.sort_warning``. Other unsupported sorts return 422.

        ``scope`` picks the files-output list: ``candidates`` (default; files
        of the selected categories) or ``inventory`` (every other scanned file,
        incl. ``other``, parser-quality r2); ``deleted`` = the deleted files of
        both, candidates first. The page holds only that list,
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
        # WHY: Older clients request the original evidence order with "name".
        legacy_order = (sort or "").strip() == "name"
        if sort and sort.strip() and not (sort_flags or legacy_order):
            raise HTTPException(status_code=422, detail="파일 목록 정렬은 sort=flags만 지원합니다")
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
        page = _deleted_page(store, run_id, query) if scope == DELETED_SCOPE else files_page(store, run_id, query)
        if legacy_order:
            page["pagination"]["sort_warning"] = "이름순 정렬을 지원하지 않아 파일 목록의 원래 순서로 표시합니다"
        page["applied_filters"] = applied_filters
        return project_page(page, scope) if list_view else page
