"""The query, count and hash-lookup requests."""

from __future__ import annotations

import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ...artifact_domains import DOMAIN_LABELS
from ..query import ParsedQuery, QueryError, parse_query
from ..row_values import NO_MATCH_NOTE
from ..schema import INDEX_VERSION
from ..staleness import rows_not_read, truncated_by_domain
from ..textutil import fold, ms_to_iso
from .aggregates import BUCKETS, EMPTY_FACETS, build_aggregates
from .budget import Budget, Interrupted
from .compiler import HashsetResolver, ReviewProvider, SearchOptions
from .pages import (
    SORTS,
    decode_cursor,
    driver_page,
    encode_cursor,
    page_ids,
    query_hash,
    stream_page,
)
from .rows import _row_payload, fetch_rows
from .session import TOTAL_CAP, Prepared, SearchIndex, long_row_warning

SORT_TS_CAP = 50_000
PAGE_MAX = 1000


# ---------------------------------------------------------------------------
# engine
# ---------------------------------------------------------------------------


@dataclass
class QueryRequest:
    q: str
    options: SearchOptions = field(default_factory=SearchOptions)
    cursor: str | None = None
    limit: int = 100
    sort: str = "relevance"
    collapse: bool = True
    facets: bool = True
    histogram: str | None = None
    highlight: bool = True
    view: str = "rows"
    aggregates: bool = True


def _check_index(meta: Mapping[str, object]) -> None:
    if meta.get("index_version") != INDEX_VERSION:
        raise QueryError("검색 색인 형식이 오래되었습니다. 처리 단계에서 색인을 다시 만드세요", status=409)


def _sql_error(exc: Exception) -> QueryError:
    """SQLite/limit errors of a query (never a 500)."""
    text = str(exc)
    lowered = text.lower()
    if "too many sql variables" in lowered or "too many terms" in lowered or "expression tree is too large" in lowered:
        return QueryError("질의가 너무 복잡합니다(조건·목록 값을 줄이세요)")
    if "parser stack overflow" in lowered or "too many attached" in lowered:
        return QueryError("질의가 너무 복잡합니다(괄호·NOT·해시 세트를 줄이세요)")
    if "locked" in lowered or "busy" in lowered:
        return QueryError("색인이 잠겨 있습니다(색인을 고치는 중). 잠시 뒤 다시 검색하세요", status=503)
    if isinstance(exc, OverflowError):
        return QueryError("질의의 숫자 값이 너무 큽니다")
    return QueryError(f"검색을 실행할 수 없습니다: {text}")


def _partial_times(meta: Mapping[str, object], prepared: Prepared) -> bool:
    ctx = prepared.ctx
    if not ctx.uses_time:
        return False
    summary = meta.get("summary") or {}
    skipped = summary.get("skipped") or {}
    if not summary.get("merged_timeline_sources"):
        ctx.warn("이전 색인에는 병합된 사건의 일부 출처 시각이 빠질 수 있습니다. 검색 색인을 다시 만드세요.")
    elif skipped.get("times-capped"):
        ctx.warn("한 기록의 시각이 너무 많아 일부를 색인에 넣지 않았으므로 날짜 검색에서 일부 기록이 빠질 수 있습니다.")
    else:
        return False
    return True


def _partial_text(
    index: SearchIndex,
    prepared: Prepared,
    *,
    collapse: bool,
    materialized: bool,
    page_ids: Sequence[int] = (),
) -> tuple[bool, set[int]]:
    """Whether missing text matters, and which displayed results rely on an unverified exclusion."""
    scope = prepared.text_scope
    if scope is None:
        return False, set()
    summary = index.meta.get("summary")
    counts = summary.get("truncated_by_domain") if isinstance(summary, Mapping) else None
    if not isinstance(counts, Mapping):
        counts = truncated_by_domain(index.connection)
    by_domain = {str(k): n for k, n in counts.items() if isinstance(n, int) and n > 0}
    partial_regex = prepared.regex_long_rows or prepared.regex_unchecked
    if not by_domain and not partial_regex:
        return False, set()
    ctx = prepared.ctx
    uncertain, bindings = scope
    candidates = "d.truncated = 1"
    if partial_regex:
        candidates += " OR d.group_id IN (SELECT doc_id FROM temp.rx_cut)"
    if materialized:
        matched, params = "d.doc_id IN (SELECT doc_id FROM temp.m)", []
    elif prepared.row_where is not None:
        matched, params = prepared.row_where, prepared.row_params
    else:
        matched, params = prepared.where, prepared.params
    # WHY: Timestamps share a record's text. One certain match settles the collapsed result.
    rid = "d.group_id" if collapse else "d.doc_id"
    marks = ", ".join("?" for _ in page_ids) or "NULL"
    # WHY: Without exclusions, unread bytes can hide hits but cannot invalidate them.
    limit = "" if ctx.excludes_text else "LIMIT 1"
    sql = f"""
        WITH decisions AS (
            SELECT {rid} AS rid, ({uncertain}) AS unsure, COALESCE(({matched}), 0) AS included
            FROM search_doc d WHERE {candidates}
        ), affected AS (
            SELECT rid, MAX(included) AS retained FROM decisions
            GROUP BY rid HAVING MAX(unsure) AND NOT MAX(included AND NOT unsure)
            {limit}
        )
        SELECT COUNT(*), SUM(retained), GROUP_CONCAT(CASE WHEN retained AND rid IN ({marks}) THEN rid END)
        FROM affected
    """
    try:
        affected, retained, visible = index.connection.execute(sql, [*bindings, *params, *page_ids]).fetchone()
    except sqlite3.OperationalError:
        if not index.budget.expired():
            raise
        ctx.warn("시간 한도로 잘린 행이 검색 결과에 영향을 주는지 끝까지 확인하지 못했습니다")
        return True, set()
    if not affected:
        return False, set()
    if prepared.regex_long_rows:
        ctx.warn(long_row_warning(prepared))
    if by_domain:
        detail = ", ".join(f"{DOMAIN_LABELS.get(name, name)} {count:,}건" for name, count in sorted(by_domain.items(), key=lambda item: -item[1])[:6])
        ctx.warn(f"본문이 잘린 행이나 읽지 못한 본문이 있어 일부 내용은 검색되지 않습니다(색인 전체 기준 {detail})")
    if retained:
        ctx.warn(f"결과 중 {retained:,}건은 읽은 범위에 제외어가 없어 남겼지만, 끝까지 확인하지 못했습니다")
    return True, {int(value) for value in visible.split(",")} if visible else set()


def stale_index_warnings(reasons: Sequence[str]) -> list[str]:
    if not reasons:
        return []
    return [f"검색 색인이 최신이 아니어서 빠지거나 옛 결과가 나올 수 있습니다: {'; '.join(reasons)}. 색인을 다시 만드세요"]


def _shared_value_warnings(meta: Mapping[str, object], terms: Iterable[tuple[str, str]]) -> list[str]:
    """Large artifact types whose rows all hold a searched value that is not indexed per row."""
    summary = meta.get("summary") if isinstance(meta.get("summary"), Mapping) else {}
    shared = summary.get("shared_values") if isinstance(summary.get("shared_values"), Mapping) else {}
    found: list[str] = []
    for _name, literal in terms:
        for artifact_type, values in shared.items():
            found.extend(
                f"'{literal}'은(는) {artifact_type} 유형의 모든 행에 있는 값({field})이라 행마다 색인하지 않았습니다. 이 행들은 type:{artifact_type}로 보세요"
                for field, value in values.items()
                if fold(literal) in fold(str(value))
            )
    return list(dict.fromkeys(found))


def run_query(
    index_path: Path,
    meta: Mapping[str, object],
    request: QueryRequest,
    *,
    budget: Budget,
    review_provider: ReviewProvider | None = None,
    review_lookup: Callable[[list[dict[str, object]]], None] | None = None,
    hashset_resolver: HashsetResolver | None = None,
    stale_reasons: Sequence[str] = (),
) -> dict[str, object]:
    """Execute one ``search/query`` request (plan §3.2 response shape). Raises :class:`QueryError` for 4xx."""
    parsed = parse_query(request.q)
    if request.sort not in SORTS:
        raise QueryError(f"정렬은 {', '.join(SORTS)} 중 하나여야 합니다")
    if request.histogram is not None and request.histogram != "auto" and request.histogram not in BUCKETS:
        raise QueryError(f"히스토그램 구간은 auto 또는 {', '.join(BUCKETS)} 중 하나여야 합니다")
    _check_index(meta)
    limit = max(1, min(PAGE_MAX, int(request.limit)))
    sort = "ts" if request.view == "timeline" and request.sort == "relevance" else request.sort
    try:
        with SearchIndex(index_path, meta, budget=budget) as index:
            return _run_query(index, parsed, request, sort, limit, budget, review_provider, review_lookup, hashset_resolver, stale_reasons)
    except (sqlite3.OperationalError, sqlite3.IntegrityError, OverflowError) as exc:
        raise _sql_error(exc) from exc
    except sqlite3.DatabaseError as exc:
        raise QueryError(f"검색 색인을 읽을 수 없습니다(손상): {exc}. 색인을 다시 만드세요", status=409) from exc


def _regex_pre_pass(index: SearchIndex, prepared: Prepared, warnings: list[str], *, collapse: bool) -> str | None:
    """Run the regex jobs; warn about rows left unchecked and return why the result is partial (``None``: it is not)."""
    truncated_reason: str | None = None
    try:
        index.run_regex_jobs(prepared)
    except Interrupted as exc:
        truncated_reason = exc.reason
        warnings.append("시간 예산이 끝나 정규식 후보를 모두 확인하지 못했습니다(일부 결과)")
        index.warn_unchecked_exclusions(prepared, collapse=collapse)
        index.grace()
    if prepared.regex_unchecked:
        warnings.append(f"정규식 확인이 행당 시간 한도를 넘어 {prepared.regex_unchecked:,}개 행은 확인하지 못했습니다")
        truncated_reason = truncated_reason or "정규식 확인이 오래 걸리는 행이 있어 일부 행을 확인하지 못했습니다"
    return truncated_reason


def _run_query(
    index: SearchIndex,
    parsed: ParsedQuery,
    request: QueryRequest,
    sort: str,
    limit: int,
    budget: Budget,
    review_provider: ReviewProvider | None,
    review_lookup: Callable[[list[dict[str, object]]], None] | None,
    hashset_resolver: HashsetResolver | None,
    stale_reasons: Sequence[str],
) -> dict[str, object]:
    meta = index.meta
    qhash = query_hash(request.q, request.options, request.collapse, index.revision)
    after: tuple[object, int] | None = None
    direction = "next"
    cursor_sort: str | None = None
    if request.cursor:
        key, row_id, direction, cursor_sort = decode_cursor(request.cursor, qhash, sort)
        if cursor_sort == "path":
            key = _path_key_of(index.connection, row_id)
        after = (key, row_id)
    wants_full = request.aggregates or sort != "relevance" or (cursor_sort is not None and cursor_sort != "relevance")
    prepared = index.prepare(
        parsed, request.options, review_provider=review_provider, hashset_resolver=hashset_resolver, row_mode=not wants_full
    )
    ctx = prepared.ctx
    partial_times = _partial_times(meta, prepared)
    warnings = ctx.warnings
    missing_hash_counts = index.hash_coverage(ctx.hash_algorithms, warnings)
    warnings.extend(stale_index_warnings(stale_reasons))
    warnings.extend(_shared_value_warnings(meta, ctx.text_terms))
    truncated_reason = _regex_pre_pass(index, prepared, warnings, collapse=request.collapse)
    connection = index.connection
    total: int | None = None
    complete = False
    capped = False
    materialized = False
    effective = cursor_sort or sort
    page_rows: list[tuple[int, int, object]] = []
    more = False
    page_done = False
    fast_cut = False
    if not wants_full and truncated_reason is None:
        try:
            page = _fast_page(index, prepared, request, limit, after, direction)
        except Interrupted as exc:
            page, fast_cut = None, True
            truncated_reason = exc.reason
            index.grace()
        if page is not None:
            page_rows, more = page
            page_done = True
            effective = "relevance"
    if not page_done:
        if index.budget.expired():
            truncated_reason = truncated_reason or index.budget.reason
            index.grace()
        if not fast_cut and not index.budget.expired():
            try:
                count, capped = index.materialize(prepared.where, prepared.params)
                materialized = True
            except Interrupted as exc:
                truncated_reason = truncated_reason or exc.reason
                index.grace()
        if materialized:
            groups, docs = connection.execute("SELECT COALESCE(SUM(first), 0), COUNT(*) FROM temp.m").fetchone()
            total = int(groups if request.collapse else docs)
            complete = truncated_reason is None and not capped and not partial_times and not rows_not_read(meta)
            if cursor_sort is None:
                effective = sort
                if sort in {"ts", "-ts"} and total > SORT_TS_CAP:
                    warnings.append(f"결과가 {SORT_TS_CAP:,}건을 넘어 시간순 대신 색인 순서로 정렬합니다")
                    effective = "relevance"
            if not index.budget.expired():
                try:
                    page_rows, more = _materialized_page(connection, prepared, request, limit, after, direction, sort=effective, capped=capped)
                except sqlite3.OperationalError:
                    if not index.budget.expired():
                        raise
                    truncated_reason = truncated_reason or index.budget.reason
        elif effective == "relevance" and not index.budget.expired():
            # The aggregate pass was cut: still show the first rows (streamed) within the grace budget.
            try:
                anchor = int(after[1]) if after is not None else None
                page_rows, more = stream_page(
                    connection, prepared.where, prepared.params, collapse=request.collapse, limit=limit, after=anchor, direction=direction, budget=index.budget
                )
            except (Interrupted, sqlite3.OperationalError) as exc:
                if isinstance(exc, sqlite3.OperationalError) and not index.budget.expired():
                    raise
                truncated_reason = truncated_reason or index.budget.reason
    partial_text, unverified = _partial_text(
        index, prepared, collapse=request.collapse, materialized=materialized and not capped, page_ids=[rid for rid, _, _ in page_rows]
    )
    if partial_text:
        complete = False
        if prepared.regex_long_rows:
            truncated_reason = truncated_reason or "정규식은 긴 행의 앞부분만 확인해 일부 행을 끝까지 확인하지 못했습니다"
    rows_payload = _page_payload(
        index, prepared, request, page_rows, review_lookup, materialized=materialized and not capped, unverified=unverified
    )
    next_cursor, previous_cursor = _page_cursors(qhash, sort, effective, page_rows, more=more, direction=direction, resumed=after is not None)
    facets: dict[str, object] | None = None
    histogram: dict[str, object] | None = None
    if materialized and request.aggregates:
        try:
            facets, histogram = build_aggregates(
                connection,
                collapse=request.collapse,
                facets=request.facets,
                bucket=request.histogram,
                tz=ctx.tz,
                time_range=ctx.time_range,
                gap_seconds=ctx.gap_seconds,
                warnings=warnings,
                exact=complete,
            )
        except sqlite3.OperationalError:
            if not index.budget.expired():
                raise
            warnings.append("시간 예산이 끝나 집계(패싯·히스토그램)를 만들지 못했습니다")
            truncated_reason = truncated_reason or index.budget.reason
    if request.aggregates and request.facets and facets is None:
        facets = {"exact": False, **EMPTY_FACETS}
    if index.partial_clocks(ctx):
        complete = False
        partial_times = True
        for aggregate in (facets, histogram):
            if aggregate is not None:
                aggregate["exact"] = False
    if truncated_reason is None and not materialized and (partial_text or partial_times or rows_not_read(meta)):
        truncated_reason = "일부 내용을 확인하지 못해 전체 검색 건수를 알 수 없습니다"
    if capped:
        warnings.append(f"결과가 {TOTAL_CAP:,}건을 넘어 건수·집계는 처음 {TOTAL_CAP:,}건 기준입니다")
    if ctx.text_terms and total == 0:
        warnings.append(NO_MATCH_NOTE)
    return {
        "query": {"raw": request.q, "parsed": {"clauses": parsed.clauses(), "warnings": warnings}},
        "rows": rows_payload,
        "media_missing_hash_counts": missing_hash_counts,
        "page": {
            "cursor": request.cursor,
            "next_cursor": next_cursor,
            "previous_cursor": previous_cursor,
            "returned": len(rows_payload),
            "limit": limit,
            "total": total,
            "total_exact": complete,
            "total_cap": TOTAL_CAP,
            "sort": effective,
            "collapse": request.collapse,
            "aggregates": bool(request.aggregates and materialized),
        },
        "facets": facets,
        "histogram": histogram,
        "index": {"build_id": index.build_id, "generation": index.generation, "built_at": meta.get("built_at"), "stale": bool(stale_reasons), "stale_reasons": list(stale_reasons), "tokenizer": index.tokenizer, "index_tokenizer": index.tokenizer},
        "elapsed_ms": budget.elapsed_ms(),
        "truncated": truncated_reason is not None,
        "truncated_reason": truncated_reason,
        "uses_review": ctx.uses_review,
    }


def _materialized_page(
    connection: sqlite3.Connection,
    prepared: Prepared,
    request: QueryRequest,
    limit: int,
    after: tuple[object, int] | None,
    direction: str,
    *,
    sort: str,
    capped: bool,
) -> tuple[list[tuple[int, int, object]], bool]:
    """Page of the materialised result, and whether rows follow it."""
    source = "temp.m"
    source_params: list[object] = []
    if capped:
        # Past the cap temp.m holds only the first rows: the live predicate pages.
        source = f"(SELECT d.doc_id, d.group_id, d.ts, d.path_fold FROM search_doc d WHERE {prepared.where})"
        source_params = prepared.params
    elif sort == "path":
        source = "(SELECT m.doc_id, m.group_id, m.ts, d.path_fold FROM temp.m m JOIN search_doc d ON d.doc_id = m.doc_id)"
    fetched = page_ids(connection, source, source_params, sort=sort, collapse=request.collapse, limit=limit + 1, after=after, direction=direction)
    more = len(fetched) > limit
    return (fetched[:limit] if direction == "next" else (fetched[-limit:] if more else fetched)), more


def _page_cursors(
    qhash: str,
    sort: str,
    effective: str,
    page_rows: list[tuple[int, int, object]],
    *,
    more: bool,
    direction: str,
    resumed: bool,
) -> tuple[str | None, str | None]:
    """``(next, previous)`` cursors; ``more``: rows follow in ``direction``, ``resumed``: the page came from a cursor."""
    if not page_rows:
        return None, None
    first, last = page_rows[0], page_rows[-1]
    has_next, has_previous = (more, resumed) if direction == "next" else (True, more)

    def cursor(row: tuple[int, int, object], towards: str) -> str:
        # WHY: an evidence path can be 32,767 characters, longer than a request may carry; the row names it.
        return encode_cursor(qhash, sort, effective, "" if effective == "path" else row[2], row[0], towards)

    return cursor(last, "next") if has_next else None, cursor(first, "prev") if has_previous else None


def _path_key_of(connection: sqlite3.Connection, row_id: int) -> str:
    """The path sort key of a page entry (a row, or the first row of its group: both have one path)."""
    row = connection.execute("SELECT path_fold FROM search_doc WHERE doc_id = ?", (row_id,)).fetchone()
    return str(row[0]) if row is not None else ""


def _fast_page(
    index: SearchIndex,
    prepared: Prepared,
    request: QueryRequest,
    limit: int,
    after: tuple[object, int] | None,
    direction: str,
) -> tuple[list[tuple[int, int, object]], bool] | None:
    """Relevance page without the aggregate pass (``None``: use the full plan)."""
    anchor = int(after[1]) if after is not None else None
    connection = index.connection
    try:
        if prepared.ctx.drivers and prepared.row_where is not None:
            driver = max(prepared.ctx.drivers, key=lambda item: len(item.literal))
            return driver_page(
                connection, driver, prepared.row_where, prepared.row_params, collapse=request.collapse, limit=limit,
                after=anchor, direction=direction, budget=index.budget,
            )
        return stream_page(connection, prepared.where, prepared.params, collapse=request.collapse, limit=limit, after=anchor, direction=direction, budget=index.budget)
    except sqlite3.OperationalError as exc:
        if index.budget.expired():
            raise Interrupted(index.budget.reason or "") from exc
        raise


def _page_payload(
    index: SearchIndex,
    prepared: Prepared,
    request: QueryRequest,
    page_rows: list[tuple[int, int, object]],
    review_lookup: Callable[[list[dict[str, object]]], None] | None,
    *,
    materialized: bool,
    unverified: set[int],
) -> list[dict[str, object]]:
    if not page_rows:
        return []
    connection = index.connection
    ctx = prepared.ctx
    details = fetch_rows(connection, [rep for _rid, rep, _key in page_rows])
    kinds: dict[int, list[str]] = {}
    if request.collapse:
        group_ids = [rid for rid, _rep, _key in page_rows]
        marks = ", ".join("?" for _ in group_ids)
        if materialized:
            sql = f"SELECT group_id, ts_kind, ts_labels FROM temp.m WHERE group_id IN ({marks}) AND ts_kind != '' ORDER BY ts"
            params: list[object] = list(group_ids)
        else:
            # The page's groups only: the row-mode predicate never materialises a subquery.
            where, where_params = (prepared.row_where, prepared.row_params) if prepared.row_where is not None else (prepared.where, prepared.params)
            sql = f"SELECT d.group_id, d.ts_kind, d.ts_labels FROM search_doc d WHERE d.group_id IN ({marks}) AND d.ts_kind != '' AND ({where}) ORDER BY d.ts"
            params = [*group_ids, *where_params]
        for group_id, ts_kind, labels in connection.execute(sql, params):
            bucket = kinds.setdefault(int(group_id), [])
            for label in (ts_kind, *labels.split(",")):
                if label and label not in bucket:
                    bucket.append(label)
    positive = [job for job in ctx.regex_jobs if job.positive]
    rows_payload: list[dict[str, object]] = []
    for rid, rep, _key in page_rows:
        row = details.get(rep)
        if row is None:
            continue
        group_id = int(row["group_id"])
        regexes = [(job.matcher, prepared.regex_spans.get(job.table, {}).get(group_id)) for job in positive]
        rows_payload.append(
            _row_payload(
                row,
                tz=ctx.tz,
                terms=ctx.text_terms,
                regexes=regexes,
                highlight=request.highlight,
                ts_kinds=kinds.get(rid) if request.collapse else None,
                exclusion_unverified=rid in unverified,
            )
        )
    if review_lookup is not None:
        review_lookup(rows_payload)
    return rows_payload


def run_count(
    index_path: Path,
    meta: Mapping[str, object],
    terms: list[Mapping[str, object]],
    options: SearchOptions,
    *,
    offset: int,
    budget: Budget,
    review_provider: ReviewProvider | None = None,
    review_truncated: Callable[[], bool] | None = None,
    hashset_resolver: HashsetResolver | None = None,
) -> dict[str, object]:
    """``search/count``: per-term totals (collapsed), domains and first/last time until the budget ends."""
    _check_index(meta)
    items: list[dict[str, object]] = []
    done = offset
    truncated = False
    try:
        with SearchIndex(index_path, meta, budget=budget) as index:
            build_id, generation = index.build_id, index.generation
            tz = index.tz(options.tz)
            for position in range(offset, len(terms)):
                term = terms[position]
                item: dict[str, object] = {"label": term.get("label"), "q": term.get("q"), "count": None, "by_domain": {}, "first_ts": None, "last_ts": None}
                if truncated or budget.expired():
                    truncated = True
                    items.append(item)
                    continue
                try:
                    parsed = parse_query(str(term.get("q") or ""))
                    index.reset_query_state()
                    prepared = index.prepare(parsed, options, review_provider=review_provider, hashset_resolver=hashset_resolver, row_mode=False)
                    item["warnings"] = prepared.ctx.warnings
                    item["media_missing_hash_counts"] = index.hash_coverage(prepared.ctx.hash_algorithms, prepared.ctx.warnings)
                    index.run_regex_jobs(prepared)
                    _rows, capped = index.materialize(prepared.where, prepared.params)
                    total, first, last = index.connection.execute("SELECT COALESCE(SUM(first), 0), MIN(ts), MAX(ts) FROM temp.m").fetchone()
                    item["count"] = int(total)
                    partial_review = prepared.ctx.uses_review and review_truncated is not None and review_truncated()
                    partial_text, _ = _partial_text(index, prepared, collapse=True, materialized=not capped)
                    item["count_exact"] = not (_partial_times(meta, prepared) or partial_text or rows_not_read(meta) or capped
                                               or prepared.regex_unchecked or partial_review)
                    if index.partial_clocks(prepared.ctx):
                        item["count_exact"] = False
                    item["first_ts"] = ms_to_iso(first, tz) if first is not None else None
                    item["last_ts"] = ms_to_iso(last, tz) if last is not None else None
                    item["by_domain"] = {
                        str(domain): int(number)
                        for domain, number in index.connection.execute("SELECT domain, SUM(first) FROM temp.m GROUP BY domain ORDER BY 2 DESC")
                    }
                    done = position + 1
                except QueryError as exc:
                    item["error"] = exc.detail
                    item["position"] = exc.position
                    done = position + 1
                except Interrupted:
                    truncated = True
                except (sqlite3.OperationalError, OverflowError) as exc:
                    if budget.expired():
                        truncated = True
                    else:
                        error = _sql_error(exc)
                        item["error"] = error.detail
                        item["position"] = 0
                        done = position + 1
                items.append(item)
    except (sqlite3.OperationalError, OverflowError) as exc:
        raise _sql_error(exc) from exc
    return {"index": {"build_id": build_id, "generation": generation}, "items": items, "offset": offset, "done": done, "total_terms": len(terms), "elapsed_ms": budget.elapsed_ms(), "truncated": truncated}


def run_hashes(
    index_path: Path,
    meta: Mapping[str, object],
    hashes: list[tuple[str, str]],
    *,
    budget: Budget,
    docs_per_hash: int = 50,
) -> dict[str, object]:
    """Hash list lookup: ``hashes`` are normalized ``(algorithm, value)`` pairs.

    A lookup cut by the time budget is a 503, never a list with hashes missing from it."""
    _check_index(meta)
    try:
        return _lookup_hashes(index_path, meta, hashes, budget=budget, docs_per_hash=docs_per_hash)
    except (Interrupted, sqlite3.OperationalError, OverflowError) as exc:
        if budget.expired():
            raise QueryError(f"{budget.reason} 해시 목록을 나누어 다시 찾으세요", status=503) from exc
        raise _sql_error(exc) from exc


def _lookup_hashes(
    index_path: Path,
    meta: Mapping[str, object],
    hashes: list[tuple[str, str]],
    *,
    budget: Budget,
    docs_per_hash: int,
) -> dict[str, object]:
    matched: list[dict[str, object]] = []
    with SearchIndex(index_path, meta, budget=budget) as index:
        connection = index.connection
        connection.execute("DROP TABLE IF EXISTS temp.wanted")
        connection.execute("CREATE TEMP TABLE wanted (algorithm TEXT, value TEXT, PRIMARY KEY (algorithm, value)) WITHOUT ROWID")
        connection.executemany("INSERT OR IGNORE INTO temp.wanted VALUES (?, ?)", hashes)
        warnings: list[str] = []
        missing_hash_counts = index.hash_coverage((algorithm for algorithm, _ in hashes), warnings)
        hits: dict[tuple[str, str], list[int]] = {}
        counts: Counter[tuple[str, str]] = Counter()
        for algorithm, value, doc_id in connection.execute(
            "SELECT h.algorithm, h.value, h.doc_id FROM temp.wanted w JOIN search_hash h ON h.algorithm = w.algorithm AND h.value = w.value ORDER BY h.doc_id"
        ):
            bucket = hits.setdefault((str(algorithm), str(value)), [])
            counts[str(algorithm), str(value)] += 1
            if len(bucket) < docs_per_hash:
                bucket.append(int(doc_id))
        tz = index.tz(None)
        wanted_ids = sorted({doc_id for ids in hits.values() for doc_id in ids})
        details: dict[int, sqlite3.Row] = {}
        for start in range(0, len(wanted_ids), 500):
            details.update(fetch_rows(connection, wanted_ids[start : start + 500]))
            budget.check()
        for (algorithm, value), ids in sorted(hits.items()):
            docs = [_row_payload(details[doc_id], tz=tz, terms=[], regexes=[], highlight=False, ts_kinds=None) for doc_id in ids if doc_id in details]
            matched.append({"hash": value, "algorithm": algorithm, "docs": docs, "doc_count": counts[algorithm, value]})
        unique = int(connection.execute("SELECT COUNT(*) FROM temp.wanted").fetchone()[0])
    return {
        "matched": matched,
        "matched_count": len(matched),
        "unmatched_count": unique - len(matched),
        "warnings": warnings,
        "media_missing_hash_counts": missing_hash_counts,
        "elapsed_ms": budget.elapsed_ms(),
    }
