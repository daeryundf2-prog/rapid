"""One read-only index connection: query preparation, regex pre-pass and the materialised result."""

from __future__ import annotations

import datetime as dt
import functools
import json
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ..query import MAX_LIST_ITEMS, ParsedQuery, QueryError
from ..regex_guard import RowTimeout, RowTruncated
from ..schema import (
    QUERY_GRACE_SECONDS,
    TOKENIZER_TRIGRAM,
    media_missing_hash_counts,
    open_read_only,
)
from ..textutil import parse_offset
from ..zone import index_zone
from .budget import Budget, Interrupted
from .compiler import (
    CompileContext,
    Compiler,
    HashsetResolver,
    RegexJob,
    ReviewProvider,
    SearchOptions,
)
from .sql_functions import register_functions
from .values import ascii_lower, resolve_time
from .wall_clocks import boundary_sql

# The aggregate pass materialises at most this many matching rows (memory guard).
TOTAL_CAP = 1_000_000
GRACE_SECONDS = QUERY_GRACE_SECONDS
PROGRESS_OPCODES = 20_000
REGEX_FETCH = 256
REGEX_CHECK_ROWS = 64
CHECKED_ALL = 2**63 - 1
UNDECIDED_COUNT_MAX = 10_000
UNDECIDED_COUNT_SECONDS = 0.5


@dataclass
class Prepared:
    """A compiled query: set-mode predicate, optional row-mode predicate, regex jobs done."""

    where: str
    bindings: list[object]
    ctx: CompileContext
    row_where: str | None = None
    row_params: list[object] = field(default_factory=list)
    regex_spans: dict[str, dict[int, tuple[int, int]]] = field(default_factory=dict)
    regex_unchecked: int = 0
    regex_long_rows: int = 0
    regex_row_cap: int = 0

    @property
    def params(self) -> list[object]:
        return _bound_params(self.bindings)

    @property
    def text_scope(self) -> tuple[str, list[object]] | None:
        if self.ctx.text_scope is None:
            return None
        sql, bindings = self.ctx.text_scope
        return sql, _bound_params(bindings)


def _bound_params(bindings: list[object]) -> list[object]:
    return [item.checked_through if isinstance(item, RegexJob) else item for item in bindings]


def long_row_warning(prepared: Prepared) -> str:
    """Warning for rows the regex pre-pass checked only up to the per-row cap."""
    return (
        f"정규식은 행당 앞 {prepared.regex_row_cap:,}자만 확인합니다: 더 긴 행 {prepared.regex_long_rows:,}개는 "
        "그 앞에서 일치하지 않아 뒷부분을 확인하지 못했습니다"
    )


class SearchIndex:
    """One read-only index connection with its meta, opened per request and closed promptly."""

    def __init__(self, index_path: Path, meta: Mapping[str, object], *, budget: Budget) -> None:
        self.path = index_path
        self.meta = meta
        self.budget = budget
        self.connection = open_read_only(index_path)
        self.hashset_aliases: dict[str, str] = {}
        try:
            register_functions(self.connection)
            self.connection.set_progress_handler(self._progress, PROGRESS_OPCODES)
        except BaseException:
            self.connection.close()
            raise

    def _progress(self) -> int:
        return 1 if self.budget.expired() else 0

    def close(self) -> None:
        try:
            self.connection.set_progress_handler(None, 0)
            self.connection.close()
        except sqlite3.Error:
            pass

    def __enter__(self) -> SearchIndex:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def partial_clocks(self, ctx: CompileContext) -> bool:
        """Warn about uncertain clocks, but leave totals exact when other conditions settle the result."""
        if not ctx.clock_scope or self.budget.cancelled:
            return False
        search, self.budget = self.budget, Budget(UNDECIDED_COUNT_SECONDS, self.budget.cancel_event)
        try:
            candidates, params = "d.ts_wall > ''", []
            if ctx.undecided_windows:
                bounds, values = boundary_sql(ctx.undecided_windows)
                sql = f"SELECT COUNT(*) FROM (SELECT 1 FROM search_doc WHERE {bounds} AND sx_wall(ts_wall, ?) IS NULL LIMIT ?)"
                count = int(self.connection.execute(sql, [*values, json.dumps(ctx.undecided_windows), UNDECIDED_COUNT_MAX + 1]).fetchone()[0])
                if count:
                    number = f"{count:,}건은" if count <= UNDECIDED_COUNT_MAX else f"{UNDECIDED_COUNT_MAX:,}건 이상은"
                    ctx.warn(
                        f"시간대를 알 수 없는 현지 시각과 날짜만 있는 기록 {number} 이 시간 범위 안인지 판정할 수 없어 결과에서 빠집니다"
                        "(다른 검색 조건은 따지지 않은 수)"
                    )
                elif not ctx.needs_instant and len(ctx.undecided_windows) == 1:
                    return False
                if not ctx.needs_instant:
                    candidates, params = bounds, values
            scope, bindings = ctx.clock_scope
            return self.connection.execute(
                f"SELECT 1 FROM search_doc d WHERE {candidates} AND ({scope}) LIMIT 1", [*params, *_bound_params(bindings)]
            ).fetchone() is not None
        except sqlite3.OperationalError:
            if not self.budget.expired():
                raise
            ctx.warn("시간대를 알 수 없는 현지 시각과 날짜만 있는 기록이 이 시간 범위 안인지 판정할 수 없어 결과에서 빠졌을 수 있습니다(많아서 세지 못함)")
            return True
        finally:
            self.budget = search

    def warn_unchecked_exclusions(self, prepared: Prepared, *, collapse: bool) -> None:
        """After a cut regex pre-pass: say how many rows are left out only because an excluded pattern was not checked in them."""
        jobs = [job for job in prepared.ctx.regex_jobs if job.checked_through != CHECKED_ALL]
        excluding = [job for job in jobs if not job.positive]
        if not excluding or self.budget.cancelled:
            return
        search, self.budget = self.budget, Budget(UNDECIDED_COUNT_SECONDS, self.budget.cancel_event)
        rid = "d.group_id" if collapse else "d.doc_id"
        unlimited = [CHECKED_ALL if isinstance(item, RegexJob) else item for item in prepared.bindings]
        try:
            count = int(self.connection.execute(
                f"SELECT COUNT(*) FROM (SELECT DISTINCT {rid} FROM search_doc d WHERE d.group_id > ? AND ({prepared.where}) "
                f"AND NOT COALESCE(({prepared.where}), 0) LIMIT ?)",
                [min(job.checked_through for job in excluding), *unlimited, *prepared.params, UNDECIDED_COUNT_MAX + 1],
            ).fetchone()[0])
        except sqlite3.OperationalError:
            if not self.budget.expired():
                raise
            prepared.ctx.warn("시간이 모자라 제외할 정규식을 확인하지 못한 기록은 결과에서 뺐습니다(많아서 세지 못함)")
            return
        finally:
            self.budget = search
        if count:
            # WHY: evidence: rows that a wanted pattern has not reached yet can be left out for the excluded one as well.
            at_least = count > UNDECIDED_COUNT_MAX or len(excluding) < len(jobs)
            number = f"{min(count, UNDECIDED_COUNT_MAX):,}건{' 이상' if at_least else ''}"
            prepared.ctx.warn(f"시간이 모자라 제외할 정규식을 확인하지 못한 기록 {number}은 결과에서 뺐습니다")

    def grace(self) -> None:
        """After a budget cut: a short grace budget to page/aggregate what was found (not after a disconnect)."""
        if not self.budget.cancelled:
            self.budget = Budget(GRACE_SECONDS, self.budget.cancel_event)

    @property
    def tokenizer(self) -> str:
        return str(self.meta.get("tokenizer") or TOKENIZER_TRIGRAM)

    @functools.cached_property
    def build_id(self) -> str:
        row = self.connection.execute("SELECT value FROM search_meta WHERE key = 'build_id'").fetchone()
        return str(row[0]) if row else ""

    @functools.cached_property
    def generation(self) -> str:
        """Changes with every incremental commit (the build keeps its id while its rows are replaced)."""
        row = self.connection.execute("SELECT value FROM search_meta WHERE key = 'generation'").fetchone()
        return str(row[0]) if row else ""

    @property
    def revision(self) -> str:
        """The build and its incremental generation: what cursors and cached pages belong to."""
        return f"{self.build_id}:{self.generation}" if self.generation else self.build_id

    @functools.cached_property
    def missing_media_hashes(self) -> Mapping[str, int]:
        summary = self.meta.get("summary")
        if isinstance(summary, Mapping) and isinstance(summary.get("media_missing_hash_counts"), Mapping):
            return summary["media_missing_hash_counts"]
        # WHY: Older index builds do not store digest coverage, so derive it from the indexed rows.
        return media_missing_hash_counts(self.connection)

    @property
    def zone_undetermined(self) -> int:
        summary = self.meta.get("summary")
        count = summary.get("zone_undetermined_count") if isinstance(summary, Mapping) else None
        return count if isinstance(count, int) else 0

    def hash_coverage(self, algorithms: Iterable[str], warnings: list[str]) -> dict[str, int]:
        counts = {}
        for algorithm in sorted(set(algorithms)):
            count = self.missing_media_hashes.get(algorithm, 0)
            if count:
                counts[algorithm] = count
                warnings.append(f"이 색인의 미디어 행 {count:,}건에 {algorithm.upper()} 해시가 없어 이 알고리즘으로 대조할 수 없습니다")
        return counts

    def tz(self, override: str | None) -> dt.tzinfo:
        if override:
            offset = parse_offset(override)
            if offset is None:
                raise QueryError("options.tz는 +09:00 같은 UTC 오프셋이어야 합니다")
            return dt.timezone(offset)
        return index_zone(self.meta)

    def reference_ms(self, override: str | None, tz: dt.tzinfo) -> int | None:
        if override:
            return resolve_time(override, 0, end=False, tz=tz, ref_ms=None)
        row = self.connection.execute("SELECT MAX(ts) FROM search_doc").fetchone()
        return int(row[0]) if row and row[0] is not None else None

    def reset_query_state(self) -> None:
        """Drop an earlier query's temp tables before preparing another on this connection.

        Hash sets stay attached (``hashset_aliases``) and are reused: SQLite refuses DETACH inside the read
        transaction that keeps every term of a request on one index snapshot."""
        connection = self.connection
        for (name,) in connection.execute("SELECT name FROM temp.sqlite_master WHERE type = 'table'").fetchall():
            connection.execute(f'DROP TABLE temp."{name}"')

    def prepare(
        self,
        parsed: ParsedQuery,
        options: SearchOptions,
        *,
        review_provider: ReviewProvider | None,
        hashset_resolver: HashsetResolver | None,
        row_mode: bool,
    ) -> Prepared:
        tz = self.tz(options.tz)
        ctx = CompileContext(
            connection=self.connection,
            tokenizer=self.tokenizer,
            tz=tz,
            ref_ms=self.reference_ms(options.reference_ts, tz),
            options=options,
            review_provider=review_provider,
            hashset_resolver=hashset_resolver,
            zone_undetermined=self.zone_undetermined,
            fixed_offset_note="" if options.tz else str(self.meta.get("tz_note") or ""),
            connection_aliases=self.hashset_aliases,
        )
        ctx.warnings.extend(parsed.warnings)
        compiler = Compiler(ctx)
        assert parsed.root is not None
        where, params = compiler.compile(parsed.root)
        hide = [str(hashset_id) for hashset_id in options.hide_hashsets[:MAX_LIST_ITEMS]]
        hidden = compiler.hidden_clause(hide)
        if hidden is not None:
            where = f"({where}) AND NOT ({hidden})"
        ctx.text_scope = compiler.uncertain_scope(parsed.root, hidden)
        ctx.clock_scope = compiler.uncertain_scope(parsed.root, hidden, clocks=True)
        prepared = Prepared(where=where, bindings=params, ctx=ctx)
        if row_mode and not ctx.regex_jobs:
            row_compiler = Compiler(ctx, mode="row")
            row_where, row_params = row_compiler.compile(parsed.root)
            row_hidden = row_compiler.hidden_clause(hide)
            if row_hidden is not None:
                row_where = f"({row_where}) AND NOT ({row_hidden})"
            ctx.text_scope = row_compiler.uncertain_scope(parsed.root, row_hidden)
            prepared.row_where, prepared.row_params = row_where, row_params
        return prepared

    def run_regex_jobs(self, prepared: Prepared) -> None:
        """Match every ``re:`` term's candidates in Python (cooperative; raises :class:`Interrupted`)."""
        if prepared.ctx.regex_jobs:
            self.connection.execute("CREATE TEMP TABLE rx_cut (doc_id INTEGER, job TEXT, PRIMARY KEY (doc_id, job)) WITHOUT ROWID")
        for job in prepared.ctx.regex_jobs:
            self.connection.execute(f"CREATE TEMP TABLE IF NOT EXISTS {job.table} (doc_id INTEGER PRIMARY KEY)")
        for job in prepared.ctx.regex_jobs:
            spans = prepared.regex_spans.setdefault(job.table, {})
            if job.literal and self.tokenizer == TOKENIZER_TRIGRAM and "%" not in job.literal and "_" not in job.literal:
                sql = "SELECT d.doc_id, d.text FROM search_doc d WHERE d.doc_id IN (SELECT rowid FROM search_text WHERE text LIKE ?) ORDER BY d.doc_id"
                params: list[object] = [f"%{job.literal}%"]
            elif job.literal:
                sql = "SELECT doc_id, text FROM search_doc WHERE text IS NOT NULL AND instr(lower(text), ?) > 0 ORDER BY doc_id"
                params = [ascii_lower(job.literal)]
            else:
                sql = "SELECT doc_id, text FROM search_doc WHERE text IS NOT NULL ORDER BY doc_id"
                params = []
            cursor = self.connection.cursor()
            found: list[tuple[int]] = []
            checked = 0
            try:
                cursor.execute(sql, params)
                while True:
                    chunk = cursor.fetchmany(REGEX_FETCH)
                    if not chunk:
                        job.checked_through = CHECKED_ALL
                        break
                    for doc_id, text in chunk:
                        # WHY: Gaps in the ordered SQLite scan already failed the literal filter.
                        job.checked_through = doc_id - 1
                        checked += 1
                        if checked % REGEX_CHECK_ROWS == 0:
                            self.budget.check()
                        try:
                            span = job.matcher.search(str(text or ""))
                        except (RowTimeout, RowTruncated) as exc:
                            if isinstance(exc, RowTruncated):
                                prepared.regex_long_rows += 1
                                prepared.regex_row_cap = exc.limit
                            else:
                                prepared.regex_unchecked += 1
                            self.connection.execute("INSERT INTO temp.rx_cut VALUES (?, ?)", (doc_id, job.table))
                            continue
                        if span is not None:
                            found.append((doc_id,))
                            if job.positive:
                                spans[doc_id] = span
                    if found:
                        self.connection.executemany(f"INSERT INTO temp.{job.table} VALUES (?)", found)
                        found.clear()
                    job.checked_through = chunk[-1][0]
                    self.budget.check()
            except sqlite3.OperationalError as exc:
                if self.budget.expired():
                    raise Interrupted(self.budget.reason or "") from exc
                raise
            finally:
                cursor.close()
                if found:
                    self.connection.executemany(f"INSERT OR IGNORE INTO temp.{job.table} VALUES (?)", found)

    def materialize(self, where: str, params: list[object], *, table: str = "m") -> tuple[int, bool]:
        """One pass of the predicate -> ``temp.<table>`` (at most ``TOTAL_CAP + 1`` rows); ``(rows, capped)``."""
        connection = self.connection
        connection.execute(f"DROP TABLE IF EXISTS temp.{table}")
        connection.execute(
            f"CREATE TEMP TABLE {table} (doc_id INTEGER PRIMARY KEY, group_id INTEGER, ts INTEGER, domain TEXT, "
            "collection TEXT, artifact_type TEXT, ts_kind TEXT, ts_labels TEXT, actor TEXT, computer TEXT, first INTEGER)"
        )
        try:
            # ``first``: the group's representative row in this result (the primary row when it matched).
            inserted = connection.execute(
                f"INSERT INTO temp.{table} (doc_id, group_id, ts, domain, collection, artifact_type, ts_kind, ts_labels, actor, computer, first) "
                "SELECT d.doc_id, d.group_id, d.ts, d.domain, d.collection, d.artifact_type, d.ts_kind, d.ts_labels, d.actor, d.computer, d.doc_id = d.group_id "
                f"FROM search_doc d WHERE {where} LIMIT ?",
                [*params, TOTAL_CAP + 1],
            )
            count = inserted.rowcount
            capped = count > TOTAL_CAP
            if capped:
                # WHY: SQLite may visit IDs out of order, so the largest ID need not be the lookahead.
                connection.execute(f"DELETE FROM temp.{table} WHERE doc_id = ?", (inserted.lastrowid,))
                count -= 1
            connection.execute(f"CREATE INDEX temp.{table}_group ON {table}(group_id)")
            # Groups whose primary row did not match (a time window hit only a repeated row): their smallest row.
            connection.execute(
                f"UPDATE temp.{table} SET first = 1 WHERE doc_id IN (SELECT MIN(doc_id) FROM temp.{table} "
                f"WHERE doc_id != group_id AND group_id NOT IN (SELECT doc_id FROM temp.{table}) GROUP BY group_id)"
            )
        except sqlite3.OperationalError as exc:
            if self.budget.expired():
                raise Interrupted(self.budget.reason or "") from exc
            raise
        return count, capped
