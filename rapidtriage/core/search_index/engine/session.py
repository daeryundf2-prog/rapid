"""One read-only index connection: query preparation, regex pre-pass and the materialised result."""

from __future__ import annotations

import datetime as dt
import functools
import sqlite3
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ..query import MAX_LIST_ITEMS, ParsedQuery, QueryError
from ..regex_guard import LONG_ROW_SECONDS, RowTimeout, RowTruncated
from ..schema import (
    QUERY_GRACE_SECONDS,
    TOKENIZER_TRIGRAM,
    media_missing_hash_counts,
    open_read_only,
)
from ..staleness import CUT_ROW_NAMES
from ..textutil import parse_offset
from ..zone import index_zone, named_zone
from .budget import Budget, Interrupted
from .compiler import (
    CompileContext,
    Compiler,
    HashsetResolver,
    ReviewProvider,
    SearchOptions,
)
from .sql_functions import register_functions
from .values import ascii_lower, resolve_time
from .wall_clocks import undecided_sql

# The aggregate pass materialises at most this many matching rows (memory guard).
TOTAL_CAP = 1_000_000
GRACE_SECONDS = QUERY_GRACE_SECONDS
PROGRESS_OPCODES = 20_000
REGEX_FETCH = 16  # WHY: a document row holds its whole evidence text, up to 50 MB.
REGEX_CHECK_ROWS = 64
UNDECIDED_COUNT_MAX = 10_000
UNDECIDED_COUNT_SECONDS = 0.5
CUT_ROWS_SECONDS = 1.0


@dataclass
class Prepared:
    """A compiled query: set-mode predicate, optional row-mode predicate, regex jobs done."""

    where: str
    params: list[object]
    ctx: CompileContext
    row_where: str | None = None
    row_params: list[object] = field(default_factory=list)
    reach_where: str = ""
    reach_params: list[object] = field(default_factory=list)
    open_where: str = ""
    """Rows the search returns or only the unknown zone or hour of their time keeps out; ``sure_where``: those it returns."""
    open_params: list[object] = field(default_factory=list)
    sure_where: str = ""
    sure_params: list[object] = field(default_factory=list)
    regex_spans: dict[str, dict[int, tuple[int, int]]] = field(default_factory=dict)
    regex_unchecked: int = 0
    regex_long_rows: int = 0
    regex_row_cap: int = 0
    regex_long_names: list[str] = field(default_factory=list)


def long_row_warning(prepared: Prepared) -> str:
    """Warning for long rows the regex pre-pass could not check to their end in the time it has."""
    names = prepared.regex_long_names
    more = " 등" if prepared.regex_long_rows > len(names) else ""
    return (
        f"본문이 긴 행 {prepared.regex_long_rows:,}개는 정규식으로 앞 {prepared.regex_row_cap:,}자만 확인했고 "
        f"뒷부분은 시간 안에 끝까지 확인하지 못했습니다: {', '.join(names)}{more}"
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

    def warn_undecided_times(self, prepared: Prepared, *, collapse: bool) -> bool:
        """Name the indexed times whose unknown zone or hour decides about the asked range (whatever else is asked), and
        return whether one of them could add a result (a group with ``collapse``) to this search.

        Called with the result at hand: both looks have a short budget of their own and take nothing from the search."""
        ctx = prepared.ctx
        if not ctx.undecided_windows or self.budget.cancelled:
            return False
        undecided, params = undecided_sql(ctx.undecided_windows)
        try:
            count = self._briefly(f"SELECT COUNT(*) FROM (SELECT 1 FROM search_doc WHERE {undecided} LIMIT ?)", [*params, UNDECIDED_COUNT_MAX + 1])
        except Interrupted:
            ctx.warn("시간대를 알 수 없는 현지 시각과 날짜만 있는 기록이 이 시간 범위 안인지 판정할 수 없어 결과에서 빠졌을 수 있습니다(많아서 세지 못함)")
            count = None
        if count == 0:
            return False
        if count is not None:
            number = f"{count:,}건은" if count <= UNDECIDED_COUNT_MAX else f"{UNDECIDED_COUNT_MAX:,}건 이상은"
            ctx.warn(
                f"시간대를 알 수 없는 현지 시각과 날짜만 있는 기록 {number} 이 시간 범위 안인지 판정할 수 없어 결과에서 빠집니다"
                "(다른 검색 조건은 따지지 않은 수)"
            )
        settled = "d.group_id = u.group_id" if collapse else "d.doc_id = u.doc_id"
        try:
            return bool(
                self._briefly(
                    f"SELECT EXISTS (SELECT 1 FROM (SELECT d.doc_id, d.group_id FROM (SELECT doc_id FROM search_doc WHERE {undecided}) w "
                    f"CROSS JOIN search_doc d ON d.doc_id = w.doc_id WHERE {prepared.open_where}) u "
                    f"WHERE NOT EXISTS (SELECT 1 FROM search_doc d WHERE {settled} AND ({prepared.sure_where})))",
                    [*params, *prepared.open_params, *prepared.sure_params],
                )
            )
        except Interrupted:
            return True

    def _briefly(self, sql: str, params: list[object]) -> int:
        """The number ``sql`` selects; :class:`Interrupted` when it takes longer than ``UNDECIDED_COUNT_SECONDS``."""
        search = self.budget
        self.budget = Budget(UNDECIDED_COUNT_SECONDS, search.cancel_event)
        try:
            return int(self.connection.execute(sql, params).fetchone()[0])
        except sqlite3.OperationalError as exc:
            if self.budget.expired():
                raise Interrupted(self.budget.reason or "") from exc
            raise
        finally:
            self.budget = search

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
            zone = dt.timezone(offset) if offset is not None else named_zone(override)
            if zone is None:
                raise QueryError("options.tz는 +09:00 같은 UTC 오프셋이나 Asia/Seoul 같은 시간대 이름이어야 합니다")
            return zone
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
        prepared = Prepared(where=where, params=params, ctx=ctx)
        if ctx.searches_text:
            prepared.reach_where, prepared.reach_params = Compiler(ctx, mode="reach").compile(parsed.root)
            if hidden is not None:
                prepared.reach_where = f"({prepared.reach_where}) AND NOT ({hidden})"
        if (row_mode and not ctx.regex_jobs) or ctx.undecided_windows:
            row_compiler = Compiler(ctx, mode="row", regex_tables=compiler.regex_tables)
            row_where, row_params = row_compiler.compile(parsed.root)
            shown = "" if hidden is None else f" AND NOT ({row_compiler.hidden_clause(hide)})"
            if row_mode and not ctx.regex_jobs:
                prepared.row_where, prepared.row_params = f"({row_where}){shown}", row_params
            if ctx.undecided_windows:
                prepared.sure_where, prepared.sure_params = f"({row_where}){shown}", row_params
                open_where, prepared.open_params = Compiler(ctx, mode="row", undecided=True, regex_tables=compiler.regex_tables).compile(parsed.root)
                prepared.open_where = f"({open_where}){shown}"
        return prepared

    def run_regex_jobs(self, prepared: Prepared) -> None:
        """Match every ``re:`` term's candidates in Python (cooperative; raises :class:`Interrupted`)."""
        for job in prepared.ctx.regex_jobs:
            self.connection.execute(f"CREATE TEMP TABLE IF NOT EXISTS {job.table} (doc_id INTEGER PRIMARY KEY, s INTEGER, e INTEGER)")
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
            cursor = self.connection.execute(sql, params)
            found: list[tuple[int, int, int]] = []
            checked = 0
            try:
                while True:
                    chunk = cursor.fetchmany(REGEX_FETCH)
                    if not chunk:
                        break
                    for doc_id, text in chunk:
                        checked += 1
                        if checked % REGEX_CHECK_ROWS == 0:
                            self.budget.check()
                        try:
                            span = job.matcher.search(str(text or ""), earliest=False)
                        except RowTimeout:
                            prepared.regex_unchecked += 1
                            continue
                        except RowTruncated as exc:
                            try:
                                span = job.matcher.search_whole(str(text), min(self.budget.deadline, time.monotonic() + LONG_ROW_SECONDS), earliest=False)
                            except RowTimeout:
                                prepared.regex_long_rows += 1
                                prepared.regex_row_cap = exc.limit
                                if len(prepared.regex_long_names) < CUT_ROW_NAMES:
                                    prepared.regex_long_names.append(self._row_name(doc_id))
                                continue
                        if span is not None:
                            found.append((int(doc_id), span[0], span[1]))
                            spans[int(doc_id)] = span
                    if found:
                        self.connection.executemany(f"INSERT OR IGNORE INTO temp.{job.table} VALUES (?, ?, ?)", found)
                        found.clear()
                    self.budget.check()
            except sqlite3.OperationalError as exc:
                if self.budget.expired():
                    raise Interrupted(self.budget.reason or "") from exc
                raise
            finally:
                cursor.close()
                if found:
                    self.connection.executemany(f"INSERT OR IGNORE INTO temp.{job.table} VALUES (?, ?, ?)", found)

    def cut_rows_in_reach(self, prepared: Prepared) -> list[tuple[str, str]] | None:
        """``(domain, path or title)`` of the shortened rows the other conditions of a text search let through.

        ``None``: not known within its own short time (an index of an earlier build has no list of its shortened rows)."""
        search, self.budget = self.budget, Budget(CUT_ROWS_SECONDS, self.budget.cancel_event)
        try:
            return [
                (str(domain), str(name or ""))
                for domain, name in self.connection.execute(
                    "SELECT p.domain, COALESCE(NULLIF(p.path, ''), p.title) FROM search_doc p WHERE p.truncated = 1 AND p.doc_id = p.group_id "
                    f"AND EXISTS (SELECT 1 FROM search_doc d WHERE d.group_id = p.doc_id AND ({prepared.reach_where}))",
                    prepared.reach_params,
                )
            ]
        except sqlite3.OperationalError:
            if not self.budget.expired():
                raise
            return None
        finally:
            self.budget = search

    def _row_name(self, doc_id: int) -> str:
        path, title = self.connection.execute("SELECT path, title FROM search_doc WHERE doc_id = ?", (doc_id,)).fetchone()
        return str(path or title)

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
            connection.execute(
                f"INSERT INTO temp.{table} (doc_id, group_id, ts, domain, collection, artifact_type, ts_kind, ts_labels, actor, computer, first) "
                "SELECT d.doc_id, d.group_id, d.ts, d.domain, d.collection, d.artifact_type, d.ts_kind, d.ts_labels, d.actor, d.computer, d.doc_id = d.group_id "
                f"FROM search_doc d WHERE {where} LIMIT ?",
                [*params, TOTAL_CAP + 1],
            )
            count = int(connection.execute(f"SELECT COUNT(*) FROM temp.{table}").fetchone()[0])
            capped = count > TOTAL_CAP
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
