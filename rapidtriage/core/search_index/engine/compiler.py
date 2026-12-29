"""Compilation of a parsed query into one parameterised SQL predicate."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ...files import CATEGORY_RULES
from ..query import Group, Node, Not, QueryError, Term, Value, validate_regex
from ..regex_guard import GuardedRegex
from ..row_values import (
    FILE_HASH_FIELD,
    FILE_SUBJECT_TYPE_SUFFIXES,
    WHOLE_FILE_KINDS,
    unindexed_value_note,
)
from ..schema import TOKENIZER_TRIGRAM
from ..textutil import (
    HASH_LENGTHS,
    WINDOWS_PREFIXES,
    Zone,
    fold,
    nfc,
    normalize_hash,
    path_key,
)
from ..zone import offset_sql
from .values import (
    _bool,
    _items,
    _scalar,
    ascii_lower,
    glob_escape,
    glob_to_like,
    like_escape,
    parse_duration,
    parse_size,
    resolve_time,
    splits_millisecond,
)
from .wall_clocks import Window, any_of, inside_sql

MAX_HASHSETS = 8
AFTER_HOURS_START = 22
AFTER_HOURS_END = 6
AROUND_MAX_SPANS = 256
AROUND_REFERENCE_ROWS = 4096
AROUND_REF_RE = re.compile(
    r"^(?:(?P<collection>[a-z]+)(?::(?P<kind>[A-Za-z0-9_.-]{1,64}))?)?(?P<locator>/(?:artifacts|candidates|inventory|events|indicators|results|rows|entries)/\d{1,12})$"
)
HASHSET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ANALYSIS_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

DOMAINS = frozenset(
    {"os", "execution", "filesystem", "registry", "eventlog", "web", "messaging", "cloud", "media", "mobile", "devices",
     "anti-forensics", "incident", "memory", "location", "other"}
)
COLLECTIONS = frozenset({"files", "docs", "artifacts", "indicators", "analysis"})
EXTSETS: dict[str, tuple[str, ...]] = {
    "documents": CATEGORY_RULES["documents"]["extensions"],
    "executables": CATEGORY_RULES["executables"]["extensions"],
    "archives": CATEGORY_RULES["archives"]["extensions"],
    "images": CATEGORY_RULES.get("images", {}).get("extensions", (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".webp")),
    "scripts": (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".sh", ".pl", ".rb"),
    "config": (".ini", ".cfg", ".conf", ".xml", ".json", ".yaml", ".yml", ".reg", ".inf", ".plist", ".config"),
    "db": CATEGORY_RULES["databases"]["extensions"],
    "email": CATEGORY_RULES["emails"]["extensions"],
}
REVIEW_FIELDS = frozenset({"review", "tag", "note", "bookmark"})
BOOKMARK_TAG = "북마크"


@dataclass
class SearchOptions:
    tz: str | None = None
    reference_ts: str | None = None
    case_sensitive: bool = False
    whole_word: bool = False
    hide_hashsets: list[str] = field(default_factory=list)

    def cache_key(self) -> dict[str, object]:
        return {
            "tz": self.tz or "",
            "reference_ts": self.reference_ts or "",
            "case_sensitive": self.case_sensitive,
            "whole_word": self.whole_word,
            "hide_hashsets": sorted(self.hide_hashsets),
        }


ReviewProvider = Callable[[], list[Mapping[str, object]] | None]
HashsetResolver = Callable[[str], Path | None]


# ---------------------------------------------------------------------------
# compiler
# ---------------------------------------------------------------------------


@dataclass
class RegexJob:
    """One ``re:`` term: matched in Python into ``temp.<table>`` before the predicate runs."""

    table: str
    pattern: str
    flags: str
    literal: str
    matcher: GuardedRegex
    positive: bool
    position: int


@dataclass
class Driver:
    """A top-level positive keyword whose FTS order drives the first page."""

    literal: str


@dataclass
class CompileContext:
    connection: sqlite3.Connection
    tokenizer: str
    tz: Zone
    ref_ms: int | None
    options: SearchOptions
    review_provider: ReviewProvider | None = None
    hashset_resolver: HashsetResolver | None = None
    warnings: list[str] = field(default_factory=list)
    hash_algorithms: set[str] = field(default_factory=set)
    gap_seconds: int | None = None
    time_range: tuple[int | None, int | None] | None = None
    submillisecond: bool = False
    uses_time: bool = False
    """Any time condition, also inside NOT and OR, where there is no single ``time_range``."""
    text_terms: list[tuple[str, str]] = field(default_factory=list)  # (field, literal)
    near_terms: list[tuple[str, str, int]] = field(default_factory=list)
    regex_jobs: list[RegexJob] = field(default_factory=list)
    drivers: list[Driver] = field(default_factory=list)
    attached: dict[str, str] = field(default_factory=dict)
    connection_aliases: dict[str, str] = field(default_factory=dict)
    temp_tables: int = 0
    uses_review: bool = False
    searches_text: bool = False
    text_domains: set[str] = field(default_factory=set)
    zone_undetermined: int = 0
    # WHY: the ranges asked for; evidence times of unknown zone at their limits are counted once the result is there.
    undecided_windows: list[Window] = field(default_factory=list)
    fixed_offset_note: str = ""
    _marks: list[Mapping[str, object]] | None = None

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def warn_undetermined_times(self) -> None:
        """The hour of the evidence clock and gaps need UTC instants; say how many indexed times are none."""
        if self.fixed_offset_note:
            self.warn(self.fixed_offset_note)
        if self.zone_undetermined:
            self.warn(
                f"시간대를 알 수 없는 현지 시각과 날짜만 있는 기록 {self.zone_undetermined:,}건은 시간 조건으로 판정하지 않아 결과에서 빠집니다"
            )


def after_hours_sql(column: str, offset: str) -> str:
    """``column`` (epoch ms) lies in the night hours of the clock ``offset`` seconds (SQL) east of UTC."""
    clock = f"((({column} / 1000 + {offset}) % 86400) + 86400) % 86400"
    return f"({clock} >= {AFTER_HOURS_START * 3600} OR {clock} < {AFTER_HOURS_END * 3600})"


class Compiler:
    """``mode="set"`` for the whole index, ``mode="row"`` for checking known candidates.

    ``mode="reach"`` takes every text condition as undecided: the rows it keeps are those a text search could still
    return if the part of their text that was cut at a cap held what is asked.

    ``undecided``: rows only the unknown zone or hour of their time decides about are let through as well.
    ``regex_tables``: those another compiler of the same query filled, the only way to check a regex in row mode."""

    def __init__(
        self, ctx: CompileContext, *, mode: str = "set", undecided: bool = False, regex_tables: dict[int, str] | None = None
    ) -> None:
        self.ctx = ctx
        self.mode = mode
        self.undecided = undecided
        self.regex_tables: dict[int, str] = {} if regex_tables is None else regex_tables

    def compile(self, node: Node, *, negated: bool = False, top: bool = True) -> tuple[str, list[object]]:
        if isinstance(node, Term):
            return self.term(node, negated, top)
        if isinstance(node, Not):
            sql, params = self.compile(node.child, negated=not negated, top=False)
            return f"NOT COALESCE(({sql}), 0)", params
        assert isinstance(node, Group)
        parts: list[str] = []
        params: list[object] = []
        for child in node.children:
            sql, child_params = self.compile(child, negated=negated, top=top and node.op == "AND")
            parts.append(f"({sql})")
            params.extend(child_params)
        return f" {node.op} ".join(parts), params

    # -- helpers -------------------------------------------------------------

    def group_in(self, column: str, source: str, where: str) -> str:
        """Rows whose group has a matching row in ``source`` (``column`` = its doc id)."""
        if self.mode == "row":
            return f"EXISTS (SELECT 1 FROM {source} WHERE {column} = d.group_id AND ({where}))"
        return f"d.group_id IN (SELECT {column} FROM {source} WHERE {where})"

    def _fts_ok(self, literal: str) -> bool:
        return self.ctx.tokenizer == TOKENIZER_TRIGRAM and len(literal) >= 3 and "%" not in literal and "_" not in literal

    def text_check(self, literal: str, extra: str = "", extra_params: Sequence[object] = ()) -> tuple[str, list[object]]:
        """Rows whose primary text contains ``literal`` (+ ``extra`` on ``{text}`` and ``{data_lines}``)."""
        if self.mode == "row":
            sql = "p.text IS NOT NULL AND instr(lower(p.text), ?) > 0"
            params: list[object] = [ascii_lower(literal)]
            if extra:
                sql += " AND " + extra.format(text="p.text", data_lines="p.data_lines")
                params.extend(extra_params)
            return f"EXISTS (SELECT 1 FROM search_doc p WHERE p.doc_id = d.group_id AND {sql})", params
        if self._fts_ok(literal):
            sql = "SELECT rowid FROM search_text WHERE text LIKE ?"
            params = [f"%{literal}%"]
            data_lines = "(SELECT data_lines FROM search_doc WHERE doc_id = search_text.rowid)"
        else:
            sql = "SELECT doc_id FROM search_doc WHERE text IS NOT NULL AND instr(lower(text), ?) > 0"
            params = [ascii_lower(literal)]
            data_lines = "data_lines"
        if extra:
            sql += " AND " + extra.format(text="text", data_lines=data_lines)
            params.extend(extra_params)
        return f"d.group_id IN ({sql})", params

    def add_driver(self, literal: str, negated: bool, top: bool) -> None:
        if self.mode == "set" and top and not negated and self._fts_ok(literal):
            self.ctx.drivers.append(Driver(literal))

    # -- text --------------------------------------------------------------

    def regex_term(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        key = id(term)
        table = self.regex_tables.get(key)
        if table is None:
            flags = value.flags if value.kind == "regex" else ""
            info = validate_regex(value.text, value.pos or term.pos, flags)
            self.ctx.temp_tables += 1
            table = f"rx_{self.ctx.temp_tables}"
            self.regex_tables[key] = table
            literal = info.literal if len(info.literal) >= 3 else ""
            if not literal:
                self.ctx.warn("정규식에 3자 이상 고정 문자열이 없어 전체 본문을 훑습니다(느릴 수 있음)")
            self.ctx.regex_jobs.append(
                RegexJob(table, value.text, flags, literal, GuardedRegex(info.compiled), not negated, value.pos or term.pos)
            )
        return f"d.group_id IN (SELECT doc_id FROM temp.{table})", []

    def warn_letter_case(self, literal: str) -> None:
        if not self.ctx.options.case_sensitive and any(not char.isascii() and char.lower() != char.upper() for char in literal):
            self.ctx.warn("영문자(A~Z)가 아닌 글자는 대소문자를 구분해 찾습니다(É와 é, И와 и는 다른 글자). 필요하면 OR로 함께 찾으세요")

    def text_term(self, term: Term, value: Value, negated: bool, top: bool) -> tuple[str, list[object]]:
        name = term.field
        if self.ctx.options.whole_word and name == "kw":
            name = "word"
        if name == "re" or value.kind == "regex":
            if self.mode == "row" and id(term) not in self.regex_tables:
                raise QueryError("정규식은 행 검사 모드에서 쓸 수 없습니다")  # callers never compile regexes in row mode
            return self.regex_term(term, value, negated)
        if name == "near":
            items = _items(value)
            if len(items) != 3 or any(item.kind not in {"token", "phrase"} for item in items):
                raise QueryError("near:(단어1, 단어2, 거리) 형식이어야 합니다", value.pos or term.pos)
            left, right = nfc(items[0].text.strip()), nfc(items[1].text.strip())
            try:
                distance = int(items[2].text.strip())
            except ValueError as exc:
                raise QueryError("near: 거리는 단어 수(정수)여야 합니다", items[2].pos) from exc
            if not 0 <= distance <= 100:
                raise QueryError("near: 거리는 0~100 단어여야 합니다", items[2].pos)
            if not left or not right:
                raise QueryError("빈 검색어입니다", value.pos or term.pos)
            self.warn_letter_case(left + right)
            if not negated and self.mode == "set":
                self.ctx.text_terms.extend([("near", left), ("near", right)])
                self.ctx.near_terms.append((left, right, distance))
            self.add_driver(left, negated, top)
            extra = "sx_near({text}, ?, ?, ?, ?)"
            params: list[object] = [left, right, distance, int(self.ctx.options.case_sensitive)]
            if self.mode == "set" and self._fts_ok(right):
                extra += " AND {text} LIKE ?"
                params.append(f"%{right}%")
            return self.text_check(left, extra, params)
        parts: list[str] = []
        params = []
        items = _items(value)
        for item in items:
            literal = nfc(_scalar(item, name))
            if not literal:
                raise QueryError("빈 검색어입니다", item.pos or term.pos)
            self.warn_letter_case(literal)
            if not negated and self.mode == "set":
                self.ctx.text_terms.append((name, literal))
                if note := unindexed_value_note(literal):
                    self.ctx.warn(f"'{literal}': {note}")
            digest = normalize_hash(literal)
            if digest is not None:
                # WHY: record digests are kept in search_hash and left out of the text index.
                self.ctx.hash_algorithms.add(digest[0])
                sql, sql_params = self._hash_clause([digest])
                parts.append(sql)
                params.extend(sql_params)
            elif len(items) == 1:
                self.add_driver(literal, negated, top)
            extra = ""
            extra_params: list[object] = []
            if name == "word":
                extra, extra_params = "sx_word({text}, ?, ?)", [literal, int(self.ctx.options.case_sensitive)]
            elif self.ctx.options.case_sensitive:
                extra, extra_params = "instr({text}, ?) > 0", [literal]
            sql, sql_params = self.text_check(literal, extra, extra_params)
            parts.append(sql)
            params.extend(sql_params)
        return " OR ".join(parts), params

    # -- fields ------------------------------------------------------------

    def term(self, term: Term, negated: bool, top: bool) -> tuple[str, list[object]]:
        name = term.field
        value = term.value
        if name in {"kw", "word", "re", "near"} or name.startswith("data."):
            self.ctx.searches_text = True
            if self.mode == "reach":
                return ("0" if negated else "1"), []
        if name in {"kw", "word", "re", "near"}:
            return self.text_term(term, value, negated, top)
        if name.startswith("data."):
            return self.data_field(term, negated, top)
        if name in REVIEW_FIELDS:
            self.ctx.uses_review = True
        handler = getattr(self, "field_" + name, None)
        if handler is None:
            raise QueryError(f"알 수 없는 필드입니다: {name}", term.pos)
        if name in {"time", "around", "in"}:
            return handler(term, value, negated, top)
        return handler(term, value, negated)

    def data_field(self, term: Term, negated: bool, top: bool) -> tuple[str, list[object]]:
        data_name = term.field[5:]
        if not data_name:
            raise QueryError("data. 뒤에 EventData 필드 이름이 필요합니다", term.pos)
        parts: list[str] = []
        params: list[object] = []
        items = _items(term.value)
        for item in items:
            raw = _scalar(item, term.field)
            prefix = raw.endswith("*")
            wanted = raw[:-1] if prefix else raw
            literal = nfc(f"{data_name}={wanted}")
            self.warn_letter_case(literal)
            if len(items) == 1:
                self.add_driver(literal, negated, top)
            sql, sql_params = self.text_check(literal, "sx_data({text}, {data_lines}, ?, ?, ?)", (data_name, wanted, 1 if prefix else 0))
            parts.append(sql)
            params.extend(sql_params)
        return " OR ".join(parts), params

    def field_time(self, term: Term, value: Value, negated: bool, top: bool) -> tuple[str, list[object]]:
        if value.kind == "range":
            low = resolve_time(value.low, value.pos, end=False, tz=self.ctx.tz, ref_ms=self.ctx.ref_ms)
            high = resolve_time(value.high, value.pos, end=True, tz=self.ctx.tz, ref_ms=self.ctx.ref_ms)
        elif value.kind in {"token", "phrase"}:
            low = resolve_time(value.text, value.pos, end=False, tz=self.ctx.tz, ref_ms=self.ctx.ref_ms)
            high = resolve_time(value.text, value.pos, end=True, tz=self.ctx.tz, ref_ms=self.ctx.ref_ms)
        else:
            raise QueryError("time: 값은 [시작 .. 끝] 또는 날짜여야 합니다", value.pos or term.pos)
        low_text, high_text = (value.low, value.high) if value.kind == "range" else (value.text, value.text)
        low_split, high_split = splits_millisecond(low_text, end=False), splits_millisecond(high_text, end=True)
        if low_split or high_split:
            self.ctx.submillisecond = True
            self.ctx.warn("색인은 밀리초 단위입니다. 밀리초 미만 경계의 결과는 원본 시각으로 확인하세요.")
        if low is not None and high is not None:
            if low > high:
                raise QueryError("시간 범위의 시작이 끝보다 늦습니다", value.pos or term.pos)
            if low == high:
                self.ctx.warn("시간 범위의 길이가 0입니다(그 한 순간만 찾습니다)")
        if not negated and top and self.ctx.time_range is None:
            self.ctx.time_range = (low, high)
        clauses = ["d.ts IS NOT NULL"]
        params: list[object] = []
        # WHY: an evidence record in a millisecond the bound splits can lie on either side: a search keeps it, and so does its exclusion.
        if low is not None:
            clauses.append("d.ts >= ?")
            params.append(low + (negated and low_split))
        if high is not None:
            clauses.append("d.ts <= ?")
            params.append(high - (negated and high_split))
        return self._with_wall_clocks(" AND ".join(clauses), params, [low, high], negated)

    def _with_wall_clocks(
        self, instants: str, params: list[object], windows: list[int | None], negated: bool
    ) -> tuple[str, list[object]]:
        """``instants`` or a time of unknown zone that lies in one of ``windows`` (low, high, ...) whatever its zone."""
        self.ctx.uses_time = True
        if self.ctx.fixed_offset_note:
            self.ctx.warn(self.ctx.fixed_offset_note)
        if not self.ctx.zone_undetermined:
            return instants, params
        asked = [Window(low, high) for low, high in zip(windows[::2], windows[1::2], strict=True)]
        if self.mode == "set":
            self.ctx.undecided_windows.extend(window for window in asked if window not in self.ctx.undecided_windows)
        # WHY: NOT turns the clause around, and an undecided timestamp belongs to neither side.
        walls, wall_params = inside_sql("d.ts_wall", asked, undecided=negated != self.undecided)
        return f"(({instants}) OR {walls})", [*params, *wall_params]

    def field_around(self, term: Term, value: Value, negated: bool, top: bool) -> tuple[str, list[object]]:
        items = _items(value)
        if not 1 <= len(items) <= 2:
            raise QueryError("around:(<로케이터>, 5m) 형식이어야 합니다", value.pos or term.pos)
        reference = _scalar(items[0], "around")
        window = parse_duration(items[1].text, items[1].pos, label="around:") if len(items) == 2 else 300
        if window > 7 * 86400:
            raise QueryError("around: 기간은 최대 7d입니다", items[-1].pos)
        if window == 0:
            self.ctx.warn("around: 기간이 0이라 기준 행과 같은 시각만 찾습니다")
        times = self.reference_times(reference, items[0].pos or term.pos)
        spans: list[list[int]] = []
        for millis in times:
            low, high = millis - window * 1000, millis + window * 1000
            if spans and low <= spans[-1][1]:
                spans[-1][1] = high
            else:
                spans.append([low, high])
        if len(spans) > AROUND_MAX_SPANS:
            self.ctx.warn(
                f"around: 기준 시각 {len(times):,}개의 주변 구간 {len(spans):,}개 중 이른 {AROUND_MAX_SPANS}개 구간만 찾습니다"
            )
            spans = spans[:AROUND_MAX_SPANS]
        if not negated and top and self.ctx.time_range is None:
            self.ctx.time_range = (spans[0][0], spans[-1][1])
        bounds: list[int | None] = [bound for span in spans for bound in span]
        return self._with_wall_clocks(any_of(["(d.ts BETWEEN ? AND ?)"] * len(spans)), list(bounds), bounds, negated)

    def reference_times(self, reference: str, position: int) -> list[int]:
        connection = self.ctx.connection
        if reference.isdigit():
            if len(reference) > 12:
                raise QueryError("around: doc_id가 너무 큽니다(최대 12자리)", position)
            rows = connection.execute(
                "SELECT ts FROM search_doc WHERE group_id = (SELECT group_id FROM search_doc WHERE doc_id = ?) AND ts IS NOT NULL",
                (int(reference),),
            ).fetchall()
        else:
            match = AROUND_REF_RE.match(reference)
            if match is None:
                raise QueryError("around: 기준은 doc_id 또는 <컬렉션>[:<종류>]/<로케이터> 형식이어야 합니다(예: artifacts:eventlog/artifacts/12)", position)
            sql = "SELECT ts, collection, kind FROM search_doc WHERE locator = ? AND ts IS NOT NULL"
            params: list[object] = [match.group("locator")]
            if match.group("collection"):
                sql += " AND collection = ?"
                params.append(match.group("collection"))
            if match.group("kind"):
                sql += " AND kind = ?"
                params.append(match.group("kind"))
            rows = connection.execute(sql + " LIMIT ?", [*params, AROUND_REFERENCE_ROWS + 1]).fetchall()
            if len(rows) > AROUND_REFERENCE_ROWS:
                rows = rows[:AROUND_REFERENCE_ROWS]
                self.ctx.warn(f"around: 기준 로케이터의 행이 많아 앞 {AROUND_REFERENCE_ROWS:,}개 행의 시각만 씁니다")
            owners = {(row[1], row[2]) for row in rows}
            if len(owners) > 1:
                raise QueryError("around: 기준 로케이터가 여러 컬렉션에 있습니다. <컬렉션>:<종류>를 붙이세요", position)
        times = sorted({int(row[0]) for row in rows})
        if not times:
            raise QueryError("around: 기준 행을 찾을 수 없거나, 시각이 없거나, 시간대를 알 수 없는 시각입니다", position)
        return times

    def field_tskind(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        for item in _items(value):
            kind = fold(_scalar(item, "tskind"))
            label = kind.replace("_", "-")
            family = kind.replace("-", "_")
            clauses.append("d.ts_family = ? OR d.ts_kind = ? OR (',' || d.ts_labels || ',') LIKE ?")
            params.extend([family, label, f"%,{like_escape(label)},%"])
        return " OR ".join(f"({clause})" for clause in clauses), params

    def field_in(self, term: Term, value: Value, negated: bool, top: bool) -> tuple[str, list[object]]:
        names: list[str] = []
        for item in _items(value):
            name = fold(_scalar(item, "in"))
            name = {"documents": "docs", "doc": "docs", "file": "files", "indicator": "indicators", "analyses": "analysis"}.get(name, name)
            if name not in DOMAINS and name not in COLLECTIONS:
                raise QueryError(f"알 수 없는 도메인입니다: {name}", item.pos or term.pos)
            names.append(name)
        if top and not negated and not {"artifacts", "analysis"}.intersection(names):
            domains = {"files": "filesystem", "docs": "media", "indicators": "incident"}
            self.ctx.text_domains.update(domains.get(name, name) for name in names)
        marks = ", ".join("?" for _ in names)
        return f"d.domain IN ({marks}) OR d.collection IN ({marks})", [*names, *names]

    def field_type(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        exact: list[str] = []
        clauses: list[str] = []
        params: list[object] = []
        for item in _items(value):
            text = fold(_scalar(item, "type"))
            if "*" in text or "?" in text:
                clauses.append("d.artifact_type GLOB ?")
                params.append(glob_escape(text))
            else:
                exact.append(text)
        if exact:
            clauses.insert(0, f"d.artifact_type IN ({', '.join('?' for _ in exact)})")
            params[0:0] = exact
        return " OR ".join(clauses), params

    def _like_column(self, column: str, term: Term, value: Value) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        for item in _items(value):
            text = nfc(_scalar(item, term.field))
            clauses.append(f"{column} LIKE ? ESCAPE '\\'")
            params.append(glob_to_like(text))
        return " OR ".join(clauses), params

    def field_actor(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._like_column("d.actor", term, value)

    def field_sid(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._like_column("d.actor_sid", term, value)

    def field_computer(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._like_column("d.computer", term, value)

    def field_afterhours(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        wanted = _bool(value, "afterhours")
        self.ctx.warn_undetermined_times()
        low, high = self.ctx.connection.execute("SELECT MIN(ts), MAX(ts) FROM search_doc").fetchone()
        inside = after_hours_sql("d.ts", offset_sql(self.ctx.tz, "d.ts", low, high))
        return f"d.ts IS NOT NULL AND {'' if wanted else 'NOT '}{inside}", []

    def field_gap(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        text = _scalar(value, "gap").lstrip(">=").strip()
        seconds = parse_duration(text, value.pos or term.pos, label="gap:")
        if seconds < 60:
            raise QueryError("gap: 기간은 1m 이상이어야 합니다", value.pos or term.pos)
        self.ctx.gap_seconds = seconds
        self.ctx.warn_undetermined_times()
        return "d.ts IS NOT NULL", []

    def _hash_clause(self, pairs: list[tuple[str, str]]) -> tuple[str, list[object]]:
        values = ", ".join("(?, ?)" for _ in pairs)
        params: list[object] = [part for pair in pairs for part in pair]
        return f"d.group_id IN (SELECT doc_id FROM search_hash WHERE (algorithm, value) IN (VALUES {values}))", params

    def field_hash(self, term: Term, value: Value, negated: bool, *, algorithm: str | None = None) -> tuple[str, list[object]]:
        pairs: list[tuple[str, str]] = []
        for item in _items(value):
            normalized = normalize_hash(_scalar(item, term.field))
            if normalized is None:
                raise QueryError("해시 형식이 아닙니다(MD5 32자·SHA-1 40자·SHA-256 64자 16진수)", item.pos or term.pos)
            if algorithm is not None and normalized[0] != algorithm:
                raise QueryError(f"{algorithm.upper()} 해시 길이가 아닙니다", item.pos or term.pos)
            pairs.append(normalized)
        self.ctx.hash_algorithms.update(algorithm for algorithm, _ in pairs)
        return self._hash_clause(pairs)

    def field_md5(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self.field_hash(term, value, negated, algorithm="md5")

    def field_sha1(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self.field_hash(term, value, negated, algorithm="sha1")

    def field_sha256(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self.field_hash(term, value, negated, algorithm="sha256")

    def hashset_alias(self, hashset_id: str, position: int, *, missing_ok: bool = False) -> str | None:
        if not HASHSET_ID_RE.fullmatch(hashset_id):
            raise QueryError(f"해시 세트 id 형식이 아닙니다: {hashset_id}", position)
        if hashset_id in self.ctx.attached:
            return self.ctx.attached[hashset_id]
        alias = self.ctx.connection_aliases.get(hashset_id)
        if alias is None:
            path = self.ctx.hashset_resolver(hashset_id) if self.ctx.hashset_resolver is not None else None
            if path is None or not path.is_file():
                if missing_ok:
                    self.ctx.warn(f"숨길 해시 세트를 찾을 수 없어 무시했습니다(삭제됨?): {hashset_id}")
                    return None
                raise QueryError(f"해시 세트를 찾을 수 없습니다: {hashset_id}", position, status=404)
            if len(self.ctx.attached) >= MAX_HASHSETS:
                raise QueryError(f"해시 세트는 한 질의에 최대 {MAX_HASHSETS}개까지 쓸 수 있습니다", position)
            if len(self.ctx.connection_aliases) >= MAX_HASHSETS:
                raise QueryError(f"해시 세트는 한 요청에 최대 {MAX_HASHSETS}개까지 쓸 수 있습니다", position)
            alias = f"hs{len(self.ctx.connection_aliases)}"
            self.ctx.connection.execute(f"ATTACH DATABASE ? AS {alias}", (f"{path.resolve().as_uri()}?mode=ro",))
            self.ctx.connection_aliases[hashset_id] = alias
        elif len(self.ctx.attached) >= MAX_HASHSETS:
            raise QueryError(f"해시 세트는 한 질의에 최대 {MAX_HASHSETS}개까지 쓸 수 있습니다", position)
        # WHY: SQLite primary-key prefix probes find digest algorithms without
        # scanning large sets or requiring newer set metadata.
        for algorithm in HASH_LENGTHS.values():
            if self.ctx.connection.execute(f"SELECT 1 FROM {alias}.hash_entry WHERE algorithm = ? LIMIT 1", (algorithm,)).fetchone():
                self.ctx.hash_algorithms.add(algorithm)
        self.ctx.attached[hashset_id] = alias
        return alias

    def hashset_clause(self, hashset_id: str, position: int, *, missing_ok: bool = False) -> str | None:
        alias = self.hashset_alias(hashset_id, position, missing_ok=missing_ok)
        if alias is None:
            return None
        return self.group_in("h.doc_id", f"search_hash h JOIN {alias}.hash_entry s ON s.algorithm = h.algorithm AND s.value = h.value", "1")

    def hidden_clause(self, hashset_ids: Sequence[str]) -> str | None:
        """Rows to hide: those with a hash of the lists, and those of a whole file (same path) with a row that has its hash."""
        own = [sql for item in hashset_ids if (sql := self.hashset_clause(item, 0, missing_ok=True)) is not None]
        if not own:
            return None
        aliases = list(dict.fromkeys(self.ctx.attached[item] for item in hashset_ids if item in self.ctx.attached))

        def listed(algorithm: str, value: str) -> str:
            return " OR ".join(f"EXISTS (SELECT 1 FROM {alias}.hash_entry s WHERE s.algorithm = {algorithm} AND s.value = {value})" for alias in aliases)

        kinds = ", ".join(repr(kind) for kind in sorted(WHOLE_FILE_KINDS))
        whole_file = f"d.collection IN ('docs', 'files') OR d.artifact_type = 'ocr-batch-row' OR (d.collection = 'artifacts' AND (d.kind IN ({kinds})"
        if self.ctx.connection.execute("SELECT 1 FROM sqlite_master WHERE name = 'search_doc_file_path'").fetchone():
            # WHY: evidence like a mailbox or a hive shares its path with thousands of rows; without that index each would read all others.
            types = "".join(f" OR d.artifact_type GLOB '*{suffix}'" for suffix in FILE_SUBJECT_TYPE_SUFFIXES)
            whole_file += f" OR d.kind = 'email'{types}"
        algorithm = " ".join(f"WHEN {length} THEN '{name}'" for length, name in HASH_LENGTHS.items())
        # WHY: format of a ``file_hash`` field: the path, a line break and the digest; the range holds the digests of one path.
        # The lookups by path stay correlated in both modes, so a page does not read a whole NSRL list again per chunk.
        same_file = (
            f"d.path != '' AND ({whole_file}))) AND ("
            "EXISTS (SELECT 1 FROM search_doc f WHERE f.collection = 'files' AND f.path_fold = d.path_fold AND f.path = d.path "
            f"AND EXISTS (SELECT 1 FROM search_hash h WHERE h.doc_id = f.doc_id AND ({listed('h.algorithm', 'h.value')}))) "
            f"OR EXISTS (SELECT 1 FROM search_field h WHERE h.name = '{FILE_HASH_FIELD}' "
            "AND h.value_fold >= d.path || char(10) AND h.value_fold < d.path || char(11) "
            f"AND ({listed(f'CASE length(h.value_fold) - length(d.path) - 1 {algorithm} END', 'substr(h.value_fold, length(d.path) + 2)')})))"
        )
        return " OR ".join(f"({sql})" for sql in (*own, same_file))

    def field_hashset(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        parts: list[str] = []
        for item in _items(value):
            sql = self.hashset_clause(_scalar(item, "hashset"), item.pos or term.pos)
            assert sql is not None
            parts.append(sql)
        return " OR ".join(parts), []

    def _path_patterns(self, raw: str, *, under: bool) -> tuple[str, str]:
        """The volume-relative pattern and the optional drive that constrains absolute paths."""
        text = path_key(nfc(raw))
        if text.startswith(WINDOWS_PREFIXES) and re.match(r"[a-z]:($|/)", text[4:]):
            text = text[4:]
        if under:
            text = text.replace("*", "").replace("?", "")
        drive = text[:2] if len(text) >= 2 and text[1] == ":" and text[0].isalpha() else ""
        root = text[len(drive):]
        if under:
            root = root if root.startswith("/") else "/" + root
            root = root.rstrip("/") + "/*"
        elif "*" not in root and "?" not in root:
            root = root + "*" if drive else "*" + root + "*"
        return drive, glob_escape(root)

    def field_path(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        for item in _items(value):
            drive, pattern = self._path_patterns(_scalar(item, term.field), under=term.field == "under")
            if not drive:
                clauses.append("d.path_fold GLOB ? OR d.path2_fold GLOB ?")
                params.extend([pattern] * 2)
                continue
            relative = "/" + pattern if pattern.startswith(("*", "?")) else pattern
            prefixes = ",".join("?" for _ in WINDOWS_PREFIXES)
            clauses.append(
                f"(d.path_fold GLOB ? AND (substr(d.path_fold,1,4) NOT IN ({prefixes}) "
                "OR substr(d.path_fold,5,3) NOT GLOB '[a-z]:/')) OR d.path2_fold GLOB ?"
            )
            params.extend([relative, *WINDOWS_PREFIXES, relative])
            for prefix in ("", *WINDOWS_PREFIXES):
                clauses.append("d.path_fold GLOB ?")
                params.append(prefix.replace("?", "[?]") + drive + pattern)
        return " OR ".join(clauses), params

    field_under = field_path

    def field_ext(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        names = [fold(_scalar(item, "ext")).lstrip(".") for item in _items(value)]
        return f"d.ext IN ({', '.join('?' for _ in names)})", names

    def field_extset(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        names: list[str] = []
        for item in _items(value):
            key = fold(_scalar(item, "extset"))
            if key not in EXTSETS:
                raise QueryError(f"알 수 없는 확장자 묶음입니다: {key} (가능: {', '.join(EXTSETS)})", item.pos or term.pos)
            names.extend(ext.lstrip(".") for ext in EXTSETS[key])
        names = sorted(set(names))
        return f"d.ext IN ({', '.join('?' for _ in names)})", names

    def field_size(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        position = value.pos or term.pos
        if value.kind == "range":
            clauses = ["d.size IS NOT NULL"]
            params: list[object] = []
            if value.low:
                clauses.append("d.size >= ?")
                params.append(parse_size(value.low, position))
            if value.high:
                clauses.append("d.size <= ?")
                params.append(parse_size(value.high, position))
            return " AND ".join(clauses), params
        text = _scalar(value, "size")
        for operator in (">=", "<=", ">", "<", "="):
            if text.startswith(operator):
                return f"d.size {operator} ?", [parse_size(text[len(operator):], position)]
        return "d.size = ?", [parse_size(text, position)]

    def _flag(self, column: str, value: Value, name: str) -> tuple[str, list[object]]:
        return f"d.{column} = ?", [1 if _bool(value, name) else 0]

    def field_deleted(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._flag("deleted", value, "deleted")

    def field_mismatch(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._flag("sig_mismatch", value, "mismatch")

    def field_archive(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._flag("in_archive", value, "archive")

    def _search_field(self, name: str, term: Term, value: Value) -> tuple[str, list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        for item in _items(value):
            text = fold(_scalar(item, term.field))
            pattern = glob_to_like(text) if ("*" in text or "?" in text) else f"%{like_escape(text)}%"
            clauses.append("f.value_fold LIKE ? ESCAPE '\\'")
            params.append(pattern)
        return self.group_in("f.doc_id", "search_field f", f"f.name = ? AND ({' OR '.join(clauses)})"), [name, *params]

    def field_author(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._search_field("author", term, value)

    def field_savedby(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._search_field("last_saved_by", term, value)

    def field_template(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._search_field("template", term, value)

    def field_provider(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._search_field("provider", term, value)

    def field_channel(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        return self._search_field("channel", term, value)

    def field_eventid(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        exact: list[int] = []
        ranges: list[tuple[int, int]] = []
        for item in _items(value):
            text = _scalar(item, "eventid")
            match = re.fullmatch(r"(\d{1,6})\s*-\s*(\d{1,6})", text)
            if match is not None:
                low, high = int(match.group(1)), int(match.group(2))
                if low > high:
                    raise QueryError("이벤트 ID 범위의 시작이 끝보다 큽니다", item.pos or term.pos)
                ranges.append((low, high))
            elif text.isdigit() and len(text) <= 6:
                exact.append(int(text))
            else:
                raise QueryError("eventid: 값은 숫자·범위(7045-7050)·목록이어야 합니다", item.pos or term.pos)
        clauses: list[str] = []
        params: list[object] = []
        if exact:
            clauses.append(f"f.value_int IN ({', '.join('?' for _ in exact)})")
            params.extend(exact)
        for low, high in ranges:
            clauses.append("f.value_int BETWEEN ? AND ?")
            params.extend([low, high])
        return self.group_in("f.doc_id", "search_field f", f"f.name = 'eventid' AND ({' OR '.join(clauses)})"), params

    def field_analysis(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        ids = []
        for item in _items(value):
            text = _scalar(item, "analysis")
            if not ANALYSIS_ID_RE.fullmatch(text):
                raise QueryError(f"분석 id 형식이 아닙니다: {text}", item.pos or term.pos)
            ids.append(text)
        return f"d.analysis_id IN ({', '.join('?' for _ in ids)})", ids

    # -- review --------------------------------------------------------------

    def marks(self) -> list[Mapping[str, object]]:
        if self.ctx._marks is None:
            marks = self.ctx.review_provider() if self.ctx.review_provider is not None else None
            if marks is None:
                self.ctx.warn("케이스 DB가 없어 리뷰 조건과 일치하는 행이 없습니다")
                marks = []
            self.ctx._marks = [mark for mark in marks if mark.get("locator") and mark.get("collection") in COLLECTIONS]
            if left_out := len(marks) - len(self.ctx._marks):
                self.ctx.warn(
                    f"리뷰 표시 {left_out:,}건은 검색 색인에 없는 행(타임라인 등)에 달려 있어 이 결과에 반영되지 않았습니다. "
                    "타임라인이나 리뷰 목록에서 확인하세요"
                )
        return self.ctx._marks

    def review_table(self, predicate: Callable[[Mapping[str, object]], bool]) -> str:
        self.ctx.temp_tables += 1
        name = f"rv_{self.ctx.temp_tables}"
        connection = self.ctx.connection
        connection.execute(f"CREATE TEMP TABLE {name} (collection TEXT, kind TEXT, locator TEXT, PRIMARY KEY (collection, kind, locator)) WITHOUT ROWID")
        connection.executemany(
            f"INSERT OR IGNORE INTO temp.{name} VALUES (?, ?, ?)",
            [(str(mark.get("collection") or ""), str(mark.get("kind") or ""), str(mark.get("locator") or "")) for mark in self.marks() if predicate(mark)],
        )
        return f"(d.collection, d.kind, d.locator) IN (SELECT collection, kind, locator FROM temp.{name})"

    def field_review(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        statuses = {fold(_scalar(item, "review")) for item in _items(value)}
        clauses: list[str] = []
        if "unreviewed" in statuses:
            clauses.append("NOT " + self.review_table(lambda mark: True))
            statuses.discard("unreviewed")
        if "include-in-report" in statuses:
            clauses.append(self.review_table(lambda mark: bool(mark.get("include_in_report"))))
            statuses.discard("include-in-report")
        if statuses:
            clauses.append(self.review_table(lambda mark: fold(mark.get("status")) in statuses))
        return " OR ".join(f"({clause})" for clause in clauses), []

    def field_tag(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        wanted = {fold(_scalar(item, "tag")) for item in _items(value)}
        return self.review_table(lambda mark: bool(wanted & {fold(tag) for tag in (mark.get("tags") or [])})), []

    def field_note(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        needles = [fold(_scalar(item, "note")) for item in _items(value)]
        return self.review_table(lambda mark: any(needle in fold(mark.get("note")) for needle in needles)), []

    def field_bookmark(self, term: Term, value: Value, negated: bool) -> tuple[str, list[object]]:
        sql = self.review_table(lambda mark: BOOKMARK_TAG in (mark.get("tags") or []))
        return (sql if _bool(value, "bookmark") else f"NOT {sql}"), []
