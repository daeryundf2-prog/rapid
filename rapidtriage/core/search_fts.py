"""Indexed unified-search backend over the run-local case DB (SQLite FTS5).

The run pipeline's persist step builds ``<output_dir>/rapidtriage-case.db``
(see core/run/persist.py). When it exists, ``run_unified_search`` asks this
module for matches instead of rescanning every run output:

* candidates come from FTS5 ``MATCH`` over ``indexed_document_fts``,
  ``file_record_fts``, ``artifact_fts`` and ``event_fts`` in rowid order
  (= run output order), with ``sources``/``extension``/``path_contains``
  pushed into SQL where the table has the column;
* every candidate is re-verified with the scan matchers
  (``match_keywords``), so exact/stem/fuzzy/regex semantics stay the scan's;
  FTS only narrows candidates (P22 NFC on the query);
* rows map back to the scan's match schema (source, kind, path, title,
  preview, pointer, metadata) so the API and web UI render them unchanged.

The scan matches substrings, so a keyword may sit inside an indexed word
(``송금`` in ``홍길동이송금했다``, ``shell`` in ``powershell``). Each keyword
is reduced to needles (strings one of which every accepted text contains);
each needle's edge tokens expand to the table's vocabulary terms that
contain them (``fts5vocab``). Regex patterns without a leading literal,
keywords without word characters and needles that expand to too many terms
fall back to a bounded rowid-order walk of the index tables.
"""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
import threading
import unicodedata
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from .case_db.helpers import normalize_path_for_db
from .case_db.run_attribution import (
    searchable_source_id,
    unread_import_warning,
)
from .case_db.run_search_rows import (
    IMPORT_REVISION,
    ROW_FIELDS_MISSED,
    SHARED_VALUES_MISSED,
    EventRows,
    event_row_index,
    file_row_index,
    import_revision,
    outdated_import_warning,
)
from .case_db.schema import artifact_data_select_sql, artifact_row_data_json
from .docs import build_preview
from .docs.mail_text import document_hit
from .json_stream import JsonStreamError, iter_array_items
from .run.persist import CASE_DB_FILE_NAME
from .search import (
    MatchLimit,
    build_keyword_match_plan,
    build_search_match_metadata,
    compact_json_preview,
    inventory_match,
    is_known_good_search_match,
    match_keywords,
    normalize_document_extraction_error,
)
from .search_budget import SearchBudget, SourceScan
from .sqlite_files import sqlite_file_uri
from .textnorm import json_search_text, normalize_nfc, normalize_search_text

ARTIFACT_SOURCE_LOCATOR_KEY = "source_locator"
INDICATOR_PARSER_NAME = "rapidtriage-indicators"
BROWSER_OUTPUT_NAME = "artifacts_browser"
FTS_SOURCE_ORDER = ("documents", "files", "artifacts", "indicators", "timeline")
_REGEX_PREFIX_RE = re.compile(r"^(?:\^|\\b|\(\?[a-zA-Z]+\)|\(\?:|\()*")
_REGEX_QUANTIFIER_CHARS = "?*{"
# WHY: an FTS5 query ORing more vocabulary terms than this costs more than walking the SQLite rows in order.
MAX_EXPANDED_TERMS = 1024
MAX_CACHED_VOCABULARY_CHARS = 32 * 1024 * 1024
# WHY: FTS5_MAX_TOKEN_SIZE: FTS5 indexes only the first 32768 UTF-8 bytes of a token.
FTS5_MAX_TOKEN_BYTES = 32768
_VOCABULARY_CACHE: dict[tuple[str, str], tuple[tuple[object, ...], str | None, dict[str, str | None]]] = {}
_VOCABULARY_LOCK = threading.Lock()


class CaseIndexError(RuntimeError):
    """The run case DB cannot serve this query (caller falls back to scan)."""


def resolve_run_case_db(summary: Mapping[str, object]) -> Path | None:
    """The run-local case DB for ``summary`` when it exists on disk."""
    persist = summary.get("case_db")
    if isinstance(persist, Mapping) and persist.get("status") == "failed":
        return None
    outputs = summary.get("outputs")
    candidates: list[Path] = []
    if isinstance(outputs, Mapping):
        if outputs.get("case_db"):
            candidates.append(Path(str(outputs["case_db"])))
        if outputs.get("summary"):
            candidates.append(Path(str(outputs["summary"])).parent / CASE_DB_FILE_NAME)
    if summary.get("output_dir"):
        candidates.append(Path(str(summary["output_dir"])) / CASE_DB_FILE_NAME)
    for candidate in candidates:
        try:
            if candidate.expanduser().is_file():
                return candidate.expanduser()
        except OSError:
            continue
    return None


# -- FTS query construction ---------------------------------------------------


def keyword_needles(entry: Mapping[str, object]) -> list[str] | None:
    """Strings, one of which occurs in every text ``match_keywords`` accepts
    for this match-plan entry (casefolded, possibly inside a word).

    Stem keywords use the shortest stem, a substring of the keyword and of
    every stem token. Fuzzy keywords add each variant split into
    ``distance + 1`` pieces: a token within ``distance`` edits of a variant
    keeps one piece intact. ``None`` means the keyword implies no literal and
    the index cannot narrow rows for it.
    """
    keyword = str(entry["keyword"])
    mode = str(entry.get("mode") or "exact")
    if mode == "regex":
        literal = regex_leading_literal(keyword)
        return [literal] if literal else None
    stems = entry.get("stems")
    if not isinstance(stems, (set, frozenset)) or not stems:
        return [normalize_search_text(keyword)]
    variants = sorted(stems, key=lambda stem: (len(stem), stem))
    needles = [variants[0]]
    distance = int(entry.get("max_distance") or 0) if mode == "fuzzy" else 0
    if distance:
        parts = distance + 1
        for variant in variants:
            if len(variant) < parts:
                return None
            bounds = [len(variant) * index // parts for index in range(parts + 1)]
            needles.extend(variant[bounds[index] : bounds[index + 1]] for index in range(parts))
    return list(dict.fromkeys(needles))


def candidate_needles(plan: Sequence[Mapping[str, object]]) -> list[list[str]] | None:
    """Needles per keyword, or ``None`` when any keyword cannot be narrowed."""
    needles = []
    for entry in plan:
        keyword_needle_list = keyword_needles(entry)
        if keyword_needle_list is None:
            return None
        needles.append(keyword_needle_list)
    return needles or None


def regex_leading_literal(pattern: str) -> str | None:
    """The literal word every regex match contains (``\\bpowershell\\.exe`` ->
    ``powershell``), or None when the pattern has no fixed leading word."""
    if "|" in pattern:
        return None
    pattern = normalize_nfc(pattern)
    body = _REGEX_PREFIX_RE.sub("", pattern, count=1)
    match = re.match(r"[^\W_]{2,}", body)
    if not match:
        return None
    literal = match.group(0)
    rest = body[match.end() :]
    if rest[:1] and rest[:1] in _REGEX_QUANTIFIER_CHARS:
        literal = literal[:-1]
    prefix = pattern[: len(pattern) - len(body)]
    open_groups = prefix.count("(") - len(re.findall(r"\(\?[a-zA-Z]+\)", prefix))
    if _closes_optional_group(open_groups, rest):
        return None
    literal = literal.lower()
    return literal if len(literal) >= 2 else None


def _closes_optional_group(open_groups: int, rest: str) -> bool:
    """True when a group opened before the literal closes in ``rest`` with ``?``, ``*`` or ``{``.

    WHY: the literal is optional then (``(?:www\\.)?evil``), wherever it sits in the group.
    """
    inner = 0
    in_class = False
    index = 0
    while open_groups and index < len(rest):
        char = rest[index]
        index += 1
        if char == "\\":
            index += 1
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(":
            inner += 1
        elif char == ")" and inner:
            inner -= 1
        elif char == ")":
            open_groups -= 1
            following = rest[index : index + 1]
            if following and following in _REGEX_QUANTIFIER_CHARS:
                return True
    return False


def fts_tokenize(connection: sqlite3.Connection, texts: Sequence[str]) -> dict[str, list[str]]:
    """``texts`` split and folded by the default FTS5 tokenizer the case DB
    tables use, tokens in order (read back through a temp ``fts5vocab``)."""
    unique = list(dict.fromkeys(texts))
    connection.execute("CREATE VIRTUAL TABLE IF NOT EXISTS temp.rt_needle_probe USING fts5(text)")
    connection.execute(
        "CREATE VIRTUAL TABLE IF NOT EXISTS temp.rt_needle_probe_terms USING fts5vocab(temp, rt_needle_probe, instance)"
    )
    connection.execute("DELETE FROM temp.rt_needle_probe")
    connection.executemany(
        "INSERT INTO temp.rt_needle_probe(rowid, text) VALUES (?, ?)",
        [(position, text) for position, text in enumerate(unique, start=1)],
    )
    tokens: dict[str, list[str]] = {text: [] for text in unique}
    for doc, term in connection.execute("SELECT doc, term FROM temp.rt_needle_probe_terms ORDER BY doc, offset"):
        tokens[unique[int(doc) - 1]].append(str(term))
    return tokens


def _fts_string(term: str) -> str:
    return '"' + term.replace('"', '""') + '"'


def _edge_probe(needle: str) -> str:
    """Text the tokenizer keeps in one token when the first character of ``needle`` can sit inside a word."""
    return f"q{needle[:1]}q"


def _caseless_key(text: str) -> str:
    """``text`` caseless and without combining marks: equal for a word and its unicode61 token."""
    return "".join(
        char for char in unicodedata.normalize("NFD", normalize_search_text(text)) if not unicodedata.combining(char)
    )


def _irregular_term(term: str) -> dict[str, str | None]:
    """``{term: caseless key}`` of a term the scan reads differently than unicode61 stored it, else ``{}``.

    unicode61 keeps ``ß`` and ``ﬁ`` (the scan folds them to ``ss`` / ``fi``) and has no case
    pairs newer than Unicode 6.1. ``None``: the term was cut at ``FTS5_MAX_TOKEN_BYTES``.
    """
    if len(term.encode("utf-8")) > FTS5_MAX_TOKEN_BYTES - 4:
        return {term: None}
    return {} if term.casefold() == term else {term: _caseless_key(term)}


def table_vocabulary(connection: sqlite3.Connection, db_path: Path, fts_table: str) -> str | None:
    """The terms of :func:`_read_vocabulary`."""
    return _read_vocabulary(connection, db_path, fts_table)[0]


def _read_vocabulary(
    connection: sqlite3.Connection, db_path: Path, fts_table: str
) -> tuple[str | None, dict[str, str | None]]:
    """Every index term of ``fts_table``, ``\\n``-delimited (``\\n`` first and last), and its irregular terms.

    Reading ``fts5vocab`` decodes the whole index, so the result is cached
    (one DB at a time) per DB file identity and FTS5 structure record, which
    FTS5 rewrites on every write. ``None`` when the term list passes
    ``MAX_CACHED_VOCABULARY_CHARS``: the caller then walks the table, which the
    search time budget bounds, instead of decoding a huge index on every request
    (the ``None`` is cached too, so an oversized index is read once per version).
    """
    row = connection.execute(f"SELECT block FROM {fts_table}_data WHERE id = 10").fetchone()
    structure = bytes(row[0]) if row is not None and row[0] else b""
    try:
        stat = db_path.stat()
        key = (str(db_path.resolve()), fts_table)
    except OSError:
        stat, key = None, None
    identity = (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size, structure) if stat else None
    with _VOCABULARY_LOCK:
        cached = _VOCABULARY_CACHE.get(key) if key else None
    if cached is not None and cached[0] == identity:
        return cached[1], cached[2]
    vocab = f"rt_vocab_{fts_table}"
    connection.execute(f"CREATE VIRTUAL TABLE IF NOT EXISTS temp.{vocab} USING fts5vocab(main, {fts_table}, row)")
    parts = [""]
    size = 0
    terms: str | None = None
    irregular: dict[str, str | None] = {}
    # WHY: FTS5 cuts a long token at a byte count, which can split a UTF-8 character of the evidence text.
    for (term,) in connection.execute(f"SELECT CAST(term AS BLOB) FROM temp.{vocab}"):
        text = term.decode("utf-8", "ignore")
        size += len(text) + 1
        if size > MAX_CACHED_VOCABULARY_CHARS:
            break
        parts.append(text)
        if len(text) * 4 >= FTS5_MAX_TOKEN_BYTES or not text.isascii():
            irregular.update(_irregular_term(text))
    else:
        parts.append("")
        terms = "\n".join(parts)
    if key and identity and structure:
        with _VOCABULARY_LOCK:
            for stale in [cached_key for cached_key in _VOCABULARY_CACHE if cached_key[0] != key[0]]:
                _VOCABULARY_CACHE.pop(stale, None)
            _VOCABULARY_CACHE[key] = (identity, terms, irregular)
    return terms, irregular


def _terms_containing(vocabulary: str, token: str) -> list[str] | None:
    """Vocabulary terms containing ``token``; None past ``MAX_EXPANDED_TERMS``."""
    terms = []
    start = vocabulary.find(token)
    while start != -1:
        left = vocabulary.rfind("\n", 0, start) + 1
        right = vocabulary.find("\n", start)
        terms.append(vocabulary[left:right])
        if len(terms) > MAX_EXPANDED_TERMS:
            return None
        start = vocabulary.find(token, right)
    return terms


def build_candidate_query(
    connection: sqlite3.Connection,
    db_path: Path,
    fts_table: str,
    needles: Sequence[Sequence[str]],
    needle_tokens: Mapping[str, Sequence[str]],
) -> str | None:
    """FTS5 query over ``fts_table`` that every row the scan accepts satisfies.

    Within a needle, every token after a separator starts an index token, so
    those tokens form a phrase whose last token is a prefix. A needle that is
    one token opening inside a word expands to the vocabulary terms that
    contain it. An irregular term that may hold part of a needle is added as it
    is. ``""`` means no row can match; ``None`` means the table must
    be walked (custom tokenizer, untokenizable needle, control character, or more than
    ``MAX_EXPANDED_TERMS`` terms).
    """
    table_sql = connection.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (fts_table,)
    ).fetchone()
    if table_sql is None or "tokenize" in str(table_sql[0] or "").lower():
        return None
    vocabulary, irregular = _read_vocabulary(connection, db_path, fts_table)
    expressions = []
    total = 0
    for needle in (needle for keyword in needles for needle in keyword):
        tokens = list(needle_tokens.get(needle) or [])
        # WHY: artifact_fts indexes JSON text, where a tab before "kim" is the two characters \\t and the token is "tkim".
        if not tokens or any(char < " " for char in needle):
            return None
        keys = [_caseless_key(token) for token in tokens]
        for term, term_key in irregular.items():
            if term_key is None or any(key in term_key for key in keys):
                expressions.append(_fts_string(term) + "*")
                total += 1
        if total > MAX_EXPANDED_TERMS:
            return None
        anchored = tokens[1:] if len(needle_tokens.get(_edge_probe(needle)) or []) == 1 else tokens
        if anchored:
            expressions.append('"' + " ".join(token.replace('"', '""') for token in anchored) + '"*')
            continue
        if vocabulary is None:
            return None
        terms = _terms_containing(vocabulary, tokens[0])
        total += len(terms) if terms is not None else MAX_EXPANDED_TERMS + 1
        if total > MAX_EXPANDED_TERMS:
            return None
        expressions.extend(_fts_string(term) for term in terms)
    return " OR ".join(dict.fromkeys(expressions))


def split_indexed_keywords(
    connection: sqlite3.Connection, fts_table: str, keywords: Sequence[str]
) -> tuple[dict[str, str], list[str]]:
    """``({keyword: candidate query}, keywords the index cannot narrow)`` for substring search over ``fts_table``."""
    db_path = Path(str(connection.execute("PRAGMA database_list").fetchone()[2]))
    needles = {keyword: normalize_search_text(keyword) for keyword in keywords}
    tokens = fts_tokenize(connection, [*needles.values(), *map(_edge_probe, needles.values())])
    queries = {
        keyword: build_candidate_query(connection, db_path, fts_table, [[needle]], tokens) for keyword, needle in needles.items()
    }
    return (
        {keyword: query for keyword, query in queries.items() if query is not None},
        [keyword for keyword, query in queries.items() if query is None],
    )


# -- result collection --------------------------------------------------------


class MatchCollector:
    """Applies extension/path filters and counts visible rows toward ``limit``."""

    def __init__(
        self,
        *,
        limit: int,
        extensions: set[str],
        path_fragment: str,
        hide_known_good: bool,
    ) -> None:
        self.limit = limit
        self.extensions = extensions
        self.path_fragment = path_fragment
        self.hide_known_good = hide_known_good
        self.matches: list[dict[str, object]] = []
        self.visible = 0

    @property
    def full(self) -> bool:
        return bool(self.limit) and self.visible >= self.limit

    def accepts_path(self, path: str) -> bool:
        if self.extensions and Path(path).suffix.lower() not in self.extensions:
            return False
        if self.path_fragment and self.path_fragment not in normalize_search_text(path):
            return False
        return True

    def add(self, match: dict[str, object]) -> bool:
        """Keep ``match``; True when it counts as a visible result."""
        if not self.accepts_path(str(match.get("path") or "")):
            return False
        self.matches.append(match)
        if self.hide_known_good and is_known_good_search_match(match):
            return False
        self.visible += 1
        return True


class OrdinalRows:
    """Forward-only lookup of run-output array rows by position.

    FTS hits arrive in rowid order (= output order), so one streaming pass
    over e.g. files.json ``candidates`` hydrates every hit's metadata.
    """

    def __init__(self, path: Path | None, member: str) -> None:
        self._rows = self.stream(path, member)
        self._position = -1
        self._current: Mapping[str, object] | None = None

    @staticmethod
    def stream(path: Path | None, member: str) -> Iterator[Mapping[str, object]]:
        if path is None or not path.is_file():
            return
        try:
            for row in iter_array_items(path, member):
                if isinstance(row, Mapping):
                    yield row
        except (JsonStreamError, OSError):
            return

    def get(self, ordinal: int) -> Mapping[str, object] | None:
        if ordinal < self._position:
            return None
        while self._position < ordinal:
            row = next(self._rows, None)
            if row is None:
                self._position = ordinal + 1
                self._current = None
                return None
            self._position += 1
            self._current = row
        return self._current


def _output_path(outputs: Mapping[str, object], name: str) -> Path | None:
    raw = outputs.get(name)
    return Path(str(raw)).expanduser() if raw else None


def _ascii_fragment(path_fragment: str) -> str:
    return path_fragment if path_fragment and path_fragment.isascii() and "%ud" not in path_fragment else ""


def _iter_rows(
    connection: sqlite3.Connection,
    sql: str,
    params: Sequence[object],
    scan: SourceScan,
) -> Iterator[sqlite3.Row]:
    cursor = connection.execute(sql, tuple(params))
    try:
        for row in cursor:
            if not scan.tick():
                return
            yield row
    finally:
        cursor.close()


def _match_clause(
    connection: sqlite3.Connection, context: _SearchContext, fts_table: str
) -> tuple[str, str, list[object]]:
    """FROM/WHERE pieces: FTS-driven when a candidate query exists, nothing
    when no indexed term can match, else a rowid walk."""
    query = context.candidate_query(connection, fts_table)
    if query is None:
        return "", "", []
    if not query:
        return "", "0 AND ", []
    return f"{fts_table} f JOIN ", f"{fts_table} MATCH ? AND ", [query]


def fts_unified_matches(
    db_path: Path,
    summary: Mapping[str, object],
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object],
    sources: set[str],
    extensions: set[str],
    path_fragment: str,
    hide_known_good: bool,
    include_ocr: bool,
    limit: int,
    budget: SearchBudget,
    ocr_search: Callable[[MatchLimit, SourceScan], tuple[list[dict[str, object]], list[dict[str, str]]]] | None = None,
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, str]]]:
    """Unified-search matches from the case DB index.

    Returns ``(matches, document_errors, ocr_errors)``; ``matches`` holds at
    most ``limit`` visible rows (plus hidden known-good rows for the
    suppression profile), in scan source order. Only rows of the import
    attributed to ``summary`` are read; a DB that cannot prove which import
    holds this run raises :class:`CaseIndexError` (the caller scans instead).
    """
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        raise CaseIndexError("run summary does not include outputs")
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    collector = MatchCollector(
        limit=limit,
        extensions=extensions,
        path_fragment=path_fragment,
        hide_known_good=hide_known_good,
    )
    context = _SearchContext(
        outputs=outputs,
        keywords=keywords,
        plan=plan,
        search_options=search_options,
        db_path=db_path,
        needles=candidate_needles(plan),
        collector=collector,
    )
    wanted = [
        source
        for source in FTS_SOURCE_ORDER
        if not sources or source in sources or (source == "artifacts" and "web" in sources)
    ]
    want_ocr = include_ocr and ocr_search is not None and (not sources or "ocr" in sources)
    document_errors: list[dict[str, object]] = []
    ocr_errors: list[dict[str, str]] = []
    try:
        connection = sqlite3.connect(sqlite_file_uri(db_path), uri=True)
    except sqlite3.Error as exc:
        raise CaseIndexError(f"case DB unavailable: {exc}") from exc
    connection.row_factory = sqlite3.Row
    try:
        evidence_source_id = searchable_source_id(connection, summary)
        if evidence_source_id is None:
            raise CaseIndexError("case DB rows cannot be attributed to this run")
        context.evidence_source_id = evidence_source_id
        context.whole_rows = import_revision(connection, evidence_source_id) >= IMPORT_REVISION
        handlers = {
            "documents": _documents,
            "files": _files,
            "artifacts": _artifacts,
            "indicators": _indicators,
            "timeline": _timeline,
        }
        total_sources = len(wanted) + (1 if want_ocr else 0)
        for position, source in enumerate(wanted):
            if collector.full:
                budget.skip_source(source, "limit")
                continue
            scan = budget.start_source(source, sources_left=total_sources - position)
            before = len(collector.matches)
            handlers[source](connection, context, scan, sources)
            scan.finish(matches=len(collector.matches) - before, limit_reached=collector.full)
        if "documents" in wanted:
            document_errors = _document_errors(outputs)
    except sqlite3.Error as exc:
        raise CaseIndexError(f"case DB query failed: {exc}") from exc
    finally:
        connection.close()
    if want_ocr:
        if collector.full:
            budget.skip_source("ocr", "limit")
        else:
            scan = budget.start_source("ocr", sources_left=1)
            remaining = MatchLimit(
                (limit - collector.visible) if limit else 0,
                accepts=lambda match: collector.accepts_path(str(match.get("path") or "")),
                hidden=is_known_good_search_match if hide_known_good else None,
            )
            ocr_matches, ocr_errors = ocr_search(remaining, scan)
            for match in ocr_matches:
                if collector.full:
                    break
                collector.add(match)
            scan.finish(matches=len(ocr_matches), limit_reached=collector.full)
    return collector.matches, document_errors, ocr_errors


def confirm_case_index(db_path: Path, summary: Mapping[str, object]) -> None:
    """Find out whether the case DB holds the run's present rows, before the time of a search is counted.

    WHY: provenance: for a case DB of an earlier version this reads every output file once; the answer is kept."""
    try:
        with contextlib.closing(sqlite3.connect(sqlite_file_uri(db_path), uri=True)) as connection:
            searchable_source_id(connection, summary)
    except sqlite3.Error:
        return


def case_index_warnings(db_path: Path, summary: Mapping[str, object]) -> list[str]:
    """What the case DB index of this run cannot find: an older version built it, or an output could not be read."""
    try:
        with contextlib.closing(sqlite3.connect(sqlite_file_uri(db_path), uri=True)) as connection:
            source_id = searchable_source_id(connection, summary)
            if source_id is None:
                return []
            case_id = str(connection.execute("SELECT case_id FROM evidence_source WHERE id = ?", (source_id,)).fetchone()[0])
            warnings = [
                outdated_import_warning(connection, [source_id], db_path, ROW_FIELDS_MISSED, SHARED_VALUES_MISSED),
                unread_import_warning(connection, case_id, source_id),
            ]
    except sqlite3.Error:
        return []
    return [warning for warning in warnings if warning]


class _SearchContext:
    def __init__(
        self,
        *,
        outputs: Mapping[str, object],
        keywords: Sequence[str],
        plan: Sequence[Mapping[str, object]],
        search_options: Mapping[str, object],
        db_path: Path,
        needles: list[list[str]] | None,
        collector: MatchCollector,
    ) -> None:
        self.outputs = outputs
        self.keywords = keywords
        self.plan = plan
        self.search_options = search_options
        self.db_path = db_path
        self.needles = needles
        self.needle_tokens: dict[str, list[str]] | None = None
        self.queries: dict[str, str | None] = {}
        self.collector = collector
        self.evidence_source_id = 0
        self.whole_rows = False

    def matched(self, haystack: str, scan: SourceScan) -> list[str]:
        return match_keywords(haystack, self.keywords, search_options=self.search_options, plan=self.plan, scan=scan)

    def match_metadata(self, haystack: str) -> dict[str, object]:
        return build_search_match_metadata(haystack, self.keywords, search_options=self.search_options)

    def candidate_query(self, connection: sqlite3.Connection, fts_table: str) -> str | None:
        """Cached :func:`build_candidate_query` for ``fts_table``."""
        if self.needles is None:
            return None
        if fts_table not in self.queries:
            if self.needle_tokens is None:
                needles = [needle for keyword_needle_list in self.needles for needle in keyword_needle_list]
                self.needle_tokens = fts_tokenize(connection, [*needles, *map(_edge_probe, needles)])
            self.queries[fts_table] = build_candidate_query(
                connection, self.db_path, fts_table, self.needles, self.needle_tokens
            )
        return self.queries[fts_table]

    def base_id(self, connection: sqlite3.Connection, table: str, extra: str = "") -> int:
        row = connection.execute(
            f"SELECT MIN(id) AS id FROM {table} WHERE evidence_source_id = ?{extra}",
            (self.evidence_source_id,),
        ).fetchone()
        return int(row["id"]) if row is not None and row["id"] is not None else 0


def _documents(connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, _sources: set[str]) -> None:
    collector = context.collector
    base = context.base_id(connection, "indexed_document", " AND source_type = 'document'")
    fts_from, fts_where, params = _match_clause(connection, context, "indexed_document_fts")
    sql = (
        f"SELECT d.id, d.field_name, d.title, d.body FROM {fts_from}indexed_document d"
        f"{' ON d.id = f.rowid' if fts_from else ''} "
        f"WHERE {fts_where}d.evidence_source_id = ? AND d.source_type = 'document' "
        f"ORDER BY {'f.rowid' if fts_from else 'd.id'}"
    )
    docs_path = _output_path(context.outputs, "docs")
    candidates = OrdinalRows(docs_path, "candidates")
    result_index_by_path: dict[str, int] | None = None
    for row in _iter_rows(connection, sql, [*params, context.evidence_source_id], scan):
        ordinal = int(row["id"]) - base
        candidate = candidates.get(ordinal)
        if candidate is None:
            continue
        path = str(candidate.get("path", ""))
        if not collector.accepts_path(path):
            continue
        body = str(row["body"] or "")
        haystack = f"{row['title'] or ''}\n{body}"
        matched = context.matched(haystack, scan)
        if not matched:
            continue
        if result_index_by_path is None:
            result_index_by_path = _docs_result_index(docs_path)
        collector.add(
            {
                "source": "documents",
                "kind": str(candidate.get("kind", "") or row["field_name"] or ""),
                "path": path,
                **document_hit(candidate, body, matched[0]),
                "matched_keywords": matched,
                "preview": build_preview(body or haystack, matched[0]),
                "search_match": context.match_metadata(haystack),
                # WHY: A document outside the run's keyword hits (docs.json ``results``) is still a docs.json
                # candidate; its candidates ordinal names the source record the case DB resolves for a verdict.
                "pointer": f"/results/{result_index_by_path[path]}" if path in result_index_by_path else f"/candidates/{ordinal}",
            }
        )
        if collector.full:
            return


def _docs_result_index(docs_path: Path | None) -> dict[str, int]:
    index: dict[str, int] = {}
    for position, item in enumerate(OrdinalRows.stream(docs_path, "results")):
        if item.get("path"):
            index.setdefault(str(item.get("path")), position)
    return index


def _document_errors(outputs: Mapping[str, object]) -> list[dict[str, object]]:
    docs_path = _output_path(outputs, "docs")
    if docs_path is None or not docs_path.is_file():
        return []
    errors = []
    for item in OrdinalRows.stream(docs_path, "extraction_errors"):
        normalized = normalize_document_extraction_error(item)
        if normalized:
            errors.append(normalized)
    return errors


def _files(connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, _sources: set[str]) -> None:
    collector = context.collector
    base = context.base_id(connection, "file_record")
    index = file_row_index(context.evidence_source_id) if context.whole_rows else "file_record_fts"
    fts_from, fts_where, params = _match_clause(connection, context, index)
    filters = ""
    filter_params: list[object] = []
    if collector.extensions:
        filters += f" AND lower(r.extension) IN ({', '.join('?' for _ in collector.extensions)})"
        filter_params.extend(sorted(collector.extensions))
    fragment = _ascii_fragment(collector.path_fragment)
    if fragment:
        filters += " AND instr(r.normalized_path, ?) > 0"
        filter_params.append(fragment.replace("\\", "/"))
    sql = (
        f"SELECT r.id FROM {fts_from}file_record r{' ON r.id = f.rowid' if fts_from else ''} "
        f"WHERE {fts_where}r.evidence_source_id = ?{filters} "
        f"ORDER BY {'f.rowid' if fts_from else 'r.id'}"
    )
    candidates = OrdinalRows(_output_path(context.outputs, "files"), "candidates")
    for row in _iter_rows(connection, sql, [*params, context.evidence_source_id, *filter_params], scan):
        ordinal = int(row["id"]) - base
        candidate = candidates.get(ordinal)
        if candidate is None:
            continue
        haystack = json_search_text(json.dumps(candidate, ensure_ascii=False))
        matched = context.matched(haystack, scan)
        if not matched:
            continue
        path = str(candidate.get("path", ""))
        collector.add(
            {
                "source": "files",
                "kind": ",".join(str(item) for item in candidate.get("categories", []) or []),
                "path": path,
                "title": str(candidate.get("name") or Path(path).name),
                "matched_keywords": matched,
                "preview": path,
                "search_match": context.match_metadata(haystack),
                "pointer": f"/candidates/{ordinal}",
                "metadata": dict(candidate),
            }
        )
        if collector.full:
            return
    if not scan.stopped:
        _inventory_files(connection, context, scan, filters, filter_params)


def _inventory_files(
    connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, filters: str, filter_params: Sequence[object]
) -> None:
    """Files outside the selected categories, by path. The index says whether there is one, files.json has the row."""
    collector = context.collector
    fts_from, fts_where, params = _match_clause(connection, context, "file_record_fts")
    wanted: set[str] | None = None
    if fts_from or fts_where:
        sql = (
            f"SELECT r.normalized_path FROM {fts_from}file_record r{' ON r.id = f.rowid' if fts_from else ''} "
            f"WHERE {fts_where}r.evidence_source_id = ?{filters}"
        )
        rows = _iter_rows(connection, sql, [*params, context.evidence_source_id, *filter_params], scan)
        wanted = {str(row["normalized_path"]) for row in rows}
        wanted -= {normalize_path_for_db(str(match["path"])) for match in collector.matches if match["source"] == "files"}
        if not wanted:
            return
    for index, row in enumerate(OrdinalRows.stream(_output_path(context.outputs, "files"), "inventory")):
        path = str(row.get("path", ""))
        if wanted is not None and normalize_path_for_db(path) not in wanted:
            continue
        if not scan.tick():
            return
        match = inventory_match(row, index, context.keywords, search_options=context.search_options, plan=context.plan, scan=scan)
        if match is not None:
            collector.add(match)
            if collector.full:
                return


def _artifacts(connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, sources: set[str]) -> None:
    collector = context.collector
    fts_from, fts_where, params = _match_clause(connection, context, "artifact_fts")
    filters = ""
    want_web = not sources or "web" in sources
    want_other = not sources or "artifacts" in sources
    if want_web != want_other:
        operator = "=" if want_web else "!="
        filters = f" AND json_extract(a.data_json, '$.{ARTIFACT_SOURCE_LOCATOR_KEY}.output_name') {operator} ?"
    sql = (
        f"SELECT a.id, a.artifact_type, {artifact_data_select_sql(connection, 'a')} FROM {fts_from}artifact a"
        f"{' ON a.id = f.rowid' if fts_from else ''} "
        f"WHERE {fts_where}a.evidence_source_id = ? AND a.parser_name != ?{filters} "
        f"ORDER BY {'f.rowid' if fts_from else 'a.id'}"
    )
    sql_params: list[object] = [*params, context.evidence_source_id, INDICATOR_PARSER_NAME]
    if filters:
        sql_params.append(BROWSER_OUTPUT_NAME)
    for row in _iter_rows(connection, sql, sql_params, scan):
        try:
            stored = json.loads(artifact_row_data_json(row))
        except (TypeError, ValueError):
            continue
        if not isinstance(stored, dict):
            continue
        locator = stored.pop(ARTIFACT_SOURCE_LOCATOR_KEY, None)
        if not isinstance(locator, Mapping):
            continue
        path = str(stored.get("path", ""))
        if not collector.accepts_path(path):
            continue
        haystack = json_search_text(json.dumps(stored, ensure_ascii=False))
        matched = context.matched(haystack, scan)
        if not matched:
            continue
        output_name = str(locator.get("output_name") or "")
        artifact_kind = output_name.removeprefix("artifacts_")
        collector.add(
            {
                "source": "web" if output_name == BROWSER_OUTPUT_NAME else "artifacts",
                "kind": artifact_kind,
                "path": path,
                "title": str(stored.get("artifact_type") or row["artifact_type"] or artifact_kind),
                "matched_keywords": matched,
                "preview": compact_json_preview(stored),
                "search_match": context.match_metadata(haystack),
                "pointer": f"/artifacts/{int(locator.get('row_index') or 0)}",
                "metadata": stored,
            }
        )
        if collector.full:
            return


def _indicators(connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, _sources: set[str]) -> None:
    collector = context.collector
    fts_from, fts_where, params = _match_clause(connection, context, "artifact_fts")
    sql = (
        f"SELECT a.id, {artifact_data_select_sql(connection, 'a')} FROM {fts_from}artifact a"
        f"{' ON a.id = f.rowid' if fts_from else ''} "
        f"WHERE {fts_where}a.evidence_source_id = ? AND a.parser_name = ? "
        f"ORDER BY {'f.rowid' if fts_from else 'a.id'}"
    )
    for row in _iter_rows(connection, sql, [*params, context.evidence_source_id, INDICATOR_PARSER_NAME], scan):
        try:
            stored = json.loads(artifact_row_data_json(row))
        except (TypeError, ValueError):
            continue
        details = stored.get("details") if isinstance(stored, Mapping) else None
        if not isinstance(details, Mapping) or not isinstance(details.get("raw"), Mapping):
            continue
        raw = dict(details["raw"])
        haystack = json_search_text(json.dumps(raw, ensure_ascii=False))
        matched = context.matched(haystack, scan)
        if not matched:
            continue
        sources = raw.get("sources")
        first_source = sources[0] if isinstance(sources, list) and sources and isinstance(sources[0], Mapping) else {}
        path = str(first_source.get("path") or first_source.get("source_path") or "")
        index = int(details.get("source_index") or 0)
        if details.get("coverage_status") == "local-rule-ioc-scanner":
            hit_type = str(raw.get("type") or "ioc")
            title = f"IOC scanner: {raw.get('rule_id') or ''} {hit_type}:{raw.get('value') or ''}".strip()
            kind, pointer = "ioc-scanner-hit", f"/ioc_scanner_hits/{index}"
        else:
            indicator_type = str(raw.get("type") or "indicator")
            value = str(raw.get("value") or "")
            title = f"{indicator_type}: {value}" if value else indicator_type
            kind, pointer = indicator_type, f"/indicators/{index}"
        collector.add(
            {
                "source": "indicators",
                "kind": kind,
                "path": path,
                "title": title,
                "matched_keywords": matched,
                "preview": compact_json_preview(raw),
                "search_match": context.match_metadata(haystack),
                "pointer": pointer,
                "metadata": raw,
            }
        )
        if collector.full:
            return


def _timeline(connection: sqlite3.Connection, context: _SearchContext, scan: SourceScan, _sources: set[str]) -> None:
    collector = context.collector
    base = context.base_id(connection, "event")
    index = event_row_index(context.evidence_source_id) if context.whole_rows else "event_fts"
    whole_rows = EventRows(connection, context.evidence_source_id) if context.whole_rows else None
    fts_from, fts_where, params = _match_clause(connection, context, index)
    sql = (
        "SELECT e.id, e.event_type, e.timestamp, e.timestamp_kind, e.target, e.description, e.source "
        f"FROM {fts_from}event e{' ON e.id = f.rowid' if fts_from else ''} "
        f"WHERE {fts_where}e.evidence_source_id = ? "
        f"ORDER BY {'f.rowid' if fts_from else 'e.id'}"
    )
    for row in _iter_rows(connection, sql, [*params, context.evidence_source_id], scan):
        path = str(row["target"] or "")
        if not collector.accepts_path(path):
            continue
        event = whole_rows.get(int(row["id"])) if whole_rows is not None else None
        if event is not None:
            path = str(event.get("path") or "")
        else:
            event = {
                "timestamp": row["timestamp"],
                "timestamp_kind": row["timestamp_kind"],
                "event_type": row["event_type"],
                "source": row["source"],
                "path": path,
                "summary": row["description"],
            }
        haystack = json_search_text(json.dumps(event, ensure_ascii=False))
        matched = context.matched(haystack, scan)
        if not matched:
            continue
        collector.add(
            {
                "source": "timeline",
                "kind": str(row["event_type"] or ""),
                "path": path,
                "title": str(row["description"] or "timeline event"),
                "matched_keywords": matched,
                "preview": compact_json_preview(event),
                "search_match": context.match_metadata(haystack),
                "pointer": f"/events/{int(row['id']) - base}",
                "metadata": dict(event),
            }
        )
        if collector.full:
            return
