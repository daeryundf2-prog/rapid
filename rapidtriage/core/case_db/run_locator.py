"""Run-output locator <-> case-DB row resolution for review marks.

The console grid addresses rows by the run-output locator the paged run APIs
emit (``/candidates/3`` -- files and docs --, ``/results/2``, ``/events/7``, ``/indicators/1``,
``artifacts_<kind>`` + ``/artifacts/12``). Review marks live in the run's
case DB (``review_mark``), keyed by ``target_type`` + ``target_id`` (the case
DB row id). The case DB import keeps the run-output order:

* ``file_record`` / ``event`` / ``indexed_document`` (``source_type =
  'document'``) rows are inserted in output order, so ``id - first_id`` is the
  output ordinal (the same convention ``core/search_fts.py`` uses);
* files ``/inventory/<n>`` (parser-quality r2): the import appends inventory
  rows after the candidates but skips one whose path is already imported
  (also a candidate), so inventory ordinals do not map to ids. They resolve
  by PATH (``normalized_path``, indexed): the candidate's row when that path
  is a candidate, else the inventory's own row;
* ``artifact`` rows from per-kind outputs carry ``source_locator``
  (``output_name`` + ``row_index``) in ``data_json``, inserted in
  ``(output_name, row_index)`` order;
* indicator rows carry ``details.source_index`` (+ ``coverage_status`` for
  IOC scanner hits).

Lookups are point queries (plus a bisection for artifacts); nothing here
scans the large tables per row.

:func:`location_source` maps a located row back to the run output file and
JSON pointer a case bookmark cites, so review marks reach the submission
(report, manifest, bundle) and a replay (:mod:`core.review_carryover`).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import NamedTuple

from ..analysis_state import STATE_FILE_NAME, read_analysis_state
from ..artifact_profiles import iter_artifact_output_row_views
from ..json_stream import JsonStreamError, iter_array_items
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR
from .constants import ANALYSIS_ID_RE, ANALYSIS_ROW_TARGET
from .database.run_rows import file_record_times, recorded_candidate_hashes
from .helpers import normalize_path_for_db
from .row_links import RowLinks
from .run_attribution import import_of_present_outputs
from .run_case import find_run_case

ARTIFACT_LOCATOR_KEY = "source_locator"
INDICATOR_PARSER_NAME = "rapidtriage-indicators"
SCANNER_COVERAGE = "local-rule-ioc-scanner"
# Longest row ordinal a locator may carry (``/events/<n>``): far above any run's row count.
MAX_ORDINAL_DIGITS = 12
# Search-hit sources -> grid collection.
SOURCE_ALIASES = {
    "documents": "docs",
    "docs-index": "docs",
    "web": "artifacts",
    "files": "files",
    "docs": "docs",
    "timeline": "timeline",
    "indicators": "indicators",
    "artifacts": "artifacts",
}


def canonical_run_case(summary: Mapping[str, object], run_id: str) -> tuple[Path, str]:
    """The run's canonical case DB path and case id (:func:`~.run_case.find_run_case`)."""
    found = find_run_case(summary, run_id)
    return found.database, found.case_id


def normalize_collection(collection: str, kind: str = "") -> tuple[str, str]:
    """``artifacts:<kind>`` / search sources -> (collection, kind)."""
    value = collection.strip()
    if value.startswith("artifacts:"):
        return "artifacts", value.split(":", 1)[1]
    if value == "web":
        return "artifacts", kind or "browser"
    return SOURCE_ALIASES.get(value, value), kind


def parse_ordinal(text: str) -> int | None:
    """A row ordinal: ASCII decimal digits only, at most :data:`MAX_ORDINAL_DIGITS` of them.

    ``str.isdigit`` also accepts ``'²'`` (``int`` then raises) and ``'٣'`` (``int`` reads 3);
    an unbounded digit string can exceed ``int``'s conversion limit. Both are a malformed
    locator (``None``), never an exception.
    """
    if 0 < len(text) <= MAX_ORDINAL_DIGITS and text.isascii() and text.isdecimal():
        return int(text)
    return None


def _ordinal(locator: str, prefix: str) -> int | None:
    if not locator.startswith(prefix):
        return None
    return parse_ordinal(locator[len(prefix) :])


def _stream_rows(path: Path | None, member: str) -> Iterator[Mapping[str, object]]:
    if path is None or not path.is_file():
        return
    try:
        for row in iter_array_items(path, member):
            if isinstance(row, Mapping):
                yield row
    except (JsonStreamError, OSError):
        return


def _analysis_row_exists(output_dir: Path | None, counts: dict[str, int], analysis_id: str, record_index: int) -> bool:
    """Resolve every locator from the same analysis against one snapshot."""
    if output_dir is None or record_index < 0 or not ANALYSIS_ID_RE.fullmatch(analysis_id):
        return False
    count = counts.get(analysis_id)
    if count is None:
        state = read_analysis_state(output_dir / "analyses" / analysis_id / STATE_FILE_NAME)
        count = int(state.get("row_count") or 0) if state is not None else 0
        counts[analysis_id] = count
    return record_index < count


def _artifact_row_flags(path: Path | None) -> Iterator[bool]:
    """Per ``/artifacts/<n>`` position of a per-kind artifacts output: whether the import keeps it."""
    if path is None:
        return
    position = 0
    try:
        for row_index, _row, _varying in iter_artifact_output_row_views(path):
            while position < row_index:
                yield False
                position += 1
            yield True
            position += 1
    except (OSError, ValueError):
        return


def _output_path(outputs: Mapping[str, object], name: str) -> Path | None:
    raw = outputs.get(name)
    return Path(str(raw)).expanduser() if raw else None


class RunOutputRows:
    """Whether run-output locators name rows the case-DB import keeps -- without a case DB.

    The read-only counterpart of :meth:`RunLocatorIndex.resolve` for a run whose case DB is
    not built yet (a mark preview must not build it): the same locator forms, checked against
    the run output rows the import inserts (object rows; timeline rows with a timestamp).
    Each output list is read once per instance, however many locators are checked.
    """

    def __init__(self, outputs: Mapping[str, object], *, output_dir: Path | None = None) -> None:
        self.outputs = outputs
        self.output_dir = output_dir
        self._counts: dict[str, int] = {}
        self._analysis_counts: dict[str, int] = {}
        self._flags: dict[str, bytearray] = {}
        self._docs: tuple[list[str], set[str]] | None = None

    def _items(self, name: str, member: str) -> Iterator[object]:
        path = _output_path(self.outputs, name)
        if path is None or not path.is_file():
            return
        try:
            yield from iter_array_items(path, member)
        except (JsonStreamError, OSError):
            return

    def _count(self, key: str, rows: Callable[[], Iterable[object]]) -> int:
        if key not in self._counts:
            self._counts[key] = sum(1 for _ in rows())
        return self._counts[key]

    def _flag(self, key: str, flags: Callable[[], Iterable[bool]], index: int) -> bool:
        if key not in self._flags:
            self._flags[key] = bytearray(1 if flag else 0 for flag in flags())
        found = self._flags[key]
        return index < len(found) and found[index] == 1

    def exists(self, collection: str, locator: str, kind: str = "") -> bool:
        if collection.strip() == "analysis":
            record_index = _ordinal(locator, "/rows/")
            return record_index is not None and _analysis_row_exists(self.output_dir, self._analysis_counts, kind, record_index)
        collection, kind = normalize_collection(collection, kind)
        if collection == "files":
            index = _ordinal(locator, "/inventory/")
            if index is not None:
                # Inventory positions count object rows (RunLocatorIndex._inventory_path); one with a path is kept.
                return self._flag(
                    "files/inventory",
                    lambda: (bool(row.get("path")) for row in _stream_rows(_output_path(self.outputs, "files"), "inventory")),
                    index,
                )
            ordinal = _ordinal(locator, "/candidates/")
            return ordinal is not None and ordinal < self._count(
                "files/candidates", lambda: _stream_rows(_output_path(self.outputs, "files"), "candidates")
            )
        if collection == "timeline":
            ordinal = _ordinal(locator, "/events/")
            return ordinal is not None and ordinal < self._count(
                "timeline/events",
                lambda: (row for row in _stream_rows(_output_path(self.outputs, "timeline"), "events") if row.get("timestamp")),
            )
        if collection == "docs":
            if self._docs is None:
                docs_path = _output_path(self.outputs, "docs")
                results = [str(row.get("path") or "") for row in _stream_rows(docs_path, "results")]
                candidates = [str(row.get("path") or "") for row in _stream_rows(docs_path, "candidates")]
                self._counts["docs/candidates"] = len(candidates)
                self._docs = (results, set(candidates))
            results, candidate_paths = self._docs
            ordinal = _ordinal(locator, "/candidates/")
            if ordinal is not None:
                return ordinal < self._counts["docs/candidates"]
            index = _ordinal(locator, "/results/")
            path = results[index] if index is not None and index < len(results) else ""
            return bool(path) and path in candidate_paths
        if collection == "indicators":
            for member in ("indicators", "ioc_scanner_hits"):
                index = _ordinal(locator, f"/{member}/")
                if index is not None:
                    # ``source_index`` counts every list item; the import keeps the objects.
                    return self._flag(
                        f"indicators/{member}",
                        lambda: (isinstance(item, Mapping) for item in self._items("indicators", member)),  # noqa: B023
                        index,
                    )
            return False
        if collection == "artifacts":
            row_index = _ordinal(locator, "/artifacts/")
            if row_index is None or not kind:
                return False
            name = f"artifacts_{kind}"
            return self._flag(name, lambda: _artifact_row_flags(_output_path(self.outputs, name)), row_index)
        return False


class ShownFile(NamedTuple):
    """What an output row says about a file, compared with its case DB record."""

    path: str
    size: int | None
    times: dict[str, str | None] | None
    hashes: dict[str, str]

    @classmethod
    def of(cls, row: Mapping[str, object]) -> ShownFile:
        size = row.get("size")
        # WHY: provenance: a document row repeats the time of the copy; only a file row says which times are the evidence's.
        # The access time is left out: reading evidence that is a folder of this computer moves it.
        times = {name: value for name, value in file_record_times(row).items() if name in ("created_at", "modified_at")} if "name" in row else None
        return cls(normalize_path_for_db(str(row.get("path") or "")), size if isinstance(size, int) else None, times, recorded_candidate_hashes(row))

    def differs_from(self, record: Mapping[str, object]) -> bool:
        return (
            record["normalized_path"] != self.path
            or record["size_bytes"] not in (None, self.size)
            or (self.times is not None and any(record[name] != value for name, value in self.times.items()))
            or any(record[f"hash_{name}"] not in (None, value) for name, value in self.hashes.items())
        )

    def is_record(self, record: Mapping[str, object]) -> bool:
        """The same path and size with a time or a digest that both hold; path and size alone do not tell two contents apart."""
        times = [value for value in (self.times or {}).values() if value]
        digests = [name for name in self.hashes if record[f"hash_{name}"]]
        return bool(times or digests) and not self.differs_from(record)


class RunLocatorIndex:
    """Resolves locators for one evidence source of one case (one request)."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        case_id: str,
        outputs: Mapping[str, object],
        *,
        output_dir: Path | None = None,
        compares_rows: bool = False,
    ) -> None:
        """``compares_rows``: the caller compares each row with its output itself, so replaced output files are its to report."""
        self.connection = connection
        self.case_id = case_id
        self.outputs = outputs
        self.output_dir = output_dir
        # WHY: provenance: a folder processed again holds other rows at the same places, so the position names a row of the
        # import that read these files. ``confirmed``: that import recorded what it read, or the run's records prove it.
        self.evidence_source_id, self.confirmed, replaced = import_of_present_outputs(
            connection, case_id, outputs, None if compares_rows else output_dir
        )
        self._replaced = frozenset() if compares_rows else replaced
        self._shown_files: dict[tuple[str, str], list[ShownFile]] = {}
        self._files_by_path: dict[str, ShownFile] | None = None
        previous_db = outputs.get("previous_case_db")
        if previous_db and not outputs.get("case_db") and not self.confirmed:
            # WHY: A retained review DB describes the previous evidence rows. Its ordinals can now name different files.
            main_path = connection.execute("SELECT file FROM pragma_database_list WHERE name = 'main'").fetchone()[0]
            if Path(main_path).resolve() == Path(str(previous_db)).resolve():
                self.evidence_source_id = None
        self.links = RowLinks(connection)
        self._first: dict[str, int | None] = {}
        self._analysis_counts: dict[str, int] = {}
        self._docs_results: list[str] | None = None
        self._docs_candidates: list[str] | None = None
        self._file_candidate_count: int | None = None

    # -- helpers ------------------------------------------------------------

    def _first_id(self, table: str, extra: str = "", params: tuple[object, ...] = ()) -> int | None:
        key = f"{table}{extra}{params}"
        if key not in self._first:
            row = self.connection.execute(
                f"SELECT id FROM {table} WHERE evidence_source_id = ?{extra} ORDER BY id LIMIT 1",
                (self.evidence_source_id, *params),
            ).fetchone()
            self._first[key] = int(row[0]) if row is not None else None
        return self._first[key]

    def _exists(self, table: str, row_id: int, extra: str = "") -> bool:
        return (
            self.connection.execute(
                f"SELECT 1 FROM {table} WHERE id = ? AND evidence_source_id = ?{extra}",
                (row_id, self.evidence_source_id),
            ).fetchone()
            is not None
        )

    def _docs_lists(self) -> tuple[list[str], list[str]]:
        if self._docs_results is None or self._docs_candidates is None:
            docs = _output_path(self.outputs, "docs")
            self._docs_results = [str(row.get("path") or "") for row in _stream_rows(docs, "results")]
            self._docs_candidates = [str(row.get("path") or "") for row in _stream_rows(docs, "candidates")]
        return self._docs_results, self._docs_candidates

    def _inventory_path(self, index: int) -> str:
        """Path of files ``inventory[index]`` (streamed, stops at the row)."""
        if index < 0:
            return ""
        for position, row in enumerate(_stream_rows(_output_path(self.outputs, "files"), "inventory")):
            if position == index:
                return str(row.get("path") or "")
        return ""

    def _inventory_index(self, normalized_path: str) -> int | None:
        """First files ``inventory`` position whose path normalizes to ``normalized_path``."""
        for position, row in enumerate(_stream_rows(_output_path(self.outputs, "files"), "inventory")):
            if normalize_path_for_db(str(row.get("path") or "")) == normalized_path:
                return position
        return None

    def _candidate_count(self) -> int:
        """Files candidates imported before the inventory rows (the import skips non-objects)."""
        if self._file_candidate_count is None:
            self._file_candidate_count = sum(1 for _ in _stream_rows(_output_path(self.outputs, "files"), "candidates"))
        return self._file_candidate_count

    def _file_id_by_path(self, path: str) -> int | None:
        """Lowest ``file_record`` id with that path: the candidate's row before the inventory's."""
        if not path:
            return None
        row = self.connection.execute(
            "SELECT id FROM file_record WHERE case_id = ? AND normalized_path = ? AND evidence_source_id = ? "
            "ORDER BY id LIMIT 1",
            (self.case_id, normalize_path_for_db(path), self.evidence_source_id),
        ).fetchone()
        return int(row[0]) if row is not None else None

    def _artifact_key(self, row_id: int) -> tuple[str, int] | None:
        row = self.connection.execute(
            f"SELECT json_extract(data_json, '$.{ARTIFACT_LOCATOR_KEY}.output_name'), "
            f"json_extract(data_json, '$.{ARTIFACT_LOCATOR_KEY}.row_index') "
            "FROM artifact WHERE id = ? AND evidence_source_id = ?",
            (row_id, self.evidence_source_id),
        ).fetchone()
        if row is None or row[0] is None or row[1] is None:
            return None
        return str(row[0]), int(row[1])

    def _artifact_id(self, output_name: str, row_index: int) -> int | None:
        """Bisect the contiguous per-kind artifact block; scan as a fallback."""
        target = (output_name, row_index)
        lo = self._first_id("artifact", " AND parser_name != ?", (INDICATOR_PARSER_NAME,))
        last = self.connection.execute(
            "SELECT id FROM artifact WHERE evidence_source_id = ? AND parser_name != ? ORDER BY id DESC LIMIT 1",
            (self.evidence_source_id, INDICATOR_PARSER_NAME),
        ).fetchone()
        if lo is not None and last is not None:
            hi = int(last[0])
            while lo <= hi:
                mid = (lo + hi) // 2
                key = self._artifact_key(mid)
                if key is None:
                    break  # gap / foreign row: ordering assumption broken
                if key == target:
                    return mid
                if key < target:
                    lo = mid + 1
                else:
                    hi = mid - 1
            else:
                return None
        row = self.connection.execute(
            f"SELECT id FROM artifact WHERE evidence_source_id = ? "
            f"AND json_extract(data_json, '$.{ARTIFACT_LOCATOR_KEY}.output_name') = ? "
            f"AND json_extract(data_json, '$.{ARTIFACT_LOCATOR_KEY}.row_index') = ? LIMIT 1",
            (self.evidence_source_id, output_name, row_index),
        ).fetchone()
        return int(row[0]) if row is not None else None

    def _indicator_id(self, index: int, *, scanner: bool) -> int | None:
        first = self._first_id("artifact", " AND parser_name = ?", (INDICATOR_PARSER_NAME,))
        if first is None:
            return None
        operator = "=" if scanner else "!="
        row = self.connection.execute(
            "SELECT id FROM artifact WHERE id >= ? AND evidence_source_id = ? AND parser_name = ? "
            "AND json_extract(data_json, '$.details.source_index') = ? "
            f"AND COALESCE(json_extract(data_json, '$.details.coverage_status'), '') {operator} ? "
            "ORDER BY id LIMIT 1",
            (first, self.evidence_source_id, INDICATOR_PARSER_NAME, index, SCANNER_COVERAGE),
        ).fetchone()
        return int(row[0]) if row is not None else None

    def _analysis_row(self, analysis_id: str, record_index: int) -> bool:
        return _analysis_row_exists(self.output_dir, self._analysis_counts, analysis_id, record_index)

    # -- public -------------------------------------------------------------

    def resolve(self, collection: str, locator: str, kind: str = "") -> tuple[str, str] | None:
        """Run-output locator -> (target_type, target_id), or None. The id is the one marks of an earlier import use."""
        found = self._resolve(collection, locator, kind)
        if found is None or not self._same_row(*found, {**dict(zip(("collection", "kind"), normalize_collection(collection, kind))), "locator": locator}):
            return None
        return found[0], self.links.named(*found)

    def _same_row(self, target_type: str, row_id: str, location: Mapping[str, object]) -> bool:
        """Whether the place still shows the evidence of the case DB row: always, unless its output file was replaced."""
        source = location_source(location) if self._replaced else None
        if source is None or source[0] not in self._replaced:
            return True
        # WHY: evidence: a place of a new list names the file of the verdict when path, size, times and digests agree.
        shown = self._file_at(str(location["locator"]), source[0])
        if target_type == "file_record":
            record = "SELECT * FROM file_record WHERE id = ?"
        elif target_type == "indexed_document":
            record = "SELECT f.* FROM indexed_document d JOIN file_record f ON f.id = d.file_record_id WHERE d.id = ?"
        else:
            return False
        cursor = self.connection.execute(record, (row_id,))
        stored = cursor.fetchone()
        return shown is not None and stored is not None and shown.is_record(dict(zip((column[0] for column in cursor.description), stored)))

    def _file_at(self, locator: str, output: str) -> ShownFile | None:
        """The file the present file list or document list names at ``locator``."""
        member = locator.strip("/").partition("/")[0]
        ordinal = _ordinal(locator, f"/{member}/")
        if ordinal is None or member not in ("candidates", "inventory"):
            return None
        files = self._shown("files", member if output == "files" else "candidates")
        if output == "files":
            return files[ordinal] if ordinal < len(files) else None
        documents = self._shown("docs", member)
        if ordinal >= len(documents):
            return None
        if self._files_by_path is None:
            self._files_by_path = {file.path: file for file in reversed(files)}
        return self._files_by_path.get(documents[ordinal].path, documents[ordinal])

    def _shown(self, output: str, member: str) -> list[ShownFile]:
        if (output, member) not in self._shown_files:
            self._shown_files[output, member] = [ShownFile.of(row) for row in _stream_rows(_output_path(self.outputs, output), member)]
        return self._shown_files[output, member]

    def _resolve(self, collection: str, locator: str, kind: str) -> tuple[str, str] | None:
        if collection.strip() == "analysis":
            record_index = _ordinal(locator, "/rows/")
            if record_index is None or not self._analysis_row(kind, record_index):
                return None
            return ANALYSIS_ROW_TARGET, f"{kind}/{record_index}"
        if self.evidence_source_id is None:
            return None
        collection, kind = normalize_collection(collection, kind)
        if collection == "files":
            inventory_index = _ordinal(locator, "/inventory/")
            if inventory_index is not None:
                row_id = self._file_id_by_path(self._inventory_path(inventory_index))
                return ("file_record", str(row_id)) if row_id is not None else None
            ordinal = _ordinal(locator, "/candidates/")
            first = self._first_id("file_record")
            if ordinal is None or first is None or not self._exists("file_record", first + ordinal):
                return None
            return "file_record", str(first + ordinal)
        if collection == "timeline":
            ordinal = _ordinal(locator, "/events/")
            first = self._first_id("event")
            if ordinal is None or first is None or not self._exists("event", first + ordinal):
                return None
            return "event", str(first + ordinal)
        if collection == "docs":
            # ``/candidates/<n>``: the docs listing (every document, parser-quality r1);
            # ``/results/<n>``: the keyword hits (``/docs?matched=1``).
            results, candidates = self._docs_lists()
            ordinal = _ordinal(locator, "/candidates/")
            if ordinal is None:
                index = _ordinal(locator, "/results/")
                if index is None:
                    return None
                path = results[index] if index < len(results) else ""
                if not path or path not in candidates:
                    return None
                ordinal = candidates.index(path)
            elif ordinal >= len(candidates):
                return None
            first = self._first_id("indexed_document", " AND source_type = 'document'")
            row_id = None if first is None else first + ordinal
            if row_id is None or not self._exists("indexed_document", row_id, " AND source_type = 'document'"):
                return None
            return "indexed_document", str(row_id)
        if collection == "indicators":
            for prefix, scanner in (("/indicators/", False), ("/ioc_scanner_hits/", True)):
                index = _ordinal(locator, prefix)
                if index is not None:
                    row_id = self._indicator_id(index, scanner=scanner)
                    return ("artifact", str(row_id)) if row_id is not None else None
            return None
        if collection == "artifacts":
            row_index = _ordinal(locator, "/artifacts/")
            if row_index is None or not kind:
                return None
            row_id = self._artifact_id(f"artifacts_{kind}", row_index)
            return ("artifact", str(row_id)) if row_id is not None else None
        return None

    def locate(self, target_type: str, target_id: str) -> dict[str, str] | None:
        """(target_type, target_id) -> {collection, kind, locator}, or None."""
        location = self._locate(target_type, target_id)
        if location is None or target_type == ANALYSIS_ROW_TARGET:
            return location
        return location if self._same_row(target_type, str(self._row_id(target_type, target_id)), location) else None

    def _row_id(self, target_type: str, target_id: str) -> int:
        """The row a mark names in the import these places belong to: the linked one, or its own when that import is older."""
        current = int(self.links.current(target_type, target_id))
        table = target_type if target_type in ("file_record", "indexed_document", "artifact", "event") else ""
        return current if not table or self._exists(table, current) or not self._exists(table, int(target_id)) else int(target_id)

    def _locate(self, target_type: str, target_id: str) -> dict[str, str] | None:
        if target_type == ANALYSIS_ROW_TARGET:
            analysis_id, _, index = target_id.partition("/")
            if not index.isdigit() or not ANALYSIS_ID_RE.fullmatch(analysis_id):
                return None
            return {"collection": "analysis", "kind": analysis_id, "locator": f"/rows/{index}"}
        if self.evidence_source_id is None or not target_id.isdigit():
            return None
        row_id = self._row_id(target_type, target_id)
        if target_type == "file_record":
            first = self._first_id("file_record")
            if first is None or not self._exists("file_record", row_id):
                return None
            ordinal = row_id - first
            if ordinal >= self._candidate_count():
                # An inventory-only row (appended after the candidates). A
                # row not found in the inventory (pre-r2 output, a DB built
                # without the files output) keeps the candidate ordinal.
                stored = self.connection.execute("SELECT normalized_path FROM file_record WHERE id = ?", (row_id,)).fetchone()
                stored_path = str(stored[0] or "") if stored is not None else ""
                index = self._inventory_index(stored_path)
                if index is not None:
                    return {"collection": "files", "kind": "", "locator": f"/inventory/{index}"}
                documents = [normalize_path_for_db(path) for path in self._docs_lists()[1]] if ARCHIVED_SOURCE_SEPARATOR in stored_path else []
                if stored_path in documents:
                    return {"collection": "docs", "kind": "", "locator": f"/candidates/{documents.index(stored_path)}"}
            return {"collection": "files", "kind": "", "locator": f"/candidates/{ordinal}"}
        if target_type == "event":
            first = self._first_id("event")
            if first is None or not self._exists("event", row_id):
                return None
            return {"collection": "timeline", "kind": "", "locator": f"/events/{row_id - first}"}
        if target_type == "indexed_document":
            first = self._first_id("indexed_document", " AND source_type = 'document'")
            if first is None or not self._exists("indexed_document", row_id, " AND source_type = 'document'"):
                return None
            results, candidates = self._docs_lists()
            ordinal = row_id - first
            path = candidates[ordinal] if 0 <= ordinal < len(candidates) else ""
            if not path:
                return None
            location = {"collection": "docs", "kind": "", "locator": f"/candidates/{ordinal}"}
            if path in results:
                location["results_locator"] = f"/results/{results.index(path)}"
            return location
        if target_type == "artifact":
            row = self.connection.execute(
                "SELECT parser_name, data_json FROM artifact WHERE id = ? AND evidence_source_id = ?",
                (row_id, self.evidence_source_id),
            ).fetchone()
            if row is None:
                return None
            try:
                stored = json.loads(str(row[1] or "{}"))
            except json.JSONDecodeError:
                return None
            if not isinstance(stored, Mapping):
                return None
            locator = stored.get(ARTIFACT_LOCATOR_KEY)
            if isinstance(locator, Mapping) and locator.get("output_name"):
                kind = str(locator["output_name"]).removeprefix("artifacts_")
                return {"collection": "artifacts", "kind": kind, "locator": f"/artifacts/{int(locator.get('row_index') or 0)}"}
            details = stored.get("details")
            if str(row[0]) == INDICATOR_PARSER_NAME and isinstance(details, Mapping):
                index = int(details.get("source_index") or 0)
                if details.get("coverage_status") == SCANNER_COVERAGE:
                    return {"collection": "indicators", "kind": "", "locator": f"/ioc_scanner_hits/{index}"}
                return {"collection": "indicators", "kind": "", "locator": f"/indicators/{index}"}
        return None


def location_source(location: Mapping[str, object]) -> tuple[str, str] | None:
    """``{collection, kind, locator}`` -> (run output name, JSON pointer) of the cited row.

    The output name is the run summary ``outputs`` key (``artifacts_<kind>``
    for artifact rows); analysis-workbench rows have no run output JSON
    (``None``)."""
    collection = str(location.get("collection") or "")
    kind = str(location.get("kind") or "")
    locator = str(location.get("locator") or "")
    if not locator.startswith("/"):
        return None
    if collection == "artifacts":
        return (f"artifacts_{kind}", locator) if kind else None
    if collection in ("files", "docs", "timeline", "indicators"):
        return collection, locator
    return None
