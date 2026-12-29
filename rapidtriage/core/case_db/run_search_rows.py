"""Search index of whole run output rows, next to the case DB rows of one run import.

``file_record`` and ``event`` hold the columns the case DB needs. Unified search promises what a scan of
the outputs finds, so an import also indexes the text of each whole file and event row (contentless FTS5,
rowid = case DB row id, one table per import) and keeps the event rows, compressed, to show and verify a hit.

An import records its revision. :func:`upgrade_run_import` brings an older import up to date without new
row ids: review marks point at those ids.
"""

from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import sqlite3
import zlib
from collections.abc import Iterable, Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path

from ..docs.archive_members import split_member_path
from ..evidence_text import json_text, plain_text
from ..textnorm import json_search_text, normalize_nfc
from .base import CaseDatabaseError
from .bulk_import import iter_artifact_views, recorded_event_timestamp
from .helpers import (
    SHARED_DETAILS_KEY,
    artifact_details,
    normalize_path_for_db,
    shared_detail_values,
)
from .run_attribution import RUN_IMPORTED_ACTION
from .schema import (
    artifact_data_select_sql,
    artifact_row_data_json,
    encode_artifact_data,
)

IMPORT_REVISION = 2
"""2: whole file and event rows, and artifact values every row of a type shares, are searchable."""
EVENT_CHUNK_ROWS = 256
_ARTIFACT_PAGE_ROWS = 2000
_REVISION_KEY = "import_revision:"

_DIGEST_KEY = "run_rows_sha256:"


def file_row_index(evidence_source_id: int) -> str:
    """Name of the FTS5 table over the import's whole file rows (one per import, so that it can be replaced)."""
    return f"file_row_index_{int(evidence_source_id)}"


def event_row_index(evidence_source_id: int) -> str:
    return f"event_row_index_{int(evidence_source_id)}"


def _event_chunks(evidence_source_id: int) -> str:
    return f"event_row_chunk_{int(evidence_source_id)}"


def import_revision(connection: sqlite3.Connection, evidence_source_id: int) -> int:
    """Revision of the import that made ``evidence_source_id``'s rows (1: made before revisions were recorded)."""
    row = connection.execute("SELECT value FROM schema_info WHERE key = ?", (f"{_REVISION_KEY}{evidence_source_id}",)).fetchone()
    return int(row[0]) if row is not None else 1


def run_rows_digest(connection: sqlite3.Connection, evidence_source_id: int) -> str:
    """SHA-256 over the text of the whole file and event rows an import indexed (empty: not indexed)."""
    row = connection.execute("SELECT value FROM schema_info WHERE key = ?", (f"{_DIGEST_KEY}{evidence_source_id}",)).fetchone()
    return str(row[0]) if row is not None else ""


def _output_rows(outputs: Mapping[str, object], name: str, member: str) -> Iterator[Mapping[str, object]]:
    from .database.run_rows import iter_output_member

    return (row for row in iter_output_member(outputs, name, member) if isinstance(row, Mapping))


def _changed(name: str) -> CaseDatabaseError:
    return CaseDatabaseError(f"{name} output no longer holds the rows that were imported; the search index was left as it was")


class _ListedPaths:
    """Which inventory rows an import left out because the path was listed before.

    Imports keep names that differ only in letter case apart; earlier versions kept the first one only."""

    def __init__(self) -> None:
        self._paths: set[str] = set()
        self._keys: set[str] = set()

    def skipped(self, path: str, key: str, member: str, *, held: bool) -> bool:
        if member == "inventory" and (path in self._paths or (key in self._keys and not held)):
            return True
        self._paths.add(path)
        self._keys.add(key)
        return False


def index_run_rows(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> None:
    """(Re)index the whole file and event rows of an import.

    Runs in the caller's transaction. Raises when an output does not hold the imported rows in their order.
    """
    files, events, chunks = file_row_index(evidence_source_id), event_row_index(evidence_source_id), _event_chunks(evidence_source_id)
    for table in (files, events, chunks):
        connection.execute(f"DROP TABLE IF EXISTS {table}")
    for table in (files, events):
        connection.execute(f"CREATE VIRTUAL TABLE {table} USING fts5(row, content='')")
    connection.execute(f"CREATE TABLE {chunks} (first_event_id INTEGER PRIMARY KEY, data BLOB NOT NULL)")
    digest = hashlib.sha256()

    def text_of(row: Mapping[str, object]) -> str:
        encoded = json_text(row)
        digest.update(encoded.encode("utf-8") + b"\0")
        return normalize_nfc(json_search_text(encoded))

    def file_rows() -> Iterator[tuple[int, str]]:
        stored = connection.execute("SELECT id, path, normalized_path FROM file_record WHERE evidence_source_id = ? ORDER BY id", (evidence_source_id,))
        listed = _ListedPaths()
        record = stored.fetchone()
        for member in ("candidates", "inventory"):
            for row in _output_rows(outputs, "files", member):
                path = str(row.get("path") or "")
                key = normalize_path_for_db(path)
                held = record is not None and (record[1], record[2]) == (plain_text(path), key)
                if listed.skipped(path, key, member, held=held):
                    continue
                if record is None or (record[1], record[2]) != (plain_text(path), key):
                    raise _changed("files")
                row_id, record = int(record[0]), stored.fetchone()
                if member == "candidates":
                    yield row_id, text_of(row)
        # WHY: documents found inside a ZIP get their file records after the rows of the evidence file scan.
        while record is not None:
            if split_member_path(record[1]) is None:
                raise _changed("files")
            record = stored.fetchone()

    def event_rows() -> Iterator[tuple[int, str]]:
        stored = connection.execute(
            "SELECT id, timestamp, event_type, target, file_record_id FROM event WHERE evidence_source_id = ? ORDER BY id", (evidence_source_id,)
        )
        chunk: list[tuple[int, Mapping[str, object]]] = []

        def flush() -> None:
            if chunk:
                data = zlib.compress(json_text(chunk).encode("utf-8"))
                connection.execute(f"INSERT INTO {chunks} (first_event_id, data) VALUES (?, ?)", (chunk[0][0], data))
                chunk.clear()

        for row in _output_rows(outputs, "timeline", "events"):
            timestamp = str(row.get("timestamp") or "")
            if not timestamp:
                continue
            record = stored.fetchone()
            imported = tuple(plain_text(value) for value in (str(row.get("event_type") or ""), str(row.get("path") or "")))
            # WHY: Earlier imports sorted a recorded date by midnight without evidence of the time.
            times = (plain_text(recorded_event_timestamp(row, connection, record[4] if record else None)), plain_text(timestamp))
            if record is None or record[1] not in times or tuple(record)[2:4] != imported:
                raise _changed("timeline")
            chunk.append((int(record[0]), row))
            if len(chunk) == EVENT_CHUNK_ROWS:
                flush()
            yield int(record[0]), text_of(row)
        flush()
        if stored.fetchone() is not None:
            raise _changed("timeline")

    connection.executemany(f"INSERT INTO {files}(rowid, row) VALUES (?, ?)", file_rows())
    connection.executemany(f"INSERT INTO {events}(rowid, row) VALUES (?, ?)", event_rows())
    connection.executemany(
        "INSERT OR REPLACE INTO schema_info (key, value) VALUES (?, ?)",
        [(f"{_REVISION_KEY}{evidence_source_id}", str(IMPORT_REVISION)), (f"{_DIGEST_KEY}{evidence_source_id}", digest.hexdigest())],
    )


def upgrade_run_import(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> bool:
    """Bring an older import to :data:`IMPORT_REVISION`, keeping its row ids; ``False`` when it already is.

    All or nothing: on any difference between the outputs and the imported rows nothing changes and
    :class:`CaseDatabaseError` names the output.
    """
    if import_revision(connection, evidence_source_id) >= IMPORT_REVISION:
        return False
    with all_or_nothing(connection):
        _add_shared_values(connection, evidence_source_id, outputs)
        index_run_rows(connection, evidence_source_id, outputs)
    return True


def confirm_imported_rows(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object], imported_at: str) -> bool:
    """Whether the outputs hold the rows of an import, in their order; its search index is then made anew.

    WHY: provenance: an import of an earlier version did not record which files it read. Equal names, times, sizes, digests
    and values of every row say that a place in the files is the row of that number; a file listed with its path and size
    alone must not have been written after the import (``imported_at``). ``False`` changes nothing."""
    try:
        with all_or_nothing(connection):
            _check_files(connection, evidence_source_id, outputs, _time(imported_at))
            _check_other_rows(connection, evidence_source_id, outputs)
            _add_shared_values(connection, evidence_source_id, outputs)
            index_run_rows(connection, evidence_source_id, outputs)
    except (CaseDatabaseError, KeyError, ValueError):
        return False
    return True


def _time(value: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


def _check_files(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object], imported_at: datetime | None) -> None:
    from .run_locator import ShownFile

    stored = connection.execute(
        "SELECT normalized_path, size_bytes, created_at, modified_at, hash_md5, hash_sha1, hash_sha256 FROM file_record "
        "WHERE evidence_source_id = ? ORDER BY id",
        (evidence_source_id,),
    )
    names = [column[0] for column in stored.description]
    listed = _ListedPaths()
    values = stored.fetchone()
    for member in ("candidates", "inventory"):
        for row in _output_rows(outputs, "files", member):
            shown = ShownFile.of(row)
            held = values is not None and values[0] == shown.path
            if listed.skipped(str(row.get("path") or ""), shown.path, member, held=held):
                continue
            record = dict(zip(names, values)) if values is not None else None
            values = stored.fetchone()
            if record is None or shown.differs_from(record):
                raise _changed("files")
            written = None if shown.is_record(record) else _time(row.get("source_file_mtime"))
            if written is not None and (imported_at is None or written > imported_at):
                raise _changed("files")


def _check_other_rows(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> None:
    documents = connection.execute(
        "SELECT f.normalized_path FROM indexed_document d LEFT JOIN file_record f ON f.id = d.file_record_id "
        "WHERE d.evidence_source_id = ? AND d.source_type = 'document' ORDER BY d.id",
        (evidence_source_id,),
    )
    for document, row in itertools.zip_longest(documents, _output_rows(outputs, "docs", "candidates")):
        if document is None or row is None or document[0] != normalize_path_for_db(str(row.get("path") or "")):
            raise _changed("docs")
    descriptions = connection.execute("SELECT description FROM event WHERE evidence_source_id = ? ORDER BY id", (evidence_source_id,))
    events = (row for row in _output_rows(outputs, "timeline", "events") if str(row.get("timestamp") or ""))
    for description, event in itertools.zip_longest(descriptions, events):
        if description is None or event is None or plain_text(str(event.get("summary") or "")) != description[0]:
            raise _changed("timeline")
    connection.row_factory = sqlite3.Row
    indicators = (
        json.loads(artifact_row_data_json(record)).get("details") or {}
        for record in connection.execute(
            f"SELECT {artifact_data_select_sql(connection)} FROM artifact WHERE evidence_source_id = ? AND parser_name = 'rapidtriage-indicators' ORDER BY id",
            (evidence_source_id,),
        )
    )
    present = itertools.chain.from_iterable(enumerate(_output_rows(outputs, "indicators", member)) for member in ("indicators", "ioc_scanner_hits"))
    for imported, shown_row in itertools.zip_longest(indicators, present):
        if imported is None or shown_row is None or not _same_indicator(imported, *shown_row):
            raise _changed("indicators")


def _same_indicator(imported: Mapping[str, object], index: int, row: Mapping[str, object]) -> bool:
    raw = imported.get("raw")
    return imported.get("source_index") == index and isinstance(raw, Mapping) and all(raw.get(name) == row.get(name) for name in ("type", "value", "rule_id"))


@contextlib.contextmanager
def all_or_nothing(connection: sqlite3.Connection) -> Iterator[None]:
    """Undo what the block wrote, and nothing else of the open transaction, when it raises."""
    connection.execute("SAVEPOINT run_rows")
    try:
        yield
    except BaseException:
        connection.execute("ROLLBACK TO run_rows")
        connection.execute("RELEASE run_rows")
        raise
    connection.execute("RELEASE run_rows")


def _stored_artifacts(connection: sqlite3.Connection, evidence_source_id: int) -> Iterator[tuple[int, dict[str, object], bool]]:
    """``(id, data, compressed)`` of the import's parser rows, read in pages because the caller updates them."""
    sql = (
        f"SELECT id, {artifact_data_select_sql(connection)} FROM artifact "
        "WHERE evidence_source_id = ? AND id > ? AND json_extract(data_json, '$.source_locator.output_name') IS NOT NULL ORDER BY id LIMIT ?"
    )
    last = 0
    while page := connection.execute(sql, (evidence_source_id, last, _ARTIFACT_PAGE_ROWS)).fetchall():
        for record in page:
            yield int(record["id"]), json.loads(artifact_row_data_json(record)), bool(record["data_codec"])
        last = int(page[-1]["id"])


def _add_shared_values(connection: sqlite3.Connection, evidence_source_id: int, outputs: Mapping[str, object]) -> None:
    with contextlib.closing(iter_artifact_views(outputs, lambda _name: None)) as views:
        for record, output in itertools.zip_longest(_stored_artifacts(connection, evidence_source_id), views):
            if record is None or output is None:
                raise _changed("artifact")
            _add_shared_row_values(connection, *record, *output)


def _add_shared_row_values(
    connection: sqlite3.Connection, artifact_id: int, stored: dict[str, object], compressed: bool,
    name: str, row_index: int, row: Mapping[str, object], varying: Mapping[str, object],
) -> None:
    def imported(row_data: Mapping[str, object]) -> str:
        return json.dumps([row_data.get(key) for key in ("artifact_type", "path", "details")], ensure_ascii=False, sort_keys=True, default=str)

    if stored["source_locator"] != {"output_name": name, "row_index": row_index} or imported(stored) != imported(varying):
        raise _changed(name)
    shared = shared_detail_values(artifact_details(row), artifact_details(varying)) if row is not varying else {}
    if not shared or SHARED_DETAILS_KEY in stored:
        return
    data_json = json_text({**stored, SHARED_DETAILS_KEY: shared}, sort_keys=True, default=str)
    if compressed:
        stub, blob, codec = encode_artifact_data(data_json, locator=stored["source_locator"])
        connection.execute("UPDATE artifact SET data_json = ?, data_blob = ?, data_codec = ? WHERE id = ?", (stub, blob, codec, artifact_id))
    else:
        connection.execute("UPDATE artifact SET data_json = ? WHERE id = ?", (data_json, artifact_id))


def run_imports(connection: sqlite3.Connection, case_id: str) -> dict[int, Mapping[str, object]]:
    """``{evidence source id: run outputs}`` of the case's recorded run imports."""
    found: dict[int, Mapping[str, object]] = {}
    for (params_json,) in connection.execute(
        "SELECT params_json FROM audit_event WHERE case_id = ? AND action = ? ORDER BY id", (case_id, RUN_IMPORTED_ACTION)
    ):
        try:
            params = json.loads(params_json or "{}")
        except ValueError:
            continue
        if isinstance(params, Mapping) and isinstance(params.get("evidence_source_id"), int) and isinstance(params.get("run_outputs"), Mapping):
            found[params["evidence_source_id"]] = params["run_outputs"]
    return found


def upgrade_case_imports(connection: sqlite3.Connection, case_id: str) -> list[dict[str, object]]:
    """Upgrade every older run import of the case; one action row per import."""
    actions: list[dict[str, object]] = []
    for source_id, outputs in run_imports(connection, case_id).items():
        error = ""
        try:
            status = "upgraded" if upgrade_run_import(connection, source_id, outputs) else "current"
        except (CaseDatabaseError, sqlite3.OperationalError) as exc:
            status, error = "error", str(exc)
        actions.append({"source": "run-rows", "evidence_source_id": source_id, "status": status, "scope": "case", "error": error})
    return actions


SHARED_VALUES_MISSED = "한 유형의 모든 행에 같은 값"
ROW_FIELDS_MISSED = "파일의 시각·크기·분류·시그니처, 타임라인의 상세 필드"


def outdated_imports(connection: sqlite3.Connection, evidence_source_ids: Iterable[int]) -> list[int]:
    return [source_id for source_id in evidence_source_ids if import_revision(connection, source_id) < IMPORT_REVISION]


def outdated_import_warning(connection: sqlite3.Connection, evidence_source_ids: Iterable[int], db_path: Path, *missed: str) -> str:
    """That an import by an older version does not find ``missed``, and the command that fixes it (empty: up to date)."""
    old = outdated_imports(connection, evidence_source_ids)
    if not old:
        return ""
    row = connection.execute("SELECT case_id FROM evidence_source WHERE id = ?", (old[0],)).fetchone()
    return (
        f"이전 버전이 만들었거나 색인을 끝내지 못한 케이스 DB라 다음 값은 검색되지 않습니다: {', '.join(missed)}. "
        f'`rapidtriage case-db "{db_path}" --case-id {row[0] if row is not None else ""} --rebuild-search-indexes`를 실행하면 검색됩니다. '
        "판정과 메모는 그대로 남습니다(다시 가져오기는 판정을 새 행에 연결하지 않으므로 쓰지 마세요)"
    )


class EventRows:
    """The whole event rows of an import, by case DB event id (ids asked in ascending order read each chunk once)."""

    def __init__(self, connection: sqlite3.Connection, evidence_source_id: int) -> None:
        self._connection = connection
        self._table = _event_chunks(evidence_source_id)
        self._chunk: dict[int, Mapping[str, object]] = {}

    def get(self, event_id: int) -> Mapping[str, object] | None:
        if event_id not in self._chunk:
            row = self._connection.execute(
                f"SELECT data FROM {self._table} WHERE first_event_id <= ? ORDER BY first_event_id DESC LIMIT 1", (event_id,)
            ).fetchone()
            self._chunk = dict(json.loads(zlib.decompress(row[0]).decode("utf-8"))) if row is not None else {}
        return self._chunk.get(event_id)
