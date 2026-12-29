"""Batched run-output import into a fresh case DB (parser-quality r2).

The run persist step (``CaseDatabase(bulk_load=True)``) used to insert one
artifact per ``execute`` with the FTS insert trigger copying the full
``data_json`` into ``artifact_fts``'s own content table: 455 s and 5.5 GB on
run-subset8 (635k artifacts), half of it a second copy of the text.

For a DB created with the compressed artifact layout (see
``constants.ARTIFACT_FTS_COMPRESSED_SQL``) this module:

* assigns row ids itself (the ids AUTOINCREMENT would pick) so rows go in
  with ``executemany`` batches inside one transaction per table;
* stores ``data_json`` zlib-compressed (``schema.encode_artifact_data``);
* writes the NFC ``artifact_fts`` index rows directly (insert trigger dropped
  for the load, re-created afterwards), so nothing is decoded again;
* prepares rows (profile expansion, JSON, zlib) in a producer thread while
  the connection thread runs SQLite, which releases the GIL while stepping.

Row values, ids, citation ids and their order are the same as the per-row
path; only the artifact storage layout differs.
"""

from __future__ import annotations

import contextlib
import json
import queue
import sqlite3
import threading
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..artifact_profiles import iter_artifact_output_row_views
from ..textnorm import normalize_nfc
from .base import now_iso
from .constants import ARTIFACT_FTS_COMPRESSED_INSERT_TRIGGER_SQL
from .fts import batched_fts_rows
from .helpers import (
    artifact_details,
    artifact_summary,
    artifact_title,
    indexed_artifact_data,
    recorded_day,
)
from .parallel_fts import ParallelTextIndex
from .schema import encode_artifact_data

BULK_IMPORT_BATCH_ROWS = 2000
# Prepared batches buffered between the producer thread and the connection
# thread (bounded memory: a few batches of ~2.5 KB rows).
BULK_IMPORT_QUEUE_BATCHES = 4
BULK_IMPORT_ENCODERS = 2
"""Threads compressing prepared batches; zlib works without the interpreter lock."""
TITLE_COLUMN = 6
"""Position of the title, followed by the summary, in a row of :func:`_prepared_artifacts`."""

_ARTIFACT_INSERT_SQL = """
    INSERT INTO artifact (
        id, citation_id, case_id, evidence_source_id, file_record_id, artifact_type, parser_name,
        parser_version, title, summary, data_json, confidence, created_at, data_blob, data_codec
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""
_ARTIFACT_FTS_INSERT_SQL = "INSERT INTO artifact_fts(rowid, title, summary, metadata) VALUES (?, ?, ?, ?)"
_EVENT_INSERT_SQL = """
    INSERT INTO event (
        id, citation_id, case_id, evidence_source_id, artifact_id, file_record_id, event_type, timestamp,
        timestamp_kind, timezone, action, target, description, source, confidence
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""
_DONE = object()


def next_autoincrement_id(connection: sqlite3.Connection, table: str) -> int:
    """The rowid AUTOINCREMENT assigns to the next insert into ``table``."""
    max_row = connection.execute(f"SELECT MAX(id) FROM {table}").fetchone()
    seq_row = connection.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,)).fetchone()
    return max(int(max_row[0] or 0) if max_row else 0, int(seq_row[0] or 0) if seq_row else 0) + 1


def artifact_output_bytes(outputs: Mapping[str, object]) -> int:
    """Stored size of the artifact rows ``outputs`` name."""
    total = 0
    for name, path in outputs.items():
        if str(name).startswith("artifacts_"):
            with contextlib.suppress(OSError):
                total += Path(str(path)).with_suffix(".jsonl").stat().st_size
    return total


def _threaded(
    items: Iterable[object], *, batch_rows: int, finish: Callable[[list[object]], list[object]]
) -> Iterator[list[object]]:
    """Yield ``items`` in batches produced by a background thread (order kept), each through ``finish`` in a thread pool."""
    channel: queue.Queue[object] = queue.Queue(maxsize=BULK_IMPORT_QUEUE_BATCHES)
    stop = threading.Event()

    def produce() -> None:
        try:
            batch: list[object] = []
            for item in items:
                if stop.is_set():
                    return
                batch.append(item)
                if len(batch) >= batch_rows:
                    channel.put(pool.submit(finish, batch))
                    batch = []
            if batch:
                channel.put(pool.submit(finish, batch))
            channel.put(_DONE)
        except BaseException as exc:  # handed to the connection thread
            channel.put(exc)

    pool = ThreadPoolExecutor(max_workers=BULK_IMPORT_ENCODERS, thread_name_prefix="rapidtriage-case-db-encode")
    worker = threading.Thread(target=produce, name="rapidtriage-case-db-bulk", daemon=True)
    worker.start()
    try:
        while True:
            item = channel.get()
            if item is _DONE:
                return
            if isinstance(item, BaseException):
                raise item
            yield item.result()  # type: ignore[attr-defined]
    finally:
        stop.set()
        # Unblock a producer waiting on a full queue, then let it finish.
        while worker.is_alive():
            try:
                channel.get_nowait()
            except queue.Empty:
                worker.join(timeout=0.05)
        pool.shutdown(cancel_futures=True)


def iter_artifact_views(
    outputs: Mapping[str, object], on_unread: Callable[[str], None]
) -> Iterator[tuple[str, int, Mapping[str, object], dict[str, object]]]:
    """``(output name, row index, row, varying row)`` of every artifact output, in import order.

    ``on_unread`` gets the name of an output that is missing or stops being readable; the rows
    before the damage and the other outputs still come.
    """
    for output_name, raw_path in sorted(outputs.items()):
        name = str(output_name)
        if not name.startswith("artifacts_"):
            continue
        path = Path(str(raw_path))
        if not path.is_file():
            on_unread(name)
            continue
        try:
            for row_index, row, varying_row in iter_artifact_output_row_views(path):
                yield name, int(row_index), row, varying_row
        except (OSError, ValueError):
            on_unread(name)


def _prepared_artifacts(
    outputs: Mapping[str, object],
    file_id_for: Callable[[str], int | None],
    on_unread: Callable[[str], None],
) -> Iterator[tuple[object, ...]]:
    """Per-row values of the run's artifact outputs, in import order."""
    encode = json.JSONEncoder(ensure_ascii=False, sort_keys=True, default=str).encode
    with contextlib.closing(iter_artifact_views(outputs, on_unread)) as views:
        for name, row_index, row, varying_row in views:
            artifact_type = str(row.get("artifact_type") or name.removeprefix("artifacts_"))
            details = artifact_details(row)
            title = artifact_title(row)
            summary = artifact_summary(row)
            locator = {"output_name": name, "row_index": row_index}
            data_json = encode(indexed_artifact_data(row, varying_row, locator))
            yield (
                name,
                int(row_index),
                file_id_for(str(row.get("path") or details.get("source_path") or "")),
                artifact_type,
                str(details.get("parser") or row.get("provider") or name),
                str(details.get("parser_version") or ""),
                title,
                summary,
                now_iso(),
                locator,
                data_json,
            )


def _encoded_artifacts(batch: list[object]) -> list[object]:
    """Each row of :func:`_prepared_artifacts` with its stored data (stub, blob, codec) and search text."""
    return [
        (
            *columns,
            *encode_artifact_data(data_json, locator=locator),
            normalize_nfc(columns[TITLE_COLUMN]),
            normalize_nfc(columns[TITLE_COLUMN + 1]),
            normalize_nfc(data_json),
        )
        for *columns, locator, data_json in batch  # type: ignore[misc]
    ]


def bulk_import_run_artifacts(
    connection: sqlite3.Connection,
    citations: object,
    *,
    case_id: str,
    evidence_source_id: int,
    outputs: Mapping[str, object],
    file_id_for: Callable[[str], int | None],
    artifact_ids: dict[tuple[str, int], int],
    on_unread: Callable[[str], None],
    parallel_index: ParallelTextIndex | None = None,
    batch_rows: int = BULK_IMPORT_BATCH_ROWS,
    on_rows: Callable[[int], None] | None = None,
) -> int:
    """Insert every ``artifacts_*`` output row (compressed layout only).

    ``citations`` is the caller's ``CitationAllocator`` (``next()``);
    ``artifact_ids`` receives ``(output_name, row_index) -> id`` for the
    timeline import; ``parallel_index`` fills an empty ``artifact_fts``. ``on_rows`` gets the running row count after each batch.
    """
    next_id = next_autoincrement_id(connection, "artifact")
    count = 0
    connection.execute("DROP TRIGGER IF EXISTS artifact_fts_ai")
    prepared = _prepared_artifacts(outputs, file_id_for, on_unread)
    for batch in _threaded(prepared, batch_rows=batch_rows, finish=_encoded_artifacts):
        rows = []
        fts_rows = []
        for (
            name,
            row_index,
            file_record_id,
            artifact_type,
            parser_name,
            parser_version,
            title,
            summary,
            created_at,
            stub,
            blob,
            codec,
            fts_title,
            fts_summary,
            fts_metadata,
        ) in batch:  # type: ignore[misc]
            row_id = next_id
            next_id += 1
            rows.append(
                (
                    row_id,
                    citations.next(),  # type: ignore[attr-defined]
                    case_id,
                    evidence_source_id,
                    file_record_id,
                    artifact_type,
                    parser_name,
                    parser_version,
                    title,
                    summary,
                    stub,
                    None,
                    created_at,
                    blob,
                    codec,
                )
            )
            fts_rows.append((row_id, fts_title, fts_summary, fts_metadata))
            artifact_ids[(name, row_index)] = row_id
        connection.executemany(_ARTIFACT_INSERT_SQL, rows)
        if parallel_index is not None:
            parallel_index.add(fts_rows)
        else:
            connection.executemany(_ARTIFACT_FTS_INSERT_SQL, fts_rows)
        count += len(rows)
        if on_rows is not None:
            on_rows(count)
    if parallel_index is not None:
        parallel_index.finish()
    connection.execute(ARTIFACT_FTS_COMPRESSED_INSERT_TRIGGER_SQL)
    return count


def recorded_event_timestamp(row: Mapping[str, object], connection: sqlite3.Connection | None = None, file_id: int | None = None) -> str:
    """Discard the timeline's sort-only midnight when the source supplied just a date."""
    timestamp = str(row.get("timestamp") or "")
    details = row.get("details")
    if isinstance(details, Mapping) and details.get("time_precision") == "date":
        file = None
        if connection is not None and file_id is not None and row.get("source") == "files" and timestamp[11:19] != "00:00:00":
            file = connection.execute("SELECT created_at, modified_at, accessed_at, changed_at FROM file_record WHERE id = ?", (file_id,)).fetchone()
        return recorded_day(timestamp, row.get("timestamp_kind"), file)
    return timestamp


def bulk_import_run_events(
    connection: sqlite3.Connection,
    citations: object,
    *,
    case_id: str,
    evidence_source_id: int,
    rows: Iterable[object],
    file_id_for: Callable[[str], int | None],
    artifact_ids: Mapping[tuple[str, int], int],
    batch_rows: int = BULK_IMPORT_BATCH_ROWS,
    on_rows: Callable[[int], None] | None = None,
) -> int:
    """Insert timeline events in ``executemany`` batches (same rows/ids as per-row);
    ``on_rows`` gets the running row count after each batch."""
    next_id = next_autoincrement_id(connection, "event")
    count = 0
    batch: list[tuple[object, ...]] = []

    def flush() -> None:
        with batched_fts_rows(connection, "event") as search_rows:
            connection.executemany(_EVENT_INSERT_SQL, batch)
            search_rows.extend(fts_rows)
        batch.clear()
        fts_rows.clear()

    fts_rows: list[tuple[object, ...]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
        source_record = details.get("source_record") if isinstance(details.get("source_record"), Mapping) else {}
        artifact_id = None
        if source_record.get("output") and source_record.get("row_index") is not None:
            artifact_id = artifact_ids.get((str(source_record.get("output")), int(source_record.get("row_index") or 0)))
        event_path = str(row.get("path") or "")
        file_record_id = file_id_for(event_path) or file_id_for(
            str(details.get("target_path") or details.get("source_path") or "")
        )
        timestamp = recorded_event_timestamp(row, connection, file_record_id)
        if not timestamp:
            continue
        event_type = str(row.get("event_type") or "")
        summary = str(row.get("summary") or "")
        source = str(row.get("source") or "")
        row_id = next_id
        next_id += 1
        batch.append(
            (
                row_id,
                citations.next(),  # type: ignore[attr-defined]
                case_id,
                evidence_source_id,
                artifact_id,
                file_record_id,
                event_type,
                timestamp,
                str(row.get("timestamp_kind") or ""),
                str(row.get("timezone") or ""),
                event_type,
                event_path,
                summary,
                source,
                None,
            )
        )
        fts_rows.append((row_id, normalize_nfc(event_type), timestamp, *map(normalize_nfc, (event_path, summary, source))))
        count += 1
        if len(batch) >= batch_rows:
            flush()
            if on_rows is not None:
                on_rows(count)
    if batch:
        flush()
        if on_rows is not None:
            on_rows(count)
    return count
