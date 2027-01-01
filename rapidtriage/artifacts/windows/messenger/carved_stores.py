"""Stores read by carving: LevelDB (IndexedDB / Local Storage) and Chromium cache bodies."""

from __future__ import annotations

import zlib
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..leveldb import (
    MAX_TABLE_DECOMPRESSED,
    LevelDBError,
    ReadStats,
    iter_log_records,
    iter_table_records,
)
from .app_run import AppRun
from .carving import json_fragments, localstorage_text, v8_key_objects, walk_dicts
from .classify import classify_object
from .files import GZIP_MAGIC, _inflate_gzip

MAX_GZIP_MEMBERS_PER_CACHE_FILE = 64  # Chromium blockfile data_N files hold many bodies
_FILE_ERROR_REASON_KO = "이 파일을 처리하다 오류가 나 건너뜀 — 같은 저장소의 나머지 파일은 계속 처리"


def read_leveldb_store(run: AppRun, directory: Path) -> None:
    files = sorted(
        (item for item in directory.iterdir() if item.is_file() and item.suffix.lower() in (".log", ".ldb", ".sst")),
        key=lambda item: item.name.lower(),
    )
    if len(files) > run.limits.max_store_files:
        run.cap("store-file-cap")
        files = files[: run.limits.max_store_files]
    store_entry: dict[str, object] = {"path": str(directory), "kind": "leveldb", "files": len(files), "status": "read"}
    run.stores.append(store_entry)
    # Single pass, one file in memory at a time: carved message rows remember their LevelDB key and
    # sequence; a deletion tombstone newer than the value (seen in any file of the store) marks them
    # deleted after the pass.
    deleted_keys: dict[bytes, int] = {}
    carved: list[tuple[bytes, int, ArtifactRecord]] = []
    local_storage = directory.name.lower() == "leveldb" and directory.parent.name.lower() == "local storage"
    for path in files:
        data = run.read_bounded(path)
        if data is None:
            continue
        stats = ReadStats()
        source_format = "leveldb-log" if path.suffix.lower() == ".log" else "leveldb-table"
        try:
            _leveldb_file(run, path, source_format, data, stats, deleted_keys, carved, local_storage=local_storage)
        except LevelDBError as exc:
            # Structure unreadable (truncated table, bad footer): record the error, carve the raw bytes.
            run.parse_error(path, source_format, exc)
            try:
                _carve_blob(run, path, "leveldb-raw", data, offset=0, extra={"carve_scope": "raw-file-after-parse-error"})
            except Exception as raw_exc:  # hostile bytes must not end the store
                run.parse_error(path, "leveldb-raw", raw_exc, reason_ko=_FILE_ERROR_REASON_KO)
        except Exception as exc:  # one hostile file must not end the store
            run.parse_error(path, source_format, exc, reason_ko=_FILE_ERROR_REASON_KO)
        finally:
            # Snappy output costs memory and time like bytes read: charged to the app budget.
            run.bytes_read += stats.decompressed_bytes
            if stats.budget_exhausted:
                run.cap("app-byte-cap")
        if stats.corrupt_fragments or stats.corrupt_blocks:
            store_entry.setdefault("damaged_files", []).append(  # type: ignore[union-attr]
                {"file": path.name, **{key: value for key, value in stats.as_dict().items() if key != "errors"}}
            )
        del data
    for user_key, sequence, row in carved:
        if row.artifact_type == "chat-message" and deleted_keys.get(user_key, -1) > sequence:
            row.details["deleted_state"] = "deleted"
            row.details["deleted_basis"] = "leveldb-tombstone-newer-than-value"


def _leveldb_file(run: AppRun, path: Path, source_format: str, data: bytes, stats: ReadStats,
                  deleted_keys: dict[bytes, int], carved: list[tuple[bytes, int, ArtifactRecord]], *,
                  local_storage: bool) -> None:
    if source_format == "leveldb-log":
        reader = iter_log_records(data, stats)
    else:
        remaining = max(0, run.limits.max_app_bytes - run.bytes_read)
        reader = iter_table_records(data, stats, max_decompressed=min(MAX_TABLE_DECOMPRESSED, remaining))
    for record in reader:
        if record.deleted:
            if record.sequence is None:
                continue
            if record.user_key not in deleted_keys and len(deleted_keys) >= run.limits.max_deleted_keys:
                run.cap("leveldb-tombstone-cap")
                continue
            deleted_keys[record.user_key] = max(record.sequence, deleted_keys.get(record.user_key, -1))
            continue
        if not record.value:
            continue
        emitted = _carve_blob(
            run,
            path,
            source_format,
            record.value,
            offset=record.file_offset,
            extra={
                "leveldb_origin": record.origin,
                "leveldb_sequence": record.sequence,
                "leveldb_entry_offset": record.entry_offset,
                "leveldb_checksum_ok": record.checksum_ok,
                "leveldb_key_preview": _key_preview(record.user_key),
            },
            local_storage=local_storage,
        )
        if record.sequence is not None:
            carved.extend((record.user_key, record.sequence, row) for row in emitted)


def _carve_blob(run: AppRun, path: Path, source_format: str, blob: bytes, *, offset: int | None,
                extra: Mapping[str, object], local_storage: bool = False) -> list[ArtifactRecord]:
    """Carve one value/body; returns the rows it added (not the merged duplicates)."""
    limits = run.limits
    added: list[ArtifactRecord] = []
    objects: list[tuple[int, Mapping[object, object], str, int]] = []
    for position, group in v8_key_objects(blob):
        objects.append((position, group, "v8-key-run", 0))
    if local_storage:
        text = localstorage_text(blob)
    elif source_format == "chromium-cache" or blob[:1] != b"\xff":
        # HTTP bodies and plain values are UTF-8; V8 (``0xFF`` envelope) one-byte strings are Latin-1.
        text = blob.decode("utf-8", errors="replace")
    else:
        text = blob.decode("latin-1")
    if "\"" in text:
        for position, value in json_fragments(text, max_attempts=limits.max_json_attempts, max_window=limits.max_json_window):
            for index, record in enumerate(walk_dicts(value)):
                objects.append((position, record, "json-fragment", index))
    for position, record, method, index in objects:
        for candidate in classify_object(record, max_text_chars=limits.max_text_chars, owner=run.owner):
            row = run.emit(
                candidate,
                path,
                source_format,
                recovery_method="carved",
                offset=offset,
                extra={**extra, "carve_method": method, "carve_value_offset": position,
                       **({"carve_object_index": index} if index else {})},
                raw=record,
            )
            if row is not None:
                added.append(row)
    return added


def read_cache_store(run: AppRun, directory: Path) -> None:
    files = sorted((item for item in directory.iterdir() if item.is_file()), key=lambda item: item.name.lower())
    if len(files) > run.limits.max_store_files:
        run.cap("store-file-cap")
        files = files[: run.limits.max_store_files]
    run.stores.append({"path": str(directory), "kind": "chromium-cache", "files": len(files), "status": "read"})
    for path in files:
        data = run.read_bounded(path)
        if not data:
            continue
        try:
            _cache_file(run, path, data)
        except Exception as exc:  # one hostile cache file must not end the store
            run.parse_error(path, "chromium-cache", exc, reason_ko=_FILE_ERROR_REASON_KO)


def _cache_file(run: AppRun, path: Path, data: bytes) -> None:
    blobs: list[tuple[int, bytes, bool]] = [(0, data, False)]
    view = memoryview(data)
    start = 0
    bodies = 0
    while bodies < MAX_GZIP_MEMBERS_PER_CACHE_FILE:
        position = data.find(GZIP_MAGIC, start)
        if position < 0:
            break
        bodies += 1
        budget = min(run.limits.max_json_window * 4, run.limits.max_app_bytes - run.bytes_read)
        if budget <= 0:
            run.cap("app-byte-cap")
            break
        try:
            inflated, consumed, truncated = _inflate_gzip(view[position:], budget)
        except zlib.error:
            start = position + 3
            continue
        run.bytes_read += len(inflated)  # inflated bodies are charged like bytes read
        if inflated:
            blobs.append((position, inflated, truncated))
        start = position + max(consumed, 3)
    for position, blob, truncated in blobs:
        if b"\"" not in blob:
            continue
        extra: dict[str, object] = {"cache_body": "gzip" if position else "raw"}
        if truncated:
            extra["cache_body_truncated"] = True
        _carve_blob(run, path, "chromium-cache", blob, offset=position, extra=extra)


def _key_preview(key: bytes) -> str:
    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in key[:80])
    return text
