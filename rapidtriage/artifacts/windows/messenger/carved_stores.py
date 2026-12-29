"""Stores read by carving: LevelDB (IndexedDB / Local Storage) and Chromium cache bodies."""

from __future__ import annotations

import hashlib
import marshal
import tempfile
import zlib
from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO

from ..leveldb import (
    MAX_TABLE_DECOMPRESSED,
    LevelDBError,
    ReadStats,
    iter_log_records,
    iter_table_records,
)
from .app_run import AppRun
from .carving import json_fragments, localstorage_text, v8_key_groups, walk_dicts
from .classify import classify_object, sent_text_key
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
    # WHY: evidence is read once and tombstones may be in the last file: the value stream is kept in a private spool
    # rather than merging versions before their deletion state is known.
    local_storage = directory.name.lower() == "leveldb" and directory.parent.name.lower() == "local storage"
    with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as values:
        deleted_keys: dict[bytes, int] = {}
        _read_files(run, files, store_entry, values, deleted_keys)
        end = values.tell()
        values.seek(0)
        while values.tell() < end:
            file_index, source_format, key, sequence, offset, value, extra = marshal.load(values)
            deleted = sequence is not None and deleted_keys.get(key, -1) > sequence
            if source_format != "leveldb-raw":
                extra.update(leveldb_sequence=sequence, leveldb_key_preview=_key_preview(key),
                             leveldb_key_sha256=hashlib.sha256(key).hexdigest())
            path = files[file_index]
            try:
                _carve_blob(run, path, source_format, value, offset=offset, extra=extra,
                            local_storage=local_storage and source_format != "leveldb-raw", deleted=deleted)
            except Exception as exc:
                run.parse_error(path, source_format, exc, reason_ko=_FILE_ERROR_REASON_KO)


def _read_files(run: AppRun, files: list[Path], store_entry: dict[str, object], values: BinaryIO,
                deleted_keys: dict[bytes, int]) -> None:
    for file_index, path in enumerate(files):
        source_format = "leveldb-log" if path.suffix.lower() == ".log" else "leveldb-table"
        data = run.read_bounded(path, source_format)
        if data is None:
            continue
        stats = ReadStats()
        try:
            _leveldb_file(run, file_index, source_format, data, stats, deleted_keys, values)
        except LevelDBError as exc:
            # Structure unreadable (truncated table, bad footer): record the error, carve the raw bytes.
            run.parse_error(path, source_format, exc)
            marshal.dump((file_index, "leveldb-raw", b"", None, 0, data, {"carve_scope": "raw-file-after-parse-error"}), values)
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


def _leveldb_file(run: AppRun, file_index: int, source_format: str, data: bytes, stats: ReadStats,
                  deleted_keys: dict[bytes, int], values: BinaryIO) -> None:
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
        marshal.dump((file_index, source_format, record.user_key, record.sequence, record.file_offset, record.value, {
                "leveldb_origin": record.origin,
                "leveldb_entry_offset": record.entry_offset,
                "leveldb_checksum_ok": record.checksum_ok,
        }), values)


def _carve_blob(run: AppRun, path: Path, source_format: str, blob: bytes, *, offset: int | None,
                extra: Mapping[str, object], local_storage: bool = False, deleted: bool = False) -> None:
    limits = run.limits
    objects: list[tuple[int, Mapping[object, object], str, int]] = []
    sent_spans: list[tuple[int, int]] = []
    for position, group, spans in v8_key_groups(blob):
        objects.append((position, group, "v8-key-run", 0))
        key = sent_text_key(group)
        sent_spans.extend(span for name, span in spans.items() if key and name.lower() == key)
    if local_storage:
        text = localstorage_text(blob)
    elif source_format == "chromium-cache" or blob[:1] != b"\xff":
        # HTTP bodies and plain values are UTF-8; V8 (``0xFF`` envelope) one-byte strings are Latin-1.
        text = blob.decode("utf-8", errors="replace")
        # WHY: the spans count bytes, the fragments characters; a message is hidden only where its own bytes are.
        sent_spans = [(at := len(blob[:start].decode("utf-8", errors="replace")), at + len(blob[start:end].decode("utf-8", errors="replace"))) for start, end in sent_spans]
    else:
        text = blob.decode("latin-1")
    if "\"" in text:
        for position, value in json_fragments(text, max_attempts=limits.max_json_attempts, max_window=limits.max_json_window):
            if any(start <= position < end for start, end in sent_spans):
                continue  # WHY: this JSON is text that a user wrote in a message, not an artifact of the messenger
            for index, record in enumerate(walk_dicts(value, content_key=sent_text_key)):
                objects.append((position, record, "json-fragment", index))
    for position, record, method, index in objects:
        for candidate in classify_object(record, max_text_chars=limits.max_text_chars, owner=run.owner):
            state = {"deleted_state": "deleted", "deleted_basis": "leveldb-tombstone-newer-than-value"} if deleted and candidate.artifact_type == "chat-message" else {}
            run.emit(
                candidate,
                path,
                source_format,
                recovery_method="carved",
                offset=offset,
                extra={**extra, **state, "carve_method": method, "carve_value_offset": position,
                       **({"carve_object_index": index} if index else {})},
                raw=record,
            )


def read_cache_store(run: AppRun, directory: Path) -> None:
    files = sorted((item for item in directory.iterdir() if item.is_file()), key=lambda item: item.name.lower())
    if len(files) > run.limits.max_store_files:
        run.cap("store-file-cap")
        files = files[: run.limits.max_store_files]
    run.stores.append({"path": str(directory), "kind": "chromium-cache", "files": len(files), "status": "read"})
    for path in files:
        data = run.read_bounded(path, "chromium-cache")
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
