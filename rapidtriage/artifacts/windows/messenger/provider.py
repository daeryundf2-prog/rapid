"""The Windows messenger provider: reads each app root and emits its rows."""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import json
import re
import sqlite3
import zlib
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..._shared import changed_source_record, hashed_snapshot
from ...mobile.helpers import (
    chat_table_is_message_candidate,
    safe_sqlite_identifier,
    sqlite_columns,
    sqlite_table_names,
)
from ...mobile.messengers import chat_app_profile
from ...url_redaction import redact_url_fields
from ..common import (
    isoformat_from_timestamp,
    iter_windows_user_homes,
    open_sqlite_snapshot,
)
from ..leveldb import (
    MAX_TABLE_DECOMPRESSED,
    LevelDBError,
    ReadStats,
    iter_log_records,
    iter_table_records,
)
from .apps import APPS, DEFAULT_LIMITS, AppSpec, MessengerLimits
from .carving import json_fragments, localstorage_text, v8_key_objects, walk_dicts
from .classify import (
    Candidate,
    _looks_like_message_table,
    _lower_map,
    _sha256_text,
    classify_object,
    clean_message_text,
    parse_chat_time,
    raw_field_sample,
)
from .files import (
    GZIP_MAGIC,
    _app_versions,
    _existing_roots,
    _glob_dirs,
    _glob_files,
    _inflate_gzip,
    _inventory_counts,
    _key_file_presence,
    _read_head,
    _signature,
    _snapshot_size,
    _walk_files,
)
from .vocabulary import CONTACT_STRONG_KEYS, FILE_URL_KEYS
from .zoom import _zoom_folder_start, parse_zoom_chat_log

PARSER = "windows-messenger"
PARSER_VERSION = "windows-messenger-v1"
SQLITE_HEADER = b"SQLite format 3\x00"
MAX_GZIP_MEMBERS_PER_CACHE_FILE = 64  # Chromium blockfile data_N files hold many bodies
# URL-like emitted fields: token query values are redacted, the raw URL's sha256 is kept beside them.
URL_FIELDS = ("url", "leveldb_key_preview")


# --- provider ---------------------------------------------------------------------------------


@dataclass
class _AppRun:
    """Per app-root state: rows, dedupe, budgets and counts."""

    spec: AppSpec
    user: str
    root: Path
    limits: MessengerLimits
    owner: str = ""
    rows: list[ArtifactRecord] = field(default_factory=list)
    seen: dict[str, int] = field(default_factory=dict)
    bytes_read: int = 0
    attachment_files: int = 0
    capped: list[str] = field(default_factory=list)
    stores: list[dict[str, object]] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    parse_errors: int = 0
    duplicates: int = 0

    def cap(self, reason: str) -> None:
        if reason not in self.capped:
            self.capped.append(reason)

    def can_read(self, size: int) -> bool:
        if self.bytes_read + size > self.limits.max_app_bytes:
            self.cap("app-byte-cap")
            return False
        return True

    def add(self, record: ArtifactRecord, fingerprint: str | None = None) -> bool:
        if fingerprint is not None:
            if fingerprint in self.seen:
                self.duplicates += 1
                index = self.seen[fingerprint]
                details = self.rows[index].details
                details["duplicate_count"] = int(details.get("duplicate_count") or 0) + 1
                return True
        data_rows = sum(self.counts.get(kind, 0) for kind in ("chat-message", "chat-attachment", "chat-contact"))
        if record.artifact_type != "chat-parse-error" and data_rows >= self.limits.max_rows_per_app:
            self.cap("row-cap")
            return False
        if fingerprint is not None:
            self.seen[fingerprint] = len(self.rows)
        self.rows.append(record)
        self.counts[record.artifact_type] = self.counts.get(record.artifact_type, 0) + 1
        return True


class WindowsMessengerProvider:
    name = "windows-messenger"
    collector_kind = "windows-messenger"
    description = (
        "Windows desktop messengers: Teams, Slack, Discord, Telegram Desktop, WhatsApp Desktop, Skype, LINE, WeChat, Zoom, "
        "Viber, Facebook Messenger, Signal (inventory), QQ (inventory)"
    )
    target_platform = "windows"

    def __init__(self, limits: MessengerLimits | None = None) -> None:
        self.limits = limits or DEFAULT_LIMITS
        self.collection_notes: list[str] = []
        if limits is not None and limits != DEFAULT_LIMITS:
            self.options_key = "limits:" + hashlib.sha256(repr(dataclasses.astuple(limits)).encode()).hexdigest()[:12]

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        found_any = False
        for user_home in iter_windows_user_homes(root):
            for spec in APPS:
                for index, app_root in enumerate(_existing_roots(user_home, spec)):
                    found_any = True
                    # Home-relative stores (Downloads, Documents\Zoom) belong to the user, not to one app root:
                    # read them with the first root only so a second root (Store build) never repeats them.
                    yield from self._collect_app(user_home, spec, app_root, home_stores=index == 0)
        if not found_any:
            self.collection_notes.append(
                "데스크톱 메신저(Teams·Slack·Discord·Telegram·WhatsApp·Skype·LINE·WeChat·Zoom·Viber·Facebook Messenger·Signal·QQ) "
                "앱 폴더가 사용자 프로필에서 발견되지 않았습니다."
            )

    # -- one app root ------------------------------------------------------------------------

    def _collect_app(self, user_home: Path, spec: AppSpec, app_root: Path, *, home_stores: bool = True) -> Iterator[ArtifactRecord]:
        run = _AppRun(spec=spec, user=user_home.name, root=app_root, limits=self.limits)
        inventory = _inventory_counts(app_root, self.limits.max_inventory_files)
        for pattern in spec.sqlite:
            for path in _glob_files(app_root, pattern, self.limits.max_store_files):
                self._guarded(run, path, "sqlite", lambda p=path: self._sqlite_store(run, p))
        for pattern in spec.leveldb:
            for directory in _glob_dirs(app_root, pattern):
                self._guarded(run, directory, "leveldb", lambda d=directory: self._leveldb_store(run, d))
        for pattern in spec.caches:
            for directory in _glob_dirs(app_root, pattern):
                self._guarded(run, directory, "chromium-cache", lambda d=directory: self._cache_store(run, d))
        for pattern in spec.encrypted:
            for path in sorted(app_root.glob(pattern), key=lambda item: str(item).lower())[: self.limits.max_store_files]:
                self._guarded(run, path, "encrypted", lambda p=path: self._encrypted_store(run, p))
        for pattern in spec.file_stores:
            for directory in _glob_dirs(app_root, pattern):
                self._guarded(run, directory, "file-store", lambda d=directory: self._file_store(run, d))
        for parts in spec.home_file_stores if home_stores else ():
            directory = user_home.joinpath(*parts)
            if directory.is_dir():
                self._guarded(run, directory, "file-store", lambda d=directory: self._file_store(run, d, saved_by_user=True))
        for parts in spec.chat_logs if home_stores else ():
            directory = user_home.joinpath(*parts)
            if directory.is_dir():
                self._guarded(run, directory, "text-log", lambda d=directory: self._zoom_chat_logs(run, d))
        yield self._inventory_row(run, user_home, inventory)
        yield from run.rows
        if run.capped:
            self.collection_notes.append(f"{spec.label_ko}({run.user}): 상한 도달 — {', '.join(run.capped)}")

    def _guarded(self, run: _AppRun, path: Path, store_kind: str, action) -> None:
        """Run one store reader; any exception becomes a ``chat-parse-error`` row (the collect continues)."""
        try:
            action()
        except Exception as exc:
            run.parse_errors += 1
            run.stores.append({"path": str(path), "kind": store_kind, "status": "parse-error"})
            run.add(
                ArtifactRecord(
                    provider=self.name,
                    artifact_type="chat-parse-error",
                    path=str(path),
                    supported=True,
                    details={
                        **self._base(run, path, store_kind, recovery_method="none", offset=None),
                        "parser_error": True,
                        "coverage_status": "parser-error",
                        "error_type": type(exc).__name__,
                        "error": str(exc)[:500],
                        "reason_ko": f"{run.spec.label_ko} 저장소를 읽지 못해 건너뜀({type(exc).__name__}); 나머지 저장소는 계속 처리",
                        "timestamp": "",
                        "timestamp_source": "none-parse-error",
                    },
                )
            )

    def _base(self, run: _AppRun, path: Path, source_format: str, *, recovery_method: str, offset: int | None) -> dict[str, object]:
        return {
            "parser": PARSER,
            "parser_version": PARSER_VERSION,
            "service": run.spec.service,
            "app": run.spec.service,
            "app_id": run.spec.app_id,
            "app_label_ko": run.spec.label_ko,
            "user": run.user,
            "recovery_method": recovery_method,
            "source_path": str(path),
            "source_offset": offset,
            "source_format": source_format,
            "store_path": str(path),
            "reportability": "triage",
            "validation_required": True,
        }

    def _emit(self, run: _AppRun, candidate: Candidate, path: Path, source_format: str, *, recovery_method: str,
              offset: int | None, extra: Mapping[str, object] | None = None,
              raw: Mapping[object, object] | None = None) -> ArtifactRecord | None:
        """Add one row; returns it, or ``None`` when it merged into a duplicate or hit the row cap."""
        details = {
            **self._base(run, path, source_format, recovery_method=recovery_method, offset=offset),
            **candidate.fields,
            **(dict(extra) if extra else {}),
        }
        details.setdefault("deleted_state", "")
        if candidate.artifact_type == "chat-message" and not details.get("deleted_state"):
            details["deleted_state"] = "unknown" if recovery_method == "carved" else "live"
        details["coverage_status"] = "carved-candidate" if recovery_method == "carved" else "mapped"
        details["confidence"] = "low" if recovery_method == "carved" else "medium"
        if raw is not None:
            sample = raw_field_sample(raw)
            redact_url_fields(sample, [key for key in sample if key.lower() in FILE_URL_KEYS])
            if sample.pop("url_tokens_redacted", False):
                details["url_tokens_redacted"] = True
            details["raw_fields"] = sample
        redact_url_fields(details, URL_FIELDS)
        if source_format in ("leveldb-log", "leveldb-table", "leveldb-raw", "chromium-cache"):
            details["store_path"] = str(path.parent)
        fingerprint = _fingerprint(run.spec.app_id, run.user, candidate, extra)
        record = ArtifactRecord(provider=self.name, artifact_type=candidate.artifact_type, path=str(path), supported=True, details=details)
        before = len(run.rows)
        run.add(record, fingerprint)
        return record if len(run.rows) > before else None

    # -- LevelDB (IndexedDB / Local Storage) ------------------------------------------------------

    def _leveldb_store(self, run: _AppRun, directory: Path) -> None:
        files = sorted(
            (item for item in directory.iterdir() if item.is_file() and item.suffix.lower() in (".log", ".ldb", ".sst")),
            key=lambda item: item.name.lower(),
        )
        if len(files) > self.limits.max_store_files:
            run.cap("store-file-cap")
            files = files[: self.limits.max_store_files]
        store_entry: dict[str, object] = {"path": str(directory), "kind": "leveldb", "files": len(files), "status": "read"}
        run.stores.append(store_entry)
        # Single pass, one file in memory at a time: carved message rows remember their LevelDB key and
        # sequence; a deletion tombstone newer than the value (seen in any file of the store) marks them
        # deleted after the pass.
        deleted_keys: dict[bytes, int] = {}
        carved: list[tuple[bytes, int, ArtifactRecord]] = []
        local_storage = directory.name.lower() == "leveldb" and directory.parent.name.lower() == "local storage"
        for path in files:
            data = self._read_bounded(run, path)
            if data is None:
                continue
            stats = ReadStats()
            source_format = "leveldb-log" if path.suffix.lower() == ".log" else "leveldb-table"
            try:
                self._leveldb_file(run, path, source_format, data, stats, deleted_keys, carved, local_storage=local_storage)
            except LevelDBError as exc:
                # Structure unreadable (truncated table, bad footer): record the error, carve the raw bytes.
                self._parse_error(run, path, source_format, exc)
                try:
                    self._carve_blob(run, path, "leveldb-raw", data, offset=0, extra={"carve_scope": "raw-file-after-parse-error"})
                except Exception as raw_exc:  # hostile bytes must not end the store
                    self._parse_error(run, path, "leveldb-raw", raw_exc, reason_ko=_FILE_ERROR_REASON_KO)
            except Exception as exc:  # one hostile file must not end the store
                self._parse_error(run, path, source_format, exc, reason_ko=_FILE_ERROR_REASON_KO)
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

    def _leveldb_file(self, run: _AppRun, path: Path, source_format: str, data: bytes, stats: ReadStats,
                      deleted_keys: dict[bytes, int], carved: list[tuple[bytes, int, ArtifactRecord]], *,
                      local_storage: bool) -> None:
        if source_format == "leveldb-log":
            reader = iter_log_records(data, stats)
        else:
            remaining = max(0, self.limits.max_app_bytes - run.bytes_read)
            reader = iter_table_records(data, stats, max_decompressed=min(MAX_TABLE_DECOMPRESSED, remaining))
        for record in reader:
            if record.deleted:
                if record.sequence is None:
                    continue
                if record.user_key not in deleted_keys and len(deleted_keys) >= self.limits.max_deleted_keys:
                    run.cap("leveldb-tombstone-cap")
                    continue
                deleted_keys[record.user_key] = max(record.sequence, deleted_keys.get(record.user_key, -1))
                continue
            if not record.value:
                continue
            emitted = self._carve_blob(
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

    def _carve_blob(self, run: _AppRun, path: Path, source_format: str, blob: bytes, *, offset: int | None,
                    extra: Mapping[str, object], local_storage: bool = False) -> list[ArtifactRecord]:
        """Carve one value/body; returns the rows it added (not the merged duplicates)."""
        limits = self.limits
        added: list[ArtifactRecord] = []
        objects: list[tuple[int, Mapping[object, object], str]] = []
        for position, group in v8_key_objects(blob):
            objects.append((position, group, "v8-key-run"))
        if local_storage:
            text = localstorage_text(blob)
        elif source_format == "chromium-cache" or blob[:1] != b"\xff":
            # HTTP bodies and plain values are UTF-8; V8 (``0xFF`` envelope) one-byte strings are Latin-1.
            text = blob.decode("utf-8", errors="replace")
        else:
            text = blob.decode("latin-1")
        if "\"" in text:
            for position, value in json_fragments(text, max_attempts=limits.max_json_attempts, max_window=limits.max_json_window):
                for record in walk_dicts(value):
                    objects.append((position, record, "json-fragment"))
        for position, record, method in objects:
            for candidate in classify_object(record, max_text_chars=limits.max_text_chars, owner=run.owner):
                row = self._emit(
                    run,
                    candidate,
                    path,
                    source_format,
                    recovery_method="carved",
                    offset=offset,
                    extra={**extra, "carve_method": method, "carve_value_offset": position},
                    raw=record,
                )
                if row is not None:
                    added.append(row)
        return added

    # -- Chromium cache bodies (Discord/Slack API responses) -----------------------------------

    def _cache_store(self, run: _AppRun, directory: Path) -> None:
        files = sorted((item for item in directory.iterdir() if item.is_file()), key=lambda item: item.name.lower())
        if len(files) > self.limits.max_store_files:
            run.cap("store-file-cap")
            files = files[: self.limits.max_store_files]
        run.stores.append({"path": str(directory), "kind": "chromium-cache", "files": len(files), "status": "read"})
        for path in files:
            data = self._read_bounded(run, path)
            if not data:
                continue
            try:
                self._cache_file(run, path, data)
            except Exception as exc:  # one hostile cache file must not end the store
                self._parse_error(run, path, "chromium-cache", exc, reason_ko=_FILE_ERROR_REASON_KO)

    def _cache_file(self, run: _AppRun, path: Path, data: bytes) -> None:
        blobs: list[tuple[int, bytes, bool]] = [(0, data, False)]
        view = memoryview(data)
        start = 0
        bodies = 0
        while bodies < MAX_GZIP_MEMBERS_PER_CACHE_FILE:
            position = data.find(GZIP_MAGIC, start)
            if position < 0:
                break
            bodies += 1
            budget = min(self.limits.max_json_window * 4, self.limits.max_app_bytes - run.bytes_read)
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
            self._carve_blob(run, path, "chromium-cache", blob, offset=position, extra=extra)

    # -- SQLite ---------------------------------------------------------------------------------

    def _sqlite_store(self, run: _AppRun, path: Path) -> None:
        header = _read_head(path, 16)
        if header != SQLITE_HEADER:
            self._encrypted_store(run, path)
            return
        provenance: dict[str, object] = {}
        tables_read = 0
        run.owner = ""  # the account owner is per database (one Skype main.db per account)
        snapshot_bytes = _snapshot_size(path)
        if not run.can_read(snapshot_bytes):
            run.stores.append({"path": str(path), "kind": "sqlite", "bytes": snapshot_bytes, "status": "skipped-app-byte-cap"})
            return
        run.bytes_read += snapshot_bytes  # the snapshot copy (database + journal/WAL) counts as bytes read
        with open_sqlite_snapshot(path, provenance=provenance) as connection:
            # Probe the schema outside the helpers (which swallow errors): a damaged DB must become a parse-error row.
            connection.execute("SELECT name FROM sqlite_master LIMIT 1").fetchall()
            tables = sqlite_table_names(connection)[: self.limits.max_sqlite_tables]
            lowered = {table.lower(): table for table in tables}
            if run.spec.sqlite_mapper and self._mapped_sqlite(run, path, connection, lowered, provenance):
                run.stores.append(
                    {"path": str(path), "kind": "sqlite", "encryption_state": "plaintext-sqlite", "tables": len(tables),
                     "mapper": run.spec.sqlite_mapper, "status": "read"}
                )
                return
            if "accounts" in lowered:
                owner_row = _select(connection, lowered["accounts"], ("skypename", "fullname"), 1)
                if owner_row:
                    run.owner = str(owner_row[0].get("skypename") or "")
            conversations = {}
            if "conversations" in lowered:
                for item in _select(connection, lowered["conversations"], ("id", "displayname", "identity"), self.limits.max_sqlite_rows):
                    conversations[str(item.get("id"))] = str(item.get("displayname") or item.get("identity") or "")
            profile = chat_app_profile(run.spec.profile_service) or {}
            profile_tables = tuple(str(item) for item in profile.get("message_tables", ()))  # type: ignore[union-attr]
            for table in tables:
                columns = sqlite_columns(connection, table)
                if not columns or not safe_sqlite_identifier(table):
                    continue
                lowered_columns = {column.lower() for column in columns}
                skype_transfer = table.lower() == "transfers" and {"filename", "partner_handle"} <= lowered_columns
                interesting = (
                    skype_transfer
                    or chat_table_is_message_candidate(table, columns, profile_tables)
                    or _looks_like_message_table(lowered_columns)
                    or bool(lowered_columns & set(CONTACT_STRONG_KEYS))
                    or bool(lowered_columns & {"filename", "file_name", "filepath"})
                )
                if not interesting:
                    continue
                tables_read += 1
                rows = _select(connection, table, tuple(columns), self.limits.max_sqlite_rows + 1)
                if len(rows) > self.limits.max_sqlite_rows:
                    run.cap("sqlite-row-cap")
                    rows = rows[: self.limits.max_sqlite_rows]
                for index, row in enumerate(rows):
                    record = dict(row)
                    if table.lower() == "messages" and record.get("body_xml") == "" and record.get("edited_timestamp"):
                        record["deleted"] = True  # Skype empties body_xml and stamps edited_timestamp on delete
                    if skype_transfer:
                        transfer_type = str(record.get("type") or "")
                        record["outgoing"] = {"1": False, "2": True}.get(transfer_type)
                        record.setdefault("to", record.get("partner_handle"))
                    for candidate in classify_object(record, max_text_chars=self.limits.max_text_chars, owner=run.owner):
                        if skype_transfer and candidate.artifact_type == "chat-attachment":
                            partner = str(record.get("partner_handle") or "")
                            if candidate.fields.get("direction") == "incoming":  # type 1: the partner sent it to the owner
                                candidate.fields.update({"sender": partner, "recipient": run.owner})
                            else:  # type 2: the owner sent it to the partner
                                candidate.fields["recipient"] = partner
                                if candidate.fields.get("direction") == "outgoing":
                                    candidate.fields["sender"] = run.owner
                            candidate.fields["transfer_status"] = str(record.get("status") or "")
                            start_iso = parse_chat_time(record.get("starttime"))[0]
                            if start_iso:
                                candidate.fields.update({"timestamp": start_iso, "timestamp_source": "field:starttime"})
                        if conversations and candidate.artifact_type in ("chat-message", "chat-attachment"):
                            title = conversations.get(str(record.get("convo_id")))
                            if title:
                                candidate.fields["conversation_title"] = title
                        self._emit(
                            run,
                            candidate,
                            path,
                            "sqlite",
                            recovery_method="sqlite-table",
                            offset=None,
                            extra={
                                "source_table": table,
                                "source_row": index,
                                "sqlite_snapshot": provenance.get("profile_version", ""),
                                **({"contact_role": "account-owner"} if table.lower() == "accounts" else {}),
                            },
                            raw=record,
                        )
        run.stores.append(
            {"path": str(path), "kind": "sqlite", "encryption_state": "plaintext-sqlite", "tables": len(tables), "tables_read": tables_read, "status": "read"}
        )

    # -- app-specific SQLite joins (R5 L1) ---------------------------------------------------------

    def _mapped_sqlite(self, run: _AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str],
                       provenance: Mapping[str, object]) -> bool:
        """Viber / Facebook Messenger joins; ``False`` when their tables are absent (the generic mapping runs instead)."""
        if run.spec.sqlite_mapper == "viber":
            return self._viber_store(run, path, connection, lowered, provenance)
        if run.spec.sqlite_mapper == "fb-msys":
            return self._fb_msys_store(run, path, connection, lowered, provenance)
        return False

    def _rows(self, run: _AppRun, connection: sqlite3.Connection, table: str, columns: tuple[str, ...]) -> list[dict[str, object]]:
        rows = _select(connection, table, columns, self.limits.max_sqlite_rows + 1)
        if len(rows) > self.limits.max_sqlite_rows:
            run.cap("sqlite-row-cap")
            rows = rows[: self.limits.max_sqlite_rows]
        return [_lower_map(row) for row in rows]

    def _viber_store(self, run: _AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str],
                     provenance: Mapping[str, object]) -> bool:
        """Viber PC ``viber.db``: ``Events`` (time, direction, contact, chat) joined with ``Messages`` (body, payload).

        Table/column names follow public Viber Desktop write-ups; ``Direction`` 0/1 is read as incoming/outgoing
        and kept raw (``viber_direction_raw``) because no vendor documentation confirms it.
        """
        if "events" not in lowered or "messages" not in lowered:
            return False
        owner = path.parent.name  # ViberPC\<phone number>\viber.db
        run.owner = owner
        snapshot = provenance.get("profile_version", "")
        contacts: dict[str, str] = {}
        if "contact" in lowered:
            table = lowered["contact"]
            for index, row in enumerate(self._rows(run, connection, table, ("ContactID", "Name", "ClientName", "Number"))):
                name = str(row.get("name") or row.get("clientname") or "").strip()
                number = str(row.get("number") or "").strip()
                contacts[str(row.get("contactid"))] = name or number
                if not (name or number):
                    continue
                fields = {"contact_name": name or number, "display_name": name or number, "contact_id": number or str(row.get("contactid")),
                          "email": "", "phone": number, "account": number or str(row.get("contactid"))}
                self._emit(run, Candidate("chat-contact", fields), path, "sqlite", recovery_method="sqlite-table", offset=None,
                           extra={"source_table": table, "source_row": index, "sqlite_snapshot": snapshot}, raw=row)
        chats: dict[str, str] = {}
        if "chatinfo" in lowered:
            for row in self._rows(run, connection, lowered["chatinfo"], ("ChatID", "Name")):
                chats[str(row.get("chatid"))] = str(row.get("name") or "")
        messages = {
            str(row.get("eventid")): row
            for row in self._rows(run, connection, lowered["messages"], ("EventID", "Body", "Type", "PayloadPath", "Subject"))
        }
        events = self._rows(run, connection, lowered["events"], ("EventID", "TimeStamp", "Direction", "Type", "ContactID", "ChatID", "Number"))
        for index, event in enumerate(events):
            message = messages.get(str(event.get("eventid")))
            if message is None:
                continue  # calls and system events have no Messages row
            direction_raw = event.get("direction")
            outgoing = {"0": False, "1": True}.get(str(direction_raw))
            counterpart = contacts.get(str(event.get("contactid")), "") or str(event.get("number") or "")
            record: dict[str, object] = {
                "id": event.get("eventid"),
                "text": message.get("body") or message.get("subject") or "",
                "timestamp": event.get("timestamp"),
                "conversationid": event.get("chatid"),
                "conversation_name": chats.get(str(event.get("chatid")), ""),
                "sender": owner if outgoing else counterpart,
                "to": counterpart if outgoing else owner,
                "messagetype": message.get("type"),
            }
            if outgoing is not None:
                record["outgoing"] = outgoing
            payload = str(message.get("payloadpath") or "")
            if payload:
                record["files"] = [{"filepath": payload}]
            for candidate in classify_object(record, max_text_chars=self.limits.max_text_chars, owner=owner):
                self._emit(
                    run, candidate, path, "sqlite", recovery_method="sqlite-table", offset=None,
                    extra={
                        "source_table": f"{lowered['events']}+{lowered['messages']}",
                        "source_row": index,
                        "sqlite_snapshot": snapshot,
                        "viber_direction_raw": direction_raw,
                        "direction_basis": "viber-Events.Direction(0=수신·1=발신으로 해석, 공급사 문서 없음)",
                    },
                    raw=record,
                )
        return True

    def _fb_msys_store(self, run: _AppRun, path: Path, connection: sqlite3.Connection, lowered: Mapping[str, str],
                       provenance: Mapping[str, object]) -> bool:
        """Facebook Messenger desktop ``msys_*.db`` (best effort): ``messages`` + ``contacts`` + ``threads`` when present."""
        if "messages" not in lowered:
            return False
        columns = {column.lower() for column in sqlite_columns(connection, lowered["messages"])}
        text_column = next((name for name in ("text", "message_text", "snippet") if name in columns), "")
        time_column = next((name for name in ("timestamp_ms", "timestamp", "server_timestamp_ms") if name in columns), "")
        if not text_column or not time_column:
            return False
        snapshot = provenance.get("profile_version", "")
        contacts: dict[str, str] = {}
        if "contacts" in lowered:
            for row in self._rows(run, connection, lowered["contacts"], ("id", "name", "contact_id")):
                key = str(row.get("id") or row.get("contact_id") or "")
                if key:
                    contacts[key] = str(row.get("name") or "")
        threads: dict[str, str] = {}
        if "threads" in lowered:
            for row in self._rows(run, connection, lowered["threads"], ("thread_key", "thread_name")):
                threads[str(row.get("thread_key"))] = str(row.get("thread_name") or "")
        rows = self._rows(run, connection, lowered["messages"], ("message_id", "thread_key", "sender_id", text_column, time_column))
        for index, row in enumerate(rows):
            sender_id = str(row.get("sender_id") or "")
            record = {
                "id": row.get("message_id"),
                "text": row.get(text_column) or "",
                "timestamp": row.get(time_column),
                "conversationid": row.get("thread_key"),
                "conversation_name": threads.get(str(row.get("thread_key")), ""),
                "sender": contacts.get(sender_id) or sender_id,
            }
            for candidate in classify_object(record, max_text_chars=self.limits.max_text_chars):
                self._emit(
                    run, candidate, path, "sqlite", recovery_method="sqlite-table", offset=None,
                    extra={"source_table": lowered["messages"], "source_row": index, "sqlite_snapshot": snapshot,
                           "sender_id": sender_id, "schema_confidence": "best-effort-msys"},
                    raw=record,
                )
        return True

    # -- inventory-only stores --------------------------------------------------------------------

    def _encrypted_store(self, run: _AppRun, path: Path) -> None:
        if path.is_dir():
            count, total, truncated = 0, 0, False
            names: set[str] = set()
            for file_path in _walk_files(path, self.limits.max_inventory_files):
                count += 1
                try:
                    total += file_path.stat().st_size
                except OSError:
                    continue
                if file_path.parent == path:
                    names.add(file_path.name)
            if count >= self.limits.max_inventory_files:
                truncated = True
            account_dirs = sorted(
                item.name for item in path.iterdir() if item.is_dir() and re.fullmatch(r"[0-9A-F]{16}", item.name)
            )[:20]
            run.stores.append(
                {
                    "path": str(path),
                    "kind": "encrypted-directory",
                    "encryption_state": run.spec.encryption_state,
                    "files": count,
                    "bytes": total,
                    "files_truncated": truncated,
                    "key_file_present": "key_datas" in names,
                    "account_dir_candidates": account_dirs,
                    "status": "inventory-only",
                }
            )
            return
        sha256, header = self._charged_sha256(run, path)
        if not sha256:
            header = _read_head(path, 16)
        try:
            size = path.stat().st_size
        except OSError:
            size = None
        state = "plaintext-sqlite" if header == SQLITE_HEADER else (
            "encrypted-sqlcipher" if run.spec.encryption_state == "encrypted-sqlcipher" else "encrypted-or-unknown"
        )
        if not header:
            state = "empty"
        run.stores.append(
            {
                "path": str(path),
                "kind": "database",
                "encryption_state": state,
                "bytes": size,
                "header_hex": header[:16].hex(),
                "sha256": sha256,
                "status": "inventory-only",
            }
        )

    def _file_store(self, run: _AppRun, directory: Path, *, saved_by_user: bool = False) -> None:
        listed = 0
        for path in _walk_files(directory, self.limits.max_inventory_files):
            if run.attachment_files >= self.limits.max_attachment_files:
                run.cap("attachment-file-cap")
                break
            run.attachment_files += 1
            listed += 1
            try:
                stat_result = path.stat()
            except OSError:
                continue
            cache_entry = "user_data" in {part.lower() for part in path.parts}
            head = _read_head(path, 16) if cache_entry else b""
            if cache_entry and _signature(head) == "unknown":
                # Telegram cache entries are encrypted: counted on the store, not listed as attachments.
                continue
            try:
                sha256, hashed_head = self._charged_sha256(run, path)
            except collection_index.ChangedDuringCollectionError:
                run.add(changed_source_record(self.name, path))
                continue
            if sha256:
                head = hashed_head
            elif not cache_entry:
                head = _read_head(path, 16)
            signature = _signature(head)
            candidate = Candidate(
                "chat-attachment",
                {
                    "file_name": path.name,
                    "attachment_name": path.name,
                    "file_size": stat_result.st_size,
                    "file_path": str(path),
                    "url": "",
                    "mime_type": "",
                    "signature_type": signature,
                    "sha256": sha256,
                    "direction": "incoming" if saved_by_user else "unknown",
                    "direction_basis": "saved-to-downloads-by-app" if saved_by_user else "app-file-store-mixed-sent-and-received",
                    "sender": "",
                    "recipient": "",
                    "conversation_id": "",
                    "timestamp": "",
                    "timestamp_source": "none-file-store-mtime-is-not-transfer-time",
                    "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                },
            )
            self._emit(run, candidate, path, "file", recovery_method="app-file-store", offset=None)
        run.stores.append({"path": str(directory), "kind": "file-store", "files": listed, "status": "read"})

    def _zoom_chat_logs(self, run: _AppRun, directory: Path) -> None:
        logs = [
            path
            for path in _walk_files(directory, self.limits.max_inventory_files)
            if path.name.lower() in ("meeting_saved_chat.txt", "chat.txt")
        ][: self.limits.max_store_files]
        for path in logs:
            data = self._read_bounded(run, path)
            if data is None:
                continue
            text = data.decode("utf-8-sig", errors="replace")
            meeting_date, previous_seconds = _zoom_folder_start(path.parent.name)
            day_offset = 0
            for message in parse_zoom_chat_log(text):
                hours, minutes, seconds = (int(part) for part in str(message["time"]).split(":"))
                clock = hours * 3600 + minutes * 60 + seconds
                if previous_seconds is not None and clock < previous_seconds - 12 * 3600:
                    day_offset += 1  # the clock went back past midnight: the meeting ran into the next day
                previous_seconds = clock
                if meeting_date:
                    day = meeting_date + dt.timedelta(days=day_offset)
                    local_time = f"{day.isoformat()}T{message['time']}"
                else:
                    local_time = str(message["time"])
                body, _fmt, truncated = clean_message_text(message["text"], self.limits.max_text_chars)
                sender = message["sender"]
                candidate = Candidate(
                    "chat-message",
                    {
                        # Saved chat logs carry local wall-clock time without an offset: never stored as an instant.
                        "timestamp": "",
                        "local_timestamp": local_time,
                        "timestamp_source": "zoom-chat-log-local-time-no-offset",
                        "timezone": "local-unknown",
                        "local_day_offset": day_offset,
                        "conversation_id": path.parent.name,
                        "conversation_title": path.parent.name,
                        "sender": sender,
                        "recipient": message["recipient"],
                        "direction": "outgoing" if sender.lower() in ("me", "나") else "unknown",
                        "message_text": body,
                        "message_text_preview": body[:240],
                        "message_text_sha256": _sha256_text(body) if body else "",
                        "message_text_truncated": truncated,
                        "message_format": "text",
                        "message_id": f"line-{message['line']}",
                        "message_type": "zoom-meeting-chat",
                        "attachment_name": "",
                        "attachment_count": 0,
                        "edited_at": "",
                        "deleted_state": "live",
                    },
                )
                self._emit(run, candidate, path, "text", recovery_method="text-log", offset=message["offset"], extra={"source_line": message["line"]})
            run.stores.append({"path": str(path), "kind": "zoom-chat-log", "status": "read"})

    # -- helpers ------------------------------------------------------------------------------------

    def _read_bounded(self, run: _AppRun, path: Path) -> bytes | None:
        try:
            size = path.stat().st_size
        except OSError:
            return None
        to_read = min(size, self.limits.max_file_bytes)
        if size > self.limits.max_file_bytes:
            run.cap("file-byte-cap")
        if not run.can_read(to_read):
            return None
        with path.open("rb") as handle:
            data = handle.read(to_read)
        run.bytes_read += len(data)
        return data

    def _charged_sha256(self, run: _AppRun, path: Path) -> tuple[str, bytes]:
        """sha256 within ``max_hash_bytes`` and the first 16 bytes of that same read.

        Hashed bytes are charged to the app byte budget; ``("", b"")`` when over a limit or unreadable.
        Raises ``ChangedDuringCollectionError`` when an indexed collection sees the file change.
        """
        try:
            size = path.stat().st_size
        except OSError:
            return "", b""
        if size > self.limits.max_hash_bytes or not run.can_read(size):
            return "", b""
        run.bytes_read += size
        try:
            with hashed_snapshot(path, algorithms=("sha256",), retain=16, memory_limit=None) as snapshot:
                if snapshot.size > self.limits.max_hash_bytes:
                    return "", b""
                return snapshot.hashes["sha256"], snapshot.read()
        except collection_index.ChangedDuringCollectionError:
            raise
        except OSError:
            return "", b""

    def _parse_error(self, run: _AppRun, path: Path, source_format: str, exc: BaseException, *,
                     reason_ko: str = "LevelDB 구조가 손상되어 레코드 단위로 읽지 못함 — 원시 바이트에서 문자열 후보만 복구") -> None:
        run.parse_errors += 1
        run.add(
            ArtifactRecord(
                provider=self.name,
                artifact_type="chat-parse-error",
                path=str(path),
                supported=True,
                details={
                    **self._base(run, path, source_format, recovery_method="none", offset=None),
                    "parser_error": True,
                    "coverage_status": "parser-error",
                    "error_type": type(exc).__name__,
                    "error": str(exc)[:500],
                    "reason_ko": reason_ko,
                    "timestamp": "",
                    "timestamp_source": "none-parse-error",
                },
            )
        )

    def _inventory_row(self, run: _AppRun, user_home: Path, inventory: Mapping[str, object]) -> ArtifactRecord:
        spec = run.spec
        message_rows = run.counts.get("chat-message", 0)
        encrypted_stores = [store for store in run.stores if str(store.get("status")) == "inventory-only"]
        inventory_only = message_rows == 0
        if inventory_only and spec.inventory_reason_ko:
            reason = spec.inventory_reason_ko
        elif inventory_only:
            reason = f"{spec.label_ko}: 앱 폴더는 있으나 읽을 수 있는 메시지 후보가 없습니다(저장소 없음·비어 있음·미지원 구조)."
        else:
            reason = ""
        versions = _app_versions(user_home, spec)
        details = {
            **self._base(run, run.root, "directory", recovery_method="filesystem-inventory", offset=None),
            "store_path": str(run.root),
            "app_root": str(run.root),
            "present": True,
            "app_version": versions[0] if versions else "",
            "app_version_candidates": versions,
            "app_version_source": "app-x.y.z-folder" if versions else "",
            "encryption_state": spec.encryption_state,
            "file_count": inventory["file_count"],
            "total_bytes": inventory["total_bytes"],
            "files_truncated": inventory["truncated"],
            "last_file_modified": inventory["last_modified"],
            "last_file_modified_source": "max-file-mtime-in-app-folder (acquisition copies may reset it)",
            "stores": run.stores[: self.limits.max_store_list],
            "store_count": len(run.stores),
            "encrypted_store_count": len(encrypted_stores),
            "message_rows": message_rows,
            "attachment_rows": run.counts.get("chat-attachment", 0),
            "contact_rows": run.counts.get("chat-contact", 0),
            "parse_error_count": run.parse_errors,
            "duplicate_candidates_merged": run.duplicates,
            "bytes_read": run.bytes_read,
            "caps_hit": list(run.capped),
            "inventory_only": inventory_only,
            "key_material_files": _key_file_presence(run.root, spec.key_files),
            "reason_ko": reason,
            "coverage_status": "inventory-only" if inventory_only else "rows-recovered",
            "timestamp": "",
            "timestamp_source": "none-inventory-row",
        }
        return ArtifactRecord(provider=self.name, artifact_type="chat-app-inventory", path=str(run.root), supported=True, details=details)


# --- module helpers ----------------------------------------------------------------------------------

_FILE_ERROR_REASON_KO = "이 파일을 처리하다 오류가 나 건너뜀 — 같은 저장소의 나머지 파일은 계속 처리"


def _key_preview(key: bytes) -> str:
    text = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in key[:80])
    return text


def _fingerprint(app_id: str, user: str, candidate: Candidate, extra: Mapping[str, object] | None = None) -> str:
    fields = candidate.fields
    extra = extra or {}
    if candidate.artifact_type == "chat-message":
        parts = (fields.get("conversation_id"), fields.get("timestamp") or fields.get("local_timestamp"), fields.get("sender"),
                 fields.get("message_text_sha256"), fields.get("message_id") if fields.get("message_type") == "zoom-meeting-chat" else "")
    elif candidate.artifact_type == "chat-attachment":
        # The same file sent to two people (or at two times, or received back) is two transfers.
        parts = (fields.get("file_name"), fields.get("file_size"), fields.get("url"), fields.get("file_path"),
                 fields.get("recipient"), fields.get("conversation_id"), fields.get("direction"),
                 fields.get("timestamp"), extra.get("source_table"), extra.get("source_row"))
    else:
        parts = (fields.get("contact_id"), fields.get("email"), fields.get("contact_name"))
    material = json.dumps([app_id, user, candidate.artifact_type, *[str(item or "") for item in parts]], ensure_ascii=False)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _select(connection: sqlite3.Connection, table: str, columns: tuple[str, ...], limit: int) -> list[dict[str, object]]:
    if not safe_sqlite_identifier(table):
        return []
    available = {column.lower(): column for column in sqlite_columns(connection, table)}
    chosen = [available[column.lower()] for column in columns if column.lower() in available and safe_sqlite_identifier(available[column.lower()])]
    if not chosen:
        return []
    quoted = ", ".join(f'"{column}"' for column in chosen)
    try:
        cursor = connection.execute(f'SELECT {quoted} FROM "{table}" LIMIT ?', (int(limit),))
        rows = cursor.fetchall()
    except sqlite3.Error:
        return []
    out: list[dict[str, object]] = []
    for row in rows:
        record: dict[str, object] = {}
        for column, value in zip(chosen, row):
            if isinstance(value, bytes):
                continue  # BLOBs (thumbnails, encrypted columns) are not message text
            record[column] = value
        out.append(record)
    return out
