"""Chromium web storage (Local Storage / Session Storage / IndexedDB) key-value candidates.

Web applications keep their own state here, not in the SQLite stores: login
tokens and user ids in Local Storage, cached message bodies of web mail and web
messengers in IndexedDB, per-tab drafts in Session Storage. The files are
LevelDB (``*.ldb`` tables, ``*.log`` write-ahead logs), read with the bounded
pure-Python reader in :mod:`leveldb` (the same one the messenger provider uses).

Only the parts whose structure is documented are decoded; everything else is
reported as a candidate (the ``browser`` package wraps these rows as
``browser-web-storage-entry`` / ``browser-web-storage-origin``):

* **Origin** — the strongest fact here, and it comes from two documented places:

  - IndexedDB directory names are serialized origins
    (``https_mail.google.com_0.indexeddb.leveldb``; Chromium
    ``storage/common/database/database_identifier.cc``: ``scheme_host_port``
    with ``0`` for the scheme's default port).
  - Local Storage keys carry the origin inline (Chromium
    ``components/services/storage/dom_storage/local_storage_impl.cc`` schema:
    ``"VERSION"``, ``"META:" + <origin>`` and ``"_" + <origin> + '\\x00' +
    <script key>``).
  - Session Storage maps origins through its namespace index (Chromium
    ``components/services/storage/dom_storage/session_storage_metadata.cc``:
    ``"namespace-" + <36-char guid> + "-" + <origin>`` → ``<map id>`` and
    ``"map-" + <map id> + "-" + <key>`` → value).

  A directory name or key that does not match is kept as a candidate with
  ``origin_source = "unparsed"``; no origin is guessed.

* **Keys / values** — Local Storage strings carry a one-byte format
  marker (``0x00`` + UTF-16LE, ``0x01`` + Latin-1), decoded by
  ``messenger.localstorage_text``. Session Storage uses UTF-8 map keys and raw
  UTF-16LE values. IndexedDB keys are binary (database /
  object-store / index ids and encoded index keys) and are **not** decoded: the
  row keeps a bounded hex preview. IndexedDB values are V8-serialized, so the
  value text is the bounded run of V8 strings found by
  ``messenger.decode_v8_value`` (``value_encoding = "v8-string-scan"``, or
  ``"snappy+v8-string-scan"`` for a value Chromium compressed). A value kept in
  a separate blob file has no text here (``"external-blob-reference"``).

* **No structure is invented**: JSON inside a value stays text. The row keeps
  the length, the SHA-256 and a bounded preview; the full value is read from the
  source file in the viewer, at ``source_offset``/``entry_offset``.

When the LevelDB framing of a file cannot be followed at all (truncated table,
bad footer), the file falls back to a **string scan** for the Local Storage key
signature (``_`` + origin + ``\\x00``) and records it as
``recovery_method = "string-scan"``. The signature is strict (a real scheme and
host, a NUL terminator, a decodable key), so corrupt or random bytes produce a
parse-error row and no entry rows.

Caps: ``MAX_WEB_STORAGE_ENTRIES`` entry candidates per provider run (shared
:class:`WebStorageBudget`), ``MAX_WEB_STORAGE_FILES_PER_STORE`` files per store,
``MAX_WEB_STORAGE_FILE_BYTES`` per file, ``MAX_WEB_STORAGE_VALUE_CHARS`` of
preview text per value. Every cap sets a ``*_truncated`` flag on the rows.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator
from pathlib import Path

from ...core.files.recorded_times import FileTime, file_modified
from ...core.link_safe_walk import RootLinkGuard
from .leveldb import (
    MAX_TABLE_DECOMPRESSED,
    LevelDBError,
    LevelDBRecord,
    ReadStats,
    iter_log_records,
    iter_table_records,
    read_varint,
    snappy_decompress,
)
from .messenger import decode_v8_value, localstorage_text

WEB_STORAGE_PARSER = "chromium-web-storage"
WEB_STORAGE_PARSER_VERSION = "chromium-web-storage-v3"

LOCAL_STORAGE = "local-storage"
SESSION_STORAGE = "session-storage"
INDEXEDDB = "indexeddb"

# Entry candidates kept for one provider run (shared budget, like CacheBudget).
MAX_WEB_STORAGE_ENTRIES = 20_000
MAX_WEB_STORAGE_FILES_PER_STORE = 400
MAX_WEB_STORAGE_FILE_BYTES = 64 * 1024 * 1024
MAX_WEB_STORAGE_STORE_DECOMPRESSED = 256 * 1024 * 1024
# Preview characters of one value: the same bound AI transcripts use for message
# text (``ai_agent_records.TEXT_LIMIT``), because web mail / web messenger bodies
# live in these values.
MAX_WEB_STORAGE_VALUE_CHARS = 8192
MAX_WEB_STORAGE_KEY_CHARS = 300
MAX_WEB_STORAGE_HEX_CHARS = 128
MAX_WEB_STORAGE_ERROR_SAMPLES = 20
MAX_WEB_STORAGE_ORIGINS = 2_000
MAX_WEB_STORAGE_ORIGIN_KEY_SAMPLES = 20
# V8 strings read out of one IndexedDB value before the scan stops.
MAX_WEB_STORAGE_V8_STRINGS = 200
# IndexedDB stores (``<origin>.indexeddb.leveldb`` directories) per profile.
MAX_WEB_STORAGE_INDEXEDDB_STORES = 500
# Local Storage key signatures a string-scan fallback may recover from one file.
MAX_WEB_STORAGE_SCAN_HITS = 5_000

LEVELDB_SUFFIXES = (".ldb", ".sst", ".log")
INDEXEDDB_DIR_SUFFIX = ".indexeddb.leveldb"
# ``scheme_host_port`` (port 0 = the scheme's default port). A scheme has no
# ``_``, a host has none either, so the three parts are unambiguous.
ORIGIN_IDENTIFIER_RE = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.\-]{0,31})_(?P<host>[^_]*)_(?P<port>\d{1,5})$")
ORIGIN_RE = re.compile(r"^[a-z][a-z0-9+.\-]{0,31}://[^\s\x00-\x1f\x7f]{0,2048}$")
# WHY: format: Chromium writes the GUID of a namespace with ``_`` (``namespace-dabc53e1_8291_4de5_824f_dab8aa69c846-``).
SESSION_NAMESPACE_RE = re.compile(rb"^namespace-(?P<namespace>[0-9A-Fa-f_\-]{36})-(?P<origin>.+)$", re.DOTALL)
SESSION_MAP_RE = re.compile(rb"^map-(?P<map_id>\d{1,19})-(?P<key>.*)$", re.DOTALL)
MARKED_ASCII = re.compile(rb"\x01[\x20-\x7e]+")
LOCAL_STORAGE_META_PREFIX = b"META:"
LOCAL_STORAGE_VERSION_KEY = b"VERSION"
# String-scan signature: ``_`` + a scheme + ``://``. Only an ASCII scheme is
# accepted so random bytes cannot produce a hit.
LOCAL_STORAGE_SCAN_RE = re.compile(rb"_[a-z][a-z0-9+.\-]{0,31}://")
# V8 string tags (v8/src/objects/value-serializer.cc): one-byte, two-byte, UTF-8.
V8_STRING_TAGS = frozenset({0x22, 0x63, 0x53})


class WebStorageBudget:
    """Entry-candidate cap shared by every web-storage directory of one provider run."""

    __slots__ = ("cap", "capped", "used")

    def __init__(self, cap: int = MAX_WEB_STORAGE_ENTRIES) -> None:
        self.cap = cap
        self.used = 0
        self.capped = False

    def take(self) -> bool:
        if self.used >= self.cap:
            self.capped = True
            return False
        self.used += 1
        return True


class WebStorageResult:
    """Entry candidates, per-origin summaries and errors of one store directory."""

    __slots__ = (
        "directory",
        "entries",
        "error_count",
        "error_samples",
        "file_mtimes",
        "files_read",
        "files_truncated",
        "notes",
        "origins",
        "store_kind",
    )

    def __init__(self, directory: Path, store_kind: str) -> None:
        self.directory = directory
        self.store_kind = store_kind
        self.entries: list[dict[str, object]] = []
        self.origins: list[dict[str, object]] = []
        self.error_count = 0
        self.error_samples: list[dict[str, object]] = []
        self.notes: list[str] = []
        self.file_mtimes: dict[str, FileTime] = {}
        self.files_read = 0
        self.files_truncated = False

    def error(self, *, source_path: Path | str, reason: str, detail: str = "") -> None:
        self.error_count += 1
        if len(self.error_samples) < MAX_WEB_STORAGE_ERROR_SAMPLES:
            self.error_samples.append({"source_path": str(source_path), "reason": reason, "detail": detail[:300]})

    def note(self, note: str) -> None:
        if note not in self.notes:
            self.notes.append(note)


def web_storage_directories(profile_dir: Path, *, guard: RootLinkGuard | None = None) -> list[tuple[str, Path]]:
    """``(store_kind, directory)`` of one Chromium profile, in a stable order."""

    guard = guard or RootLinkGuard(profile_dir)
    found: list[tuple[str, Path]] = []
    local_storage = profile_dir / "Local Storage" / "leveldb"
    if guard.allows(local_storage) and local_storage.is_dir():
        found.append((LOCAL_STORAGE, local_storage))
    session_storage = profile_dir / "Session Storage"
    if guard.allows(session_storage) and session_storage.is_dir():
        found.append((SESSION_STORAGE, session_storage))
    indexeddb_root = profile_dir / "IndexedDB"
    if guard.allows(indexeddb_root) and indexeddb_root.is_dir():
        stores = 0
        try:
            children = sorted(indexeddb_root.iterdir(), key=lambda item: item.name.lower())
        except OSError:
            children = []
        for child in children:
            if not child.name.lower().endswith(INDEXEDDB_DIR_SUFFIX) or not guard.allows(child) or not child.is_dir():
                continue
            if stores >= MAX_WEB_STORAGE_INDEXEDDB_STORES:
                break
            stores += 1
            found.append((INDEXEDDB, child))
    return found


def origin_from_identifier(identifier: str) -> str:
    """``https_mail.google.com_0`` → ``https://mail.google.com`` (empty when it is not one)."""

    match = ORIGIN_IDENTIFIER_RE.match(identifier)
    if not match:
        return ""
    scheme, host, port = match["scheme"], match["host"], match["port"]
    if port == "0":
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def origin_from_indexeddb_directory(name: str) -> str:
    """Origin of an ``<identifier>.indexeddb.leveldb`` directory name."""

    if not name.lower().endswith(INDEXEDDB_DIR_SUFFIX):
        return ""
    return origin_from_identifier(name[: -len(INDEXEDDB_DIR_SUFFIX)])


def parse_local_storage_key(user_key: bytes) -> tuple[str, bytes] | None:
    """``_<origin>\\x00<encoded key>`` → ``(origin, encoded key)``; ``None`` when it is not one."""

    if not user_key.startswith(b"_"):
        return None
    origin_bytes, separator, key_bytes = user_key[1:].partition(b"\x00")
    if not separator:
        return None
    try:
        origin = origin_bytes.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not ORIGIN_RE.match(origin):
        return None
    return origin, key_bytes


def _text_of(store_kind: str, raw: bytes, *, key: bool = False) -> tuple[str, str, bool]:
    """``(text, encoding, strings left out)`` of one stored key/value blob."""

    if not raw:
        return "", "empty", False
    if store_kind == SESSION_STORAGE:
        encoding = "utf-8" if key else "utf-16le"
        try:
            return raw.decode(encoding), encoding, False
        except UnicodeDecodeError:
            return "", f"invalid-{encoding}", False
    if store_kind == INDEXEDDB:
        wrapped = indexeddb_wrapped_text(raw)
        if wrapped is not None:
            return wrapped
        if raw[:1] == b"\xff":
            strings, cut = v8_strings(raw)
            return " ".join(strings), "v8-string-scan", cut
        try:
            return raw.decode("utf-8"), "utf-8", False
        except UnicodeDecodeError:
            strings, cut = v8_strings(raw)
            return (" ".join(strings), "v8-string-scan", cut) if strings else ("", "binary", False)
    marker = raw[:1]
    if marker == b"\x00" and len(raw) > 1 and not (len(raw) - 1) % 2:
        return localstorage_text(raw), "utf-16le", False
    if marker == b"\x01":
        return localstorage_text(raw), "latin-1", False
    return localstorage_text(raw), "unmarked-latin-1", False


def indexeddb_wrapped_text(raw: bytes) -> tuple[str, str, bool] | None:
    """:func:`_text_of` of a value Chromium compressed or moved to a blob file; ``None`` for a plain value.

    Behind the record version such a value starts ``FF 11 02`` + Snappy data or ``FF 11 01`` + blob size and index
    (Chromium ``third_party/blink/renderer/modules/indexeddb/idb_value_wrapping.cc``).
    """
    try:
        _version, position = read_varint(raw, 0)
    except LevelDBError:
        return None
    marker = raw[position : position + 3]
    if marker == b"\xff\x11\x01":
        return "", "external-blob-reference", False
    if marker != b"\xff\x11\x02":
        return None
    try:
        payload = snappy_decompress(raw[position + 3 :])
    except LevelDBError:
        return "", "snappy-undecodable", False
    strings, cut = v8_strings(raw[:position] + payload)
    return " ".join(strings), "snappy+v8-string-scan", cut


def v8_payload_start(blob: bytes) -> int:
    """Offset of the V8 data behind the record version and the Blink envelope of an IndexedDB value; 0 without them."""

    try:
        _version, position = read_varint(blob, 0)
        if blob[position : position + 1] != b"\xff":
            return 0
        _version, position = read_varint(blob, position + 1)
        if blob[position : position + 1] == b"\xfe":
            position += 13
        if blob[position : position + 1] == b"\xff":
            _version, position = read_varint(blob, position + 1)
    except LevelDBError:
        return 0
    return position


def v8_strings(blob: bytes, *, limit: int = MAX_WEB_STORAGE_V8_STRINGS) -> tuple[list[str], bool]:
    """First ``limit`` V8-serialized strings in ``blob`` (no object structure is rebuilt), and whether more follow."""

    found: list[str] = []
    position = v8_payload_start(blob)
    size = len(blob)
    while position < size:
        if blob[position] in V8_STRING_TAGS:
            value, after = decode_v8_value(blob, position)
            if isinstance(value, str) and after > position:
                if value:
                    if len(found) >= limit:
                        return found, True
                    found.append(value)
                position = after
                continue
        position += 1
    return found, False


def _value_fields(store_kind: str, raw: bytes | None) -> dict[str, object]:
    if raw is None:
        return {
            "value_text": "",
            "value_encoding": "",
            "value_length": 0,
            "value_bytes": 0,
            "value_sha256": "",
            "value_text_truncated": False,
            "value_present": False,
        }
    text, encoding, cut = _text_of(store_kind, raw)
    return {
        "value_text": text[:MAX_WEB_STORAGE_VALUE_CHARS],
        "value_encoding": encoding,
        "value_length": len(text),
        "value_bytes": len(raw),
        "value_sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "value_text_truncated": cut or len(text) > MAX_WEB_STORAGE_VALUE_CHARS,
        "value_present": True,
    }


def _key_fields(store_kind: str, key_bytes: bytes, *, binary: bool) -> dict[str, object]:
    text, encoding, _cut = ("", "binary", False) if binary else _text_of(store_kind, key_bytes, key=True)
    if binary or encoding.startswith("invalid-"):
        return {
            "storage_key": "",
            "storage_key_encoding": encoding,
            "storage_key_hex": key_bytes[: MAX_WEB_STORAGE_HEX_CHARS // 2].hex(),
            "storage_key_bytes": len(key_bytes),
            "storage_key_truncated": len(key_bytes) > MAX_WEB_STORAGE_HEX_CHARS // 2,
        }
    return {
        "storage_key": text[:MAX_WEB_STORAGE_KEY_CHARS],
        "storage_key_encoding": encoding,
        "storage_key_hex": "",
        "storage_key_bytes": len(key_bytes),
        "storage_key_truncated": len(text) > MAX_WEB_STORAGE_KEY_CHARS,
    }


def _entry(
    *,
    store_kind: str,
    origin: str,
    origin_source: str,
    key_bytes: bytes,
    binary_key: bool,
    value: bytes | None,
    source_path: Path,
    source_format: str,
    recovery_method: str,
    record: LevelDBRecord | None = None,
    source_offset: int = 0,
) -> dict[str, object]:
    entry: dict[str, object] = {
        "store_kind": store_kind,
        "origin": origin,
        "origin_source": origin_source,
        "source_file": str(source_path),
        "source_file_name": source_path.name,
        "source_format": source_format,
        "recovery_method": recovery_method,
        "source_offset": record.file_offset if record is not None else source_offset,
        "entry_offset": record.entry_offset if record is not None else None,
        "leveldb_sequence": record.sequence if record is not None else None,
        "leveldb_checksum_ok": record.checksum_ok if record is not None else None,
        "deleted": bool(record.deleted) if record is not None else False,
    }
    entry.update(_key_fields(store_kind, key_bytes, binary=binary_key))
    # Only a pair of printable, marked ASCII strings with an invalid UTF-16
    # length gets this alternate reading. Keep the independent UTF-8 key too.
    marked_pair = (
        store_kind == SESSION_STORAGE
        and value is not None
        and len(value) % 2 == 1
        and MARKED_ASCII.fullmatch(key_bytes)
        and MARKED_ASCII.fullmatch(value)
    )
    entry.update(_value_fields(LOCAL_STORAGE if marked_pair else store_kind, value))
    if marked_pair:
        preview_bytes = MAX_WEB_STORAGE_HEX_CHARS // 2
        entry["storage_key_utf8"] = entry["storage_key"]
        entry["storage_key"] = key_bytes[1 : 1 + MAX_WEB_STORAGE_KEY_CHARS].decode("ascii")
        entry["storage_key_hex"] = key_bytes[:preview_bytes].hex()
        entry["storage_key_hex_truncated"] = len(key_bytes) > preview_bytes
        entry["source_value_hex"] = value[:preview_bytes].hex()
        entry["source_value_hex_truncated"] = len(value) > preview_bytes
        entry["storage_key_encoding"] = entry["value_encoding"] = "marked-latin-1-candidate"
    return entry


def _store_files(directory: Path, result: WebStorageResult, guard: RootLinkGuard) -> list[Path]:
    if not guard.allows(directory):
        return []
    try:
        files = sorted(
            (
                item for item in directory.iterdir()
                if item.suffix.lower() in LEVELDB_SUFFIXES and guard.allows(item) and item.is_file()
            ),
            key=lambda item: item.name.lower(),
        )
    except OSError as exc:
        result.error(source_path=directory, reason="store-directory-unreadable", detail=str(exc))
        return []
    if len(files) > MAX_WEB_STORAGE_FILES_PER_STORE:
        result.files_truncated = True
        result.note("store-file-cap-reached")
        files = files[:MAX_WEB_STORAGE_FILES_PER_STORE]
    return files


def _read_file(path: Path, result: WebStorageResult, guard: RootLinkGuard) -> bytes | None:
    if not guard.allows(path):
        return None
    try:
        info = path.stat()
        size = info.st_size
        result.file_mtimes[str(path)] = file_modified(path, info)
    except OSError as exc:
        result.error(source_path=path, reason="file-stat-failed", detail=str(exc))
        return None
    if size > MAX_WEB_STORAGE_FILE_BYTES:
        result.error(source_path=path, reason="file-over-byte-cap", detail=f"{size} bytes")
        result.note("file-byte-cap-reached")
        return None
    try:
        return path.read_bytes()
    except OSError as exc:
        result.error(source_path=path, reason="file-unreadable", detail=str(exc))
        return None


def _iter_records(data: bytes, path: Path, stats: ReadStats) -> Iterator[LevelDBRecord]:
    if path.suffix.lower() == ".log":
        return iter_log_records(data, stats)
    return iter_table_records(
        data, stats, max_decompressed=min(MAX_TABLE_DECOMPRESSED, MAX_WEB_STORAGE_STORE_DECOMPRESSED)
    )


def decode_web_storage_directory(
    directory: Path, store_kind: str, budget: WebStorageBudget, *, guard: RootLinkGuard | None = None
) -> WebStorageResult:
    """Entry candidates and per-origin summaries of one Local Storage / Session Storage / IndexedDB store."""

    guard = guard or RootLinkGuard(directory)
    result = WebStorageResult(directory, store_kind)
    directory_origin = origin_from_indexeddb_directory(directory.name) if store_kind == INDEXEDDB else ""
    if store_kind == INDEXEDDB and not directory_origin:
        result.note("indexeddb-directory-origin-unparsed")
    # Session Storage resolves ``map-<id>-<key>`` rows through the namespace index,
    # which may be written after the map rows: origins are attached after the pass.
    map_origins: dict[str, str] = {}
    pending: list[tuple[str, dict[str, object]]] = []
    for path in _store_files(directory, result, guard):
        if budget.capped:
            break  # the run's entry budget is spent: no point reading the rest of the store
        data = _read_file(path, result, guard)
        if data is None:
            continue
        result.files_read += 1
        source_format = "leveldb-log" if path.suffix.lower() == ".log" else "leveldb-table"
        stats = ReadStats()
        try:
            for record in _iter_records(data, path, stats):
                if not _consume(
                    record,
                    store_kind=store_kind,
                    directory_origin=directory_origin,
                    path=path,
                    source_format=source_format,
                    result=result,
                    budget=budget,
                    map_origins=map_origins,
                    pending=pending,
                ):
                    break
        except LevelDBError as exc:
            # The framing is unreadable: fall back to the Local Storage key
            # signature in the raw bytes and say so on every row it produces.
            result.error(source_path=path, reason=f"{source_format}-unreadable", detail=str(exc))
            if store_kind == LOCAL_STORAGE:
                _scan_local_storage(data, path, source_format, result, budget)
        except Exception as exc:  # one hostile file must not end the store
            result.error(source_path=path, reason=f"{source_format}-failed", detail=f"{type(exc).__name__}: {exc}")
        if stats.corrupt_blocks or stats.corrupt_fragments:
            result.error(
                source_path=path,
                reason="leveldb-damaged-blocks",
                detail=f"corrupt_blocks={stats.corrupt_blocks} corrupt_fragments={stats.corrupt_fragments}",
            )
        if stats.truncated or stats.budget_exhausted:
            result.note("leveldb-read-truncated")
    for map_id, entry in pending:
        origin = map_origins.get(map_id, "")
        if origin:
            entry["origin"] = origin
            entry["origin_source"] = "session-storage-namespace"
        result.entries.append(entry)
    if budget.capped:
        result.note("entry-cap-reached")
    result.origins = _origin_summaries(result)
    return result


def _consume(
    record: LevelDBRecord,
    *,
    store_kind: str,
    directory_origin: str,
    path: Path,
    source_format: str,
    result: WebStorageResult,
    budget: WebStorageBudget,
    map_origins: dict[str, str],
    pending: list[tuple[str, dict[str, object]]],
) -> bool:
    """Turn one LevelDB record into an entry candidate. ``False`` stops the file (budget spent)."""

    user_key = record.user_key
    if record.checksum_ok is False:
        # The reader hands back records of a batch whose CRC32C did not match;
        # their bytes are not evidence of a key/value pair.
        result.note("checksum-mismatch-records-skipped")
        return True
    if not user_key:
        return True
    common = {
        "store_kind": store_kind,
        "value": record.value,
        "source_path": path,
        "source_format": source_format,
        "recovery_method": "leveldb-record",
        "record": record,
    }
    if store_kind == SESSION_STORAGE:
        namespace = SESSION_NAMESPACE_RE.match(user_key)
        if namespace is not None:
            try:
                origin = namespace["origin"].decode("ascii")
            except UnicodeDecodeError:
                return True
            if ORIGIN_RE.match(origin) and record.value is not None:
                map_id = record.value.decode("ascii", errors="replace").strip()
                if map_id.isdigit():
                    map_origins[map_id] = origin
            return True
        mapped = SESSION_MAP_RE.match(user_key)
        if mapped is None:
            return True
        # WHY: format: in the older schema ``map-<id>-`` holds the decimal reference count of the map, not a stored pair.
        if not mapped["key"] and record.value is not None and record.value.isdigit():
            return True
        if not budget.take():
            return False
        map_id = mapped["map_id"].decode("ascii")
        entry = _entry(
            origin="",
            origin_source="unresolved-namespace",
            key_bytes=mapped["key"],
            binary_key=False,
            **common,
        )
        entry["session_storage_map_id"] = map_id
        pending.append((map_id, entry))
        return True
    if store_kind == LOCAL_STORAGE:
        if user_key == LOCAL_STORAGE_VERSION_KEY or user_key.startswith(LOCAL_STORAGE_META_PREFIX):
            return True
        parsed = parse_local_storage_key(user_key)
        if parsed is None:
            return True
        origin, key_bytes = parsed
        if not budget.take():
            return False
        result.entries.append(
            _entry(
                origin=origin,
                origin_source="leveldb-key-prefix",
                key_bytes=key_bytes,
                binary_key=False,
                **common,
            )
        )
        return True
    if not budget.take():
        return False
    result.entries.append(
        _entry(
            origin=directory_origin,
            origin_source="directory-name" if directory_origin else "unparsed",
            key_bytes=user_key,
            binary_key=True,
            **common,
        )
    )
    return True


def _scan_local_storage(
    data: bytes, path: Path, source_format: str, result: WebStorageResult, budget: WebStorageBudget
) -> None:
    """Local Storage key signatures in a file whose LevelDB framing could not be read.

    Only the key side is recovered (origin + key name): without the framing the
    value bytes cannot be delimited, so the rows say so instead of guessing.
    """

    hits = 0
    for match in LOCAL_STORAGE_SCAN_RE.finditer(data):
        if hits >= MAX_WEB_STORAGE_SCAN_HITS:
            result.note("string-scan-hit-cap-reached")
            break
        start = match.start()
        terminator = data.find(b"\x00", match.end())
        if terminator < 0 or terminator - start > 2048:
            continue
        parsed = parse_local_storage_key(data[start : terminator + 1])
        if parsed is None:
            continue
        origin, _empty = parsed
        # The key runs to the next NUL-terminated structure; keep a bounded,
        # printable run only (a scan can never prove where the key ends).
        tail = data[terminator + 1 : terminator + 1 + MAX_WEB_STORAGE_KEY_CHARS]
        key_bytes = _printable_prefix(tail)
        if not key_bytes:
            continue
        if not budget.take():
            result.note("entry-cap-reached")
            return
        hits += 1
        entry = _entry(
            store_kind=LOCAL_STORAGE,
            origin=origin,
            origin_source="string-scan-key-prefix",
            key_bytes=key_bytes,
            binary_key=False,
            value=None,
            source_path=path,
            source_format=source_format,
            recovery_method="string-scan",
            source_offset=start,
        )
        entry["value_status"] = "not-recovered-string-scan"
        result.entries.append(entry)
    if hits:
        result.note("string-scan-fallback-used")


def _printable_prefix(tail: bytes) -> bytes:
    """Format marker plus the printable run of a scanned Local Storage key.

    A scan cannot prove where a key ends, so only the two documented string
    encodings are followed (``0x01`` + Latin-1, ``0x00`` + UTF-16LE) and only
    while the bytes stay printable. Anything else yields nothing rather than a
    made-up key.
    """

    marker = tail[:1]
    if marker == b"\x01":
        end = 1
        while end < len(tail) and (0x20 <= tail[end] < 0x7F or tail[end] >= 0x80):
            end += 1
        return tail[:end] if end >= 3 else b""
    if marker == b"\x00":
        end = 1
        while end + 1 < len(tail) and 0x20 <= tail[end] < 0x7F and not tail[end + 1]:
            end += 2
        return tail[:end] if end >= 5 else b""
    return b""


def _origin_summaries(result: WebStorageResult) -> list[dict[str, object]]:
    summaries: dict[str, dict[str, object]] = {}
    truncated = False
    for entry in result.entries:
        origin = str(entry.get("origin") or "")
        key = origin or "(unparsed)"
        summary = summaries.get(key)
        if summary is None:
            if len(summaries) >= MAX_WEB_STORAGE_ORIGINS:
                truncated = True
                continue
            summary = {
                "store_kind": result.store_kind,
                "origin": origin,
                "origin_source": str(entry.get("origin_source") or ""),
                "store_path": str(result.directory),
                "entry_count": 0,
                "deleted_count": 0,
                "value_bytes_total": 0,
                "string_scan_entry_count": 0,
                "key_samples": [],
                "key_samples_truncated": False,
            }
            summaries[key] = summary
        summary["entry_count"] = int(summary["entry_count"]) + 1
        if entry.get("deleted"):
            summary["deleted_count"] = int(summary["deleted_count"]) + 1
        if entry.get("recovery_method") == "string-scan":
            summary["string_scan_entry_count"] = int(summary["string_scan_entry_count"]) + 1
        summary["value_bytes_total"] = int(summary["value_bytes_total"]) + int(entry.get("value_bytes") or 0)
        samples = summary["key_samples"]
        assert isinstance(samples, list)
        name = str(entry.get("storage_key") or entry.get("storage_key_hex") or "")
        if name and name not in samples:
            if len(samples) < MAX_WEB_STORAGE_ORIGIN_KEY_SAMPLES:
                samples.append(name)
            else:
                summary["key_samples_truncated"] = True
    if truncated:
        result.note("origin-cap-reached")
    for summary in summaries.values():
        summary["origin_cap_reached"] = truncated
    return [summaries[key] for key in sorted(summaries)]
