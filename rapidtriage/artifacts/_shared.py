"""Small byte, row and hash helpers several collectors used to copy verbatim.

Each function keeps the exact behavior of the copies it replaced
(``tests/test_shared_helper_golden.py`` pins the older ones).
"""

from __future__ import annotations

import bz2
import csv
import datetime as dt
import errno
import gzip
import hashlib
import io
import json
import lzma
import mmap
import re
import shutil
import sqlite3
import tempfile
import zlib
from collections import Counter, deque
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO
from xml.parsers.expat import ExpatError

from ..core import collection_index
from ..core.collector_errors import REASON_LOCKED, held_by_another_program
from ..core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ..core.models import ArtifactRecord
from ..core.stream_digest import BUFFER_BYTES, update_digests

SNAPSHOT_HASH_ALGORITHMS = ("md5", "sha1", "sha256")
SNAPSHOT_MEMORY_LIMIT = 16 * 1024 * 1024
# WHY: with no temporary directory outside the evidence root, larger evidence bytes stay in memory up to this cap.
SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT = 64 * 1024 * 1024
# WHY: the JSON format limits neither nesting nor number length; Python answers the first with RecursionError and a
# number over 4,300 digits with a plain ValueError, and one such file must not end the read of the other evidence.
JSON_READ_ERRORS = (ValueError, RecursionError)
# WHY: plistlib raises all of these for a damaged property list (ExpatError for cut XML, AttributeError for a bad
# <date>, LookupError for an unknown encoding), and one damaged evidence file must not end the collection.
PLIST_READ_ERRORS = (OSError, ValueError, LookupError, AttributeError, RecursionError, ExpatError)
FILETIME_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
# WHY: cells beyond the header row are evidence too; csv's own key for them (None) breaks sorted JSON output.
CSV_EXTRA_FIELDS_KEY = "csv_extra_fields"


def file_hashes(path: Path) -> dict[str, str]:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            update_digests(handle, digest)
    except OSError:
        return {}
    return {"sha256": digest.hexdigest()}


class SnapshotScratchError(OSError):
    """The evidence was readable but its private copy could not be made (no scratch space or a failed write)."""


def _scratch_error(exc: OSError) -> SnapshotScratchError:
    return SnapshotScratchError(exc.errno, exc.strerror or str(exc))


class TailBuffer:
    """The last ``limit`` bytes of a stream, with the number of line ends in the bytes left out before them."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.size = 0
        self.dropped_newlines = 0
        self._chunks: deque[bytes] = deque()
        self._kept = 0

    def add(self, chunk: bytes) -> None:
        self._chunks.append(chunk)
        self._kept += len(chunk)
        self.size += len(chunk)
        while self._kept - len(self._chunks[0]) >= self.limit:
            first = self._chunks.popleft()
            self._kept -= len(first)
            self.dropped_newlines += first.count(b"\n")

    def value(self) -> bytes:
        data = b"".join(self._chunks)
        if (extra := len(data) - self.limit) > 0:
            self.dropped_newlines += data.count(b"\n", 0, extra)
            data = data[extra:]
        self._chunks, self._kept = deque([data]), len(data)
        return data


class HashedSnapshot:
    """Digests and parser input taken from one read of an evidence file.

    A collector that hashes a path and then opens it again to parse can pair rows
    decoded from one file version with the digest of another. Every byte offered
    here was hashed in the same read; inputs above ``memory_limit`` go to a private
    temporary copy outside the evidence root instead of RAM.
    """

    def __init__(self, source: Path, *, retain: int | None, memory_limit: int | None, tail: bool = False) -> None:
        self.source = source
        self.hashes: dict[str, str] = {}
        self.size = 0
        self._retain = retain
        # WHY: ``tail`` keeps the last ``retain`` bytes in memory instead of the first; ``dropped_newlines`` counts the line
        # ends of what was left out, so a line keeps its number in the file.
        self._tail = TailBuffer(retain) if tail and retain is not None else None
        self.dropped_newlines = 0
        self._memory_limit = memory_limit
        self._data: bytes | None = None
        self._copy_dir: Path | None = None
        self._copy: Path | None = None
        self._scratch_dir: Path | None = None
        self._scratch_checked = False

    def capture(self, stream: BinaryIO, algorithms: tuple[str, ...]) -> None:
        hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in algorithms}
        kept = 0
        memory: io.BytesIO | None = io.BytesIO()
        spill: BinaryIO | None = None
        try:
            for chunk in iter(lambda: stream.read(BUFFER_BYTES), b""):
                for hasher in hashers.values():
                    hasher.update(chunk)
                self.size += len(chunk)
                if self._tail is not None:
                    self._tail.add(chunk)
                    continue
                keep = chunk if self._retain is None else chunk[: max(0, self._retain - kept)]
                if not keep:
                    continue
                kept += len(keep)
                if memory is not None and self._memory_limit is not None and kept > self._memory_limit:
                    # WHY: memory_limit=0 asks for a file copy only; it never holds evidence bytes in RAM.
                    if self._memory_limit > 0 and kept <= SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT and self._scratch() is None:
                        memory.write(keep)
                        continue
                    spill = self._write_copy(memory.getbuffer())
                    memory = None
                if spill is not None:
                    try:
                        spill.write(keep)
                    except OSError as exc:
                        raise _scratch_error(exc) from exc
                else:
                    memory.write(keep)
        finally:
            if spill is not None:
                spill.close()
        if self._tail is not None:
            self._data = self._tail.value()
            self.dropped_newlines = self._tail.dropped_newlines
            self._tail = None
        elif memory is not None:
            # WHY: getvalue() hands over the buffer itself, so read()/open() never hold a second copy of the bytes.
            self._data = memory.getvalue()
        self.hashes = {name: hasher.hexdigest() for name, hasher in hashers.items()}

    def _scratch(self) -> Path | None:
        if self._scratch_checked:
            return self._scratch_dir
        self._scratch_dir = collection_index.snapshot_scratch_directory(self.source)
        self._scratch_checked = True
        return self._scratch_dir

    def _copy_path(self) -> Path:
        scratch = self._scratch()
        if scratch is None:
            raise SnapshotScratchError(errno.ENOSPC, "No temporary directory outside the evidence root for this snapshot")
        try:
            self._copy_dir = Path(tempfile.mkdtemp(prefix="rapidtriage-snapshot-", dir=scratch))
        except OSError as exc:
            raise _scratch_error(exc) from exc
        # WHY: Parsers that dispatch on the evidence file name or suffix must see the source name.
        self._copy = self._copy_dir / self.source.name
        return self._copy

    def _write_copy(self, data: memoryview | bytes) -> BinaryIO:
        """Open the private copy holding ``data``; any failure here is about scratch space, not the evidence."""
        path = self._copy_path()
        handle: BinaryIO | None = None
        try:
            handle = path.open("wb")
            handle.write(data)
        except OSError as exc:
            if handle is not None:
                handle.close()
            raise _scratch_error(exc) from exc
        return handle

    def read(self) -> bytes:
        if self._data is not None:
            return self._data
        return self._copy.read_bytes()

    def open(self) -> BinaryIO:
        if self._data is not None:
            # WHY: BytesIO shares an initial bytes object, so the stream reads the snapshot bytes without a copy.
            return io.BytesIO(self._data)
        return self._copy.open("rb")

    def local_path(self) -> Path:
        """A private file holding the snapshot bytes, for parsers that only accept a path."""
        if self._data is not None:
            self._write_copy(self._data).close()
            self._data = None
        return self._copy

    def close(self) -> None:
        self._data = None
        if self._copy_dir is not None:
            shutil.rmtree(self._copy_dir, ignore_errors=True)
            self._copy_dir = None

    def __enter__(self) -> HashedSnapshot:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


@contextmanager
def hashed_snapshot(
    path: Path,
    *,
    algorithms: tuple[str, ...] = SNAPSHOT_HASH_ALGORITHMS,
    retain: int | None = None,
    memory_limit: int | None = SNAPSHOT_MEMORY_LIMIT,
) -> Iterator[HashedSnapshot]:
    """Hash every byte of ``path`` while keeping its first ``retain`` bytes (all when None) to parse."""
    snapshot = HashedSnapshot(path, retain=retain, memory_limit=memory_limit)
    try:
        with collection_index.open_content(path) as stream:
            snapshot.capture(stream, algorithms)
        yield snapshot
    finally:
        snapshot.close()


def read_hashed_source(
    path: Path, *, algorithms: tuple[str, ...] = SNAPSHOT_HASH_ALGORITHMS, retain: int | None = None
) -> tuple[bytes, dict[str, str]]:
    """In-memory form of :func:`hashed_snapshot` for inputs a parser already reads whole."""
    with hashed_snapshot(path, algorithms=algorithms, retain=retain, memory_limit=None) as snapshot:
        return snapshot.read(), snapshot.hashes


def hashed_source_or_refusal(
    provider: str,
    path: Path,
    *,
    algorithms: tuple[str, ...] = SNAPSHOT_HASH_ALGORITHMS,
    retain: int | None = None,
    memory_limit: int | None = None,
    tail: bool = False,
) -> HashedSnapshot | ArtifactRecord:
    """One read of ``path`` as a :class:`HashedSnapshot`, or the refusal row to emit in its place.

    A file that changes yields :func:`changed_source_record`; any other read failure yields
    :func:`unreadable_source_record`, so one bad file never ends the provider's walk. With the
    default ``memory_limit=None`` the bytes stay in RAM; pass a limit for inputs that can be large and
    close the snapshot (use it as a context manager) to remove its spill copy. ``tail`` keeps the last ``retain`` bytes.
    """
    snapshot = HashedSnapshot(path, retain=retain, memory_limit=memory_limit, tail=tail)
    try:
        with collection_index.open_content(path) as stream:
            snapshot.capture(stream, algorithms)
    except collection_index.ChangedDuringCollectionError:
        snapshot.close()
        return changed_source_record(provider, path)
    except OSError as exc:
        snapshot.close()
        return unreadable_source_record(provider, path, exc)
    return snapshot


def changed_source_record(provider: str, path: Path) -> ArtifactRecord:
    """Refusal row for a file replaced or rewritten while a collector read it (no rows, no digest)."""
    name = str(path.absolute())
    return ArtifactRecord(
        provider=provider,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            "parser_error": True,
            "reason": "changed during collection",
            "errno": errno.EIO,
            "collection_status": "unreadable-partial",
        },
    )


def open_refusal(path: Path) -> OSError | None:
    """Why ``path`` cannot be opened for reading, or ``None`` when it can."""
    try:
        with path.open("rb"):
            return None
    except OSError as exc:
        return exc


def unreadable_source_record(provider: str, path: Path, exc: OSError) -> ArtifactRecord:
    """Refusal row for a file a collector could not read or copy (permission, I/O error, no scratch space)."""
    name = str(path.absolute())
    details: dict[str, object] = {
        "source_path": name,
        "parser_error": True,
        "reason": "no-scratch-space" if isinstance(exc, SnapshotScratchError) else "unreadable",
        "errno": exc.errno,
        "error": exc.strerror or type(exc).__name__,
        "collection_status": "unreadable-partial",
    }
    if getattr(exc, "winerror", None) is not None:
        details["winerror"] = exc.winerror
    if held_by_another_program(path, exc):
        details["reason_code"] = REASON_LOCKED
    return ArtifactRecord(
        provider=provider, artifact_type="collection-error", path=name, supported=True, details=details
    )


def unpacked_prefix(stream: gzip.GzipFile | bz2.BZ2File | lzma.LZMAFile, limit: int) -> tuple[bytes, str]:
    """Up to ``limit`` bytes of a compressed file and why the rest could not be read (a damaged end keeps its start)."""
    data = bytearray()
    try:
        # WHY: read1() hands over what is unpacked before it raises, so a damaged end costs no evidence before it.
        while len(data) < limit and (chunk := stream.read1(min(65536, limit - len(data)))):
            data += chunk
    except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
        return bytes(data), f"{type(exc).__name__}: {exc}"
    return bytes(data), ""


def read_prefix(path: Path, limit: int) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def read_u16(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 2], "little", signed=False)


def read_u32(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 4], "little", signed=False)


def read_u64(blob: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(blob):
        return 0
    return int.from_bytes(blob[offset : offset + 8], "little", signed=False)


def find_bytes(blob: bytes | mmap.mmap, needle: bytes, start: int = 0, end: int | None = None) -> int:
    """``blob.find(needle, start, end)`` for ``start >= 0``, safe on a memory map that ends on a page boundary."""
    # WHY: ``mmap.find`` of CPython 3.11.0-3.11.4 reads the byte after the range (gh-105235); past a page-aligned
    # evidence file that byte is unmapped and the read kills the process, so the last byte is compared separately.
    size = len(blob)
    if end is None or end >= size:
        hit = blob.find(needle, start, max(size - 1, 0))
        last = size - len(needle)
        return last if hit < 0 and last >= start and blob[last:] == needle else hit
    return blob.find(needle, start, end)


def decode_utf16le_string(blob: bytes) -> str:
    try:
        return blob.decode("utf-16le", errors="ignore").strip("\x00\r\n\t ")
    except UnicodeError:
        return ""


def counter_items(counter: Counter[str], limit: int = 25) -> list[dict[str, object]]:
    return [{"value": value, "count": count} for value, count in counter.most_common(limit)]


def parse_hex_bytes(value: str) -> bytes:
    """Octets of a ``.reg`` hex literal, ``b""`` when one of them is not a byte."""
    items = []
    for item in value.replace("\\", "").replace("\n", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            items.append(int(item, 16))
        except ValueError:
            return b""
    return bytes(items) if all(0 <= item <= 0xFF for item in items) else b""


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it is a mapping, else an empty one."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def dict_or_empty(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def optional_text(value: object) -> str:
    if value in (None, ""):
        return ""
    return str(value)


def plist_text(value: object) -> str:
    """Text of a scalar property-list value; a container (no valid value where one text is expected) gives ``""``."""
    return "" if isinstance(value, (dict, list)) else optional_text(value)


def plist_date_text(value: dt.datetime) -> str:
    """A property-list date as ISO text."""
    # WHY: a property list stores UTC, but plistlib returns a naive date that evidence readers would take for local time.
    return value.replace(tzinfo=dt.timezone.utc).isoformat()


def open_zone_labels(details: Mapping[str, object], names: Iterable[str]) -> dict[str, str]:
    """``<name>_timezone`` = ``local-unknown`` for each ISO time in ``details`` that names no offset."""
    return {
        f"{name}_timezone": UNDECLARED_WALL_CLOCK_TIMEZONE
        for name in names
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?", str(details.get(name) or ""))
    }


def read_numbers(**cells: object) -> tuple[dict[str, int | None], dict[str, object]]:
    """``(values, note)`` of number cells: an absent value is 0, one that holds no number is None and named in ``note``.

    SQLite keeps text, bytes or infinity in any column. ``note`` is empty or goes into the row as it is."""
    values: dict[str, int | None] = {}
    for name, cell in cells.items():
        try:
            values[name] = int(cell or 0)  # type: ignore[call-overload]
        except (TypeError, ValueError, OverflowError):
            values[name] = None
    return values, unread_note(name for name, value in values.items() if value is None)


def unread_note(names: Iterable[str]) -> dict[str, object]:
    """Row fields that say which values the evidence holds but nobody could read."""
    unread = list(names)
    return {"unread_fields": unread, "unread_note_ko": f"확인 못 함(원본 값 손상): {', '.join(unread)}"} if unread else {}


def carried_numbers(row: Mapping[str, object], *names: str) -> tuple[dict[str, int | None], dict[str, object]]:
    """Numbers and note of a row made with :func:`read_numbers`, for a row derived from it."""
    unread = [name for name in names if name in (row.get("unread_fields") or ())]  # type: ignore[operator]
    # WHY: evidence: a present None says the source does not record the number; it is not a count of 0.
    absent = {name for name in names if name in unread or (name in row and row[name] is None)}
    return {name: None if name in absent else int(row.get(name) or 0) for name in names}, unread_note(unread)  # type: ignore[call-overload]


def normalize_key(value: object) -> str:
    """Lower-case letters and digits of a field name; any script's letters are kept."""
    return "".join(ch for ch in str(value).lower() if ch.isalnum())


def stable_json_sha256(value: object) -> str:
    """SHA-256 of compact, key-sorted JSON; a lone surrogate is hashed as its escape."""
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8", "backslashreplace")).hexdigest()


def stable_json_sha256_lossy(value: object) -> str:
    """:func:`stable_json_sha256` that hashes ``?`` in place of a lone surrogate."""
    return sha256_text(json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")))


def stable_text_or_json_sha256(value: Mapping[str, object] | list[object] | str) -> str:
    """SHA-256 of text as it is, or of key-sorted JSON with default spacing; lone surrogates are dropped."""
    payload = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8", errors="ignore")).hexdigest()


def bounded_review_value(value: object) -> object:
    """``value`` small enough for a review row: long text is cut, large structures become a preview with their hash."""
    if isinstance(value, str):
        return value[:1000]
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    try:
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return str(value)[:1000]
    if len(text) <= 2000:
        return value
    return {
        "truncated_json_preview": text[:2000],
        "sha256": hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest(),
    }


def filetime_to_iso(value: int) -> str:
    """FILETIME (100 ns since 1601) -> ISO-8601 UTC using integer arithmetic.

    No float/fromtimestamp: pre-1970 values and sub-second precision survive
    (100 ns remainders are truncated to microseconds, the datetime limit).
    """
    if value <= 0:
        return ""
    try:
        return (FILETIME_EPOCH + dt.timedelta(microseconds=value // 10)).isoformat()
    except OverflowError:
        return ""


def flag_names(value: int, names: Mapping[int, str]) -> list[str]:
    return [name for flag, name in names.items() if value & flag]


def first_url(value: str) -> str:
    match = re.search(r"(?i)https?://[^\s\x00\"'<>]{4,300}", value)
    return match.group(0).rstrip(".,);]") if match else ""


def regex_candidates(strings: Sequence[str], pattern: re.Pattern[str]) -> list[str]:
    """Distinct matches of ``pattern`` in first-seen order, without trailing punctuation."""
    candidates: list[str] = []
    for value in strings:
        for match in pattern.finditer(value):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in candidates:
                candidates.append(candidate)
    return candidates


def local_name(tag: str) -> str:
    """XML tag without its ``{namespace}`` prefix."""
    return tag.rsplit("}", 1)[-1]


# WHY: evidence paths name the LINE messenger "jp.naver.line" or "group.com.linecorp.line"; "timeline" and "online" are other words.
LINE_APP_NAME_RE = re.compile(r"(?<![a-z])line(?:corp)?(?![a-z])")


def portable_iso_text(text: str) -> str:
    """ISO time text in the form ``datetime.fromisoformat`` reads on every supported Python.

    Python 3.10 reads only 3 or 6 fraction digits and only ``+HH:MM`` offsets, so ``.1Z`` and ``+0900`` were
    no times there; digits past the microsecond are dropped.
    """
    text = re.sub(r"[.,](\d{1,6})\d*", lambda match: f".{match[1]:0<6}", text, count=1)
    return re.sub(r"(:\d{2}(?:\.\d{6})?[+-]\d{2})(\d{2})?$", lambda match: f"{match[1]}:{match[2] or '00'}", text)


WEBKIT_UNIX_EPOCH = 11_644_473_600_000_000
UNIX_2100_MICROSECONDS = 4_102_444_800_000_000


def normalize_timestamp(value: object) -> str:
    """Time cell of an app or cloud export as ISO text; the zone stays as written and unreadable text stays verbatim."""
    text = optional_text(value)
    if not text:
        return ""
    if len(text) in {8, 14} and text.isascii() and text.isdigit() and text.startswith(("19", "20")):
        # WHY: read as epoch seconds or microseconds, a compact calendar timestamp always becomes a day in August 1970.
        clock = f"T{text[8:10]}:{text[10:12]}:{text[12:]}" if len(text) == 14 else ""
        try:
            return dt.datetime.fromisoformat(f"{text[:4]}-{text[4:6]}-{text[6:8]}{clock}").isoformat()
        except ValueError:
            return text
    if text.isdigit():
        try:
            timestamp = int(text)
            if timestamp >= WEBKIT_UNIX_EPOCH:
                # WHY: Chromium's base::Time counts microseconds since 1601; as a Unix timestamp the value is after 2338.
                timestamp -= WEBKIT_UNIX_EPOCH
                if timestamp >= UNIX_2100_MICROSECONDS:
                    return text
                elapsed = dt.timedelta(microseconds=timestamp)
            elif timestamp > 10_000_000_000_000:
                elapsed = dt.timedelta(microseconds=timestamp)
            elif timestamp > 10_000_000_000:
                elapsed = dt.timedelta(milliseconds=timestamp)
            else:
                elapsed = dt.timedelta(seconds=timestamp)
            return (dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + elapsed).isoformat()
        except (OverflowError, ValueError):
            # WHY: a raw timestamp on another epoch (chat.db nanoseconds since 2001) must keep its
            # evidence row and the rest of the export; it stays verbatim like an unparsed date string.
            return text
    if re.fullmatch(r"\d{9,10}\.\d{1,9}", text):
        # WHY: Slack writes a message timestamp as epoch seconds with a decimal fraction.
        seconds, fraction = text.split(".")
        elapsed = dt.timedelta(seconds=int(seconds), microseconds=int(f"{fraction[:6]:0<6}"))
        return (dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + elapsed).isoformat()
    try:
        return dt.datetime.fromisoformat(portable_iso_text(text.replace("Z", "+00:00"))).isoformat()
    except ValueError:
        return text


def iter_csv_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            yield from csv.DictReader(handle, restkey=CSV_EXTRA_FIELDS_KEY)
    except (OSError, UnicodeError, csv.Error):
        return


def quote_sqlite_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def sqlite_table_names(connection: sqlite3.Connection) -> list[str]:
    rows = connection.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name"
    ).fetchall()
    return [str(row[0]) for row in rows]
