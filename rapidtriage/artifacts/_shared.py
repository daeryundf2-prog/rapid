"""Small byte-level helpers several collectors used to copy verbatim.

Each function keeps the exact behavior of the copies it replaced
(``tests/test_shared_helper_golden.py`` pins it); collectors still re-export
the names they import from here.
"""

from __future__ import annotations

import errno
import hashlib
import io
import os
import shutil
import struct
import tempfile
import urllib.parse
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO
from xml.parsers.expat import ExpatError

from ..core import collection_index
from ..core.models import ArtifactRecord

SNAPSHOT_HASH_ALGORITHMS = ("md5", "sha1", "sha256")
SNAPSHOT_MEMORY_LIMIT = 16 * 1024 * 1024
# WHY: with no temporary directory outside the evidence root, larger evidence bytes stay in memory up to this cap.
SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT = 64 * 1024 * 1024
_SNAPSHOT_CHUNK = 1024 * 1024


def file_hashes(path: Path) -> dict[str, str]:
    """SHA-256 of ``path``; a failed read returns ``hash_status``/``hash_error`` instead of a digest."""
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        return {"hash_status": "unreadable", "hash_error": f"{type(exc).__name__}: {exc.strerror or exc}"}
    return {"sha256": digest.hexdigest()}


class SnapshotScratchError(OSError):
    """The evidence was readable but its private copy could not be made (no scratch space or a failed write)."""


def _scratch_error(exc: OSError) -> SnapshotScratchError:
    return SnapshotScratchError(exc.errno, exc.strerror or str(exc))


class HashedSnapshot:
    """Digests and parser input taken from one read of an evidence file.

    A collector that hashes a path and then opens it again to parse can pair rows
    decoded from one file version with the digest of another. Every byte offered
    here was hashed in the same read; inputs above ``memory_limit`` go to a private
    temporary copy outside the evidence root instead of RAM.
    """

    def __init__(self, source: Path, *, retain: int | None, memory_limit: int | None) -> None:
        self.source = source
        self.hashes: dict[str, str] = {}
        self.size = 0
        self._retain = retain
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
            for chunk in iter(lambda: stream.read(_SNAPSHOT_CHUNK), b""):
                for hasher in hashers.values():
                    hasher.update(chunk)
                self.size += len(chunk)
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
        if memory is not None:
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
) -> HashedSnapshot | ArtifactRecord:
    """One read of ``path`` as a :class:`HashedSnapshot`, or the refusal row to emit in its place.

    A file that changes yields :func:`changed_source_record`; any other read failure yields
    :func:`unreadable_source_record`, so one bad file never ends the provider's walk. With the
    default ``memory_limit=None`` the bytes stay in RAM; pass a limit for inputs that can be large and
    close the snapshot (use it as a context manager) to remove its spill copy.
    """
    snapshot = HashedSnapshot(path, retain=retain, memory_limit=memory_limit)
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
    return ArtifactRecord(
        provider=provider, artifact_type="collection-error", path=name, supported=True, details=details
    )


def scan_limit_record(
    provider: str, path: Path, *, source_hashes: Mapping[str, str] | None = None, **fields: object
) -> ArtifactRecord:
    """Row saying that ``path`` holds more records than the collector read; ``fields`` name the limit.

    The rows read before the limit stand, so unlike :func:`unreadable_source_record` this does not mark the
    collection as partially unreadable.
    """
    name = str(path.absolute())
    return ArtifactRecord(
        provider=provider,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            "source_hashes": dict(source_hashes or {}),
            "reason": "scan-limit-reached",
            "collection_status": "scan-limit-partial",
            **fields,
        },
    )


def unparsed_source_record(
    provider: str, path: Path, *, error: str, source_hashes: Mapping[str, str] | None = None, **fields: object
) -> ArtifactRecord:
    """Row for a readable file whose content could not be parsed, so its missing rows are not read as "none"."""
    name = str(path.absolute())
    return ArtifactRecord(
        provider=provider,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            "source_hashes": dict(source_hashes or {}),
            "parser_error": True,
            "reason": "unparsed",
            "error": error[:500],
            "collection_status": "unparsed-source",
            **fields,
        },
    )


def file_signature(path: Path) -> tuple[int, ...] | None:
    """Identity, size and times of a file; two equal signatures around a read mean the same file version."""
    try:
        # WHY: an evidence path answers stat() from the collection run's cache, which never shows a changed file.
        info = os.stat(path)
    except OSError:
        try:
            info = path.stat()
        except OSError:
            return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


# WHY: Python's zipfile reports a damaged or encrypted entry of an evidence ZIP through all of these.
ZIP_READ_ERRORS = (OSError, RuntimeError, ValueError, EOFError, KeyError, zlib.error, struct.error,
                   zipfile.BadZipFile, zipfile.LargeZipFile)

# WHY: Python's plistlib reports a damaged property list through all of these: AttributeError for a malformed <date>,
# TypeError for a date without a day, LookupError for an unknown XML encoding or an unbalanced key.
PLIST_READ_ERRORS = (ValueError, LookupError, AttributeError, TypeError, OverflowError, RecursionError, ExpatError)


def evidence_relative_path(path: Path, root: Path) -> Path:
    """``path`` from the evidence root's own folder name on.

    A folder above the root belongs to the examiner's machine; its name says nothing about the evidence.
    """
    try:
        return Path(root.name) / path.relative_to(root)
    except ValueError:
        return path


def query_pairs(query: str) -> list[tuple[str, str]]:
    """``key=value`` pairs of a URL query, each decoded once; blank values are left out."""
    pairs: list[tuple[str, str]] = []
    for part in query.split("&"):
        key, _separator, value = part.partition("=")
        # WHY: older Korean sites percent-encode search terms as CP949 bytes, which UTF-8 turns into U+FFFD.
        decoded = [
            decode_bytes_utf8_or_cp949(urllib.parse.unquote_to_bytes(text.replace("+", " "))) for text in (key, value)
        ]
        if decoded[1]:
            pairs.append((decoded[0], decoded[1]))
    return pairs


def decode_bytes_utf8_or_cp949(raw: bytes) -> str:
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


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


def decode_utf16le_string(blob: bytes) -> str:
    try:
        return blob.decode("utf-16le", errors="ignore").strip("\x00\r\n\t ")
    except UnicodeError:
        return ""


def counter_items(counter: Counter[str], limit: int = 25) -> list[dict[str, object]]:
    return [{"value": value, "count": count} for value, count in counter.most_common(limit)]


def parse_hex_bytes(value: str) -> bytes:
    items = []
    for item in value.replace("\\", "").replace("\n", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            items.append(int(item, 16))
        except ValueError:
            return b""
    return bytes(items)
