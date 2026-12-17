"""Small byte-level helpers several collectors used to copy verbatim.

Each function keeps the exact behavior of the copies it replaced
(``tests/test_shared_helper_golden.py`` pins it); collectors still re-export
the names they import from here.
"""

from __future__ import annotations

import errno
import hashlib
import io
import shutil
import tempfile
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from ..core import collection_index
from ..core.models import ArtifactRecord

SNAPSHOT_HASH_ALGORITHMS = ("md5", "sha1", "sha256")
SNAPSHOT_MEMORY_LIMIT = 16 * 1024 * 1024
# WHY: with no temporary directory outside the evidence root, larger evidence bytes stay in memory up to this cap.
SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT = 256 * 1024 * 1024
_SNAPSHOT_CHUNK = 1024 * 1024


def file_hashes(path: Path) -> dict[str, str]:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return {}
    return {"sha256": digest.hexdigest()}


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
        self._memory: io.BytesIO | None = io.BytesIO()
        self._copy_dir: Path | None = None
        self._copy: Path | None = None
        self._scratch_dir: Path | None = None
        self._scratch_checked = False

    def capture(self, stream: BinaryIO, algorithms: tuple[str, ...]) -> None:
        hashers = {name: hashlib.new(name, usedforsecurity=name == "sha256") for name in algorithms}
        kept = 0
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
                if spill is None and self._memory_limit is not None and kept > self._memory_limit:
                    if self._scratch() is None and kept <= SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT:
                        self._memory.write(keep)
                        continue
                    spill = self._copy_path().open("wb")
                    spill.write(self._memory.getbuffer())
                    self._memory = None
                if spill is not None:
                    spill.write(keep)
                else:
                    self._memory.write(keep)
        finally:
            if spill is not None:
                spill.close()
        self.hashes = {name: hasher.hexdigest() for name, hasher in hashers.items()}

    def _scratch(self) -> Path | None:
        if self._scratch_checked:
            return self._scratch_dir
        index = collection_index.index_for(self.source)
        self._scratch_dir = collection_index.scratch_directory(index.root if index is not None else self.source.parent, None)
        self._scratch_checked = True
        return self._scratch_dir

    def _copy_path(self) -> Path:
        scratch = self._scratch()
        if scratch is None:
            raise OSError(errno.ENOSPC, "No temporary directory outside the evidence root for this snapshot")
        self._copy_dir = Path(tempfile.mkdtemp(prefix="rapidtriage-snapshot-", dir=scratch))
        # WHY: Parsers that dispatch on the evidence file name or suffix must see the source name.
        self._copy = self._copy_dir / self.source.name
        return self._copy

    def read(self) -> bytes:
        if self._memory is not None:
            return self._memory.getvalue()
        return self._copy.read_bytes()

    def open(self) -> BinaryIO:
        if self._memory is not None:
            return io.BytesIO(self._memory.getvalue())
        return self._copy.open("rb")

    def local_path(self) -> Path:
        """A private file holding the snapshot bytes, for parsers that only accept a path."""
        if self._memory is not None:
            self._copy_path().write_bytes(self._memory.getbuffer())
            self._memory = None
        return self._copy

    def close(self) -> None:
        self._memory = None
        if self._copy_dir is not None:
            shutil.rmtree(self._copy_dir, ignore_errors=True)
            self._copy_dir = None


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
