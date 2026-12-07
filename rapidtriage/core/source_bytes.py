"""Read a collected source once so decoded rows and the cited digest describe the same bytes.

A collector that hashes a file through one open and parses it through another can publish rows
of one revision beside the digest of another when the file is replaced between the two opens.
``read_source`` copies the bytes of a single open into a spooled buffer while hashing them, so
the parser reads exactly the bytes the digest covers. Opens go through the collection index: an
indexed input that changed since it was recorded raises ``ChangedDuringCollectionError``, which
``read_or_refuse`` turns into the input's own ``collection-error`` row.
"""

from __future__ import annotations

import errno
import hashlib
import io
import tempfile
from collections.abc import Generator, Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import BinaryIO, NamedTuple

from . import collection_index
from .hash_cache import hash_stream, read_hashed_bytes
from .models import ArtifactRecord

# WHY: Evidence inputs up to this size stay in memory; larger ones spill to a private temporary file.
SPOOL_MEMORY_BYTES = 64 * 1024 * 1024
# WHY: A spill to scratch space that fails (full disk, file-size limit, no directory outside the
# evidence root) keeps the bytes of the read in memory up to this size, so a scratch fault never
# drops the rows of an evidence input such as a large registry hive; beyond it the read fails with
# ScratchSpaceError, which collectors report as a scratch fault, never as unreadable evidence.
SCRATCH_FALLBACK_MEMORY_BYTES = 512 * 1024 * 1024
_CHUNK = 1024 * 1024


class SourceRead(NamedTuple):
    stream: BinaryIO
    sha256: str
    size: int

    def hashes(self) -> dict[str, str]:
        return {"sha256": self.sha256}

    def read_bytes(self) -> bytes:
        self.stream.seek(0)
        return self.stream.read()


def write_all(sink: BinaryIO, data: bytes) -> None:
    """Write all of ``data`` to an unbuffered private file (a short write is resumed)."""
    view = memoryview(data)
    while view:
        view = view[sink.write(view):]


class _Spool:
    """The bytes of one read: in memory up to ``SPOOL_MEMORY_BYTES``, then in a private file in the
    collection's scratch space; back in memory, up to ``SCRATCH_FALLBACK_MEMORY_BYTES``, when that
    file cannot be created or written (``ScratchSpaceError`` past that size)."""

    def __init__(self, path: Path, stack: ExitStack) -> None:
        self.path = path
        self.stack = stack
        self.stream: BinaryIO = io.BytesIO()
        self.size = 0
        self.spilled = False
        self.scratch_error: OSError | None = None
        stack.callback(lambda: self.stream.close())

    def write(self, chunk: bytes) -> None:
        if not self.spilled and self.scratch_error is None and self.size + len(chunk) > SPOOL_MEMORY_BYTES:
            self._spill()
        if self.spilled:
            try:
                write_all(self.stream, chunk)
            except OSError as exc:
                self._recall(exc)
            else:
                self.size += len(chunk)
                return
        if self.scratch_error is not None and self.size + len(chunk) > SCRATCH_FALLBACK_MEMORY_BYTES:
            raise collection_index.ScratchSpaceError.of(self.scratch_error)
        self.stream.write(chunk)
        self.size += len(chunk)

    def _spill(self) -> None:
        spill = None
        try:
            # WHY: Unbuffered, so a failed write of the evidence bytes leaves nothing for close() to flush.
            spill = tempfile.TemporaryFile(dir=collection_index.scratch_for(self.path), buffering=0)
            write_all(spill, self.stream.getvalue())
        except OSError as exc:
            if spill is not None:
                spill.close()
            self.scratch_error = exc
            return
        self.stream.close()
        self.stream, self.spilled = self.stack.enter_context(spill), True

    def _recall(self, exc: OSError) -> None:
        """Continue in memory with the bytes already spilled (this read's own private copy)."""
        self.scratch_error = exc
        if self.size > SCRATCH_FALLBACK_MEMORY_BYTES:
            raise collection_index.ScratchSpaceError.of(exc)
        spill = self.stream
        try:
            spill.seek(0)
            spilled = spill.read(self.size)
        except OSError as read_error:
            raise collection_index.ScratchSpaceError.of(read_error) from exc
        finally:
            spill.close()
        if len(spilled) != self.size:
            raise collection_index.ScratchSpaceError(errno.EIO, "Private spill file lost bytes written to it")
        memory = io.BytesIO(spilled)
        memory.seek(0, io.SEEK_END)
        self.stream, self.spilled = memory, False


@contextmanager
def read_source(path: Path) -> Iterator[SourceRead]:
    """Yield one open's bytes (rewound) with their SHA-256; the buffer closes on exit.

    A scratch-space fault keeps the bytes in memory (``SCRATCH_FALLBACK_MEMORY_BYTES``) or raises
    ``ScratchSpaceError``; a failed read of the evidence raises its own ``OSError``."""
    with ExitStack() as stack:
        spool = _Spool(path, stack)
        digest = hashlib.sha256()
        with collection_index.open_content(path) as handle:
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                digest.update(chunk)
                spool.write(chunk)
        spool.stream.seek(0)
        yield SourceRead(spool.stream, digest.hexdigest(), spool.size)


def source_bytes(path: Path) -> tuple[bytes, dict[str, str]]:
    """The whole input and its digest from one open (``hash_cache.read_hashed_bytes``)."""
    data, sha256 = read_hashed_bytes(path)
    return data, {"sha256": sha256}


def source_prefix(path: Path, limit: int) -> tuple[bytes, dict[str, str]]:
    """The first ``limit`` bytes and the digest of the whole input, both from one open."""
    digest = hashlib.sha256()
    with collection_index.open_content(path) as handle:
        prefix = handle.read(limit)
        digest.update(prefix)
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return prefix, {"sha256": digest.hexdigest()}


def changed_source_record(provider: str, path: Path) -> ArtifactRecord:
    """The row that stands for an input replaced after the collection index recorded it."""
    # WHY: core.artifacts imports the collectors, so a module-level import would be circular.
    from .artifacts import UNREADABLE_PARTIAL_STATUS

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
            "collection_status": UNREADABLE_PARTIAL_STATUS,
        },
    )


def scratch_failure_record(provider: str, path: Path, exc: OSError) -> ArtifactRecord:
    """The parser-error row that stands for the rows of ``path`` not decoded because its private copy
    could not be written (``ScratchSpaceError``). It names the scratch fault and its errno, never the
    evidence as unreadable, and no host scratch path."""
    # WHY: core.artifacts imports the collectors, so a module-level import would be circular.
    from .artifacts import UNREADABLE_PARTIAL_STATUS

    name = str(path.absolute())
    return ArtifactRecord(
        provider=provider,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name,
            "parser_error": True,
            "reason": "scratch space unavailable",
            "error": f"private copy outside the evidence root could not be written: {exc.strerror or exc}",
            "errno": exc.errno,
            "scratch_error": True,
            "collection_status": UNREADABLE_PARTIAL_STATUS,
        },
    )


def read_or_refuse(provider: str, path: Path) -> Generator[ArtifactRecord, None, tuple[bytes, dict[str, str]]]:
    """``data, hashes = yield from read_or_refuse(...)`` inside a collector generator.

    Returns one open's bytes and digest. An input that changed during an indexed collection
    yields its ``collection-error`` row and returns ``(b"", {})``; other ``OSError`` propagate.
    """
    try:
        return source_bytes(path)
    except collection_index.ChangedDuringCollectionError:
        yield changed_source_record(provider, path)
        return b"", {}


class StagedSource(NamedTuple):
    """One read of an input for parsers that take a file name.

    ``hashes`` and ``size``: the digest and length of every byte read (``{}`` and ``None`` when the
    input could not be read). ``copy``: a private copy of the first ``copied`` of those bytes, or
    ``None`` when there is none (unreadable input, or ``scratch_error``: the copy could not be written).
    """

    copy: Path | None
    hashes: dict[str, str]
    size: int | None
    copied: int
    scratch_error: collection_index.ScratchSpaceError | None


@contextmanager
def _staged(path: Path, *, limit: int | None, keep_digest: bool) -> Iterator[StagedSource]:
    """One read of ``path`` hashed whole while its first ``limit`` bytes (all for ``None``) are copied
    into a private directory outside the evidence root, removed on exit. A scratch fault raises
    ``ScratchSpaceError``, or with ``keep_digest`` ends the copy and the read still hashes every byte.
    A failed read of the evidence raises its own ``OSError``."""
    with ExitStack() as stack:
        copy: Path | None = None
        sink: BinaryIO | None = None
        scratch_error: OSError | None = None
        try:
            scratch = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="rapidtriage-source-", dir=collection_index.scratch_for(path))
            )
            copy = Path(scratch) / path.name
            # WHY: Unbuffered, so a failed write of the evidence bytes leaves nothing for close() to flush.
            sink = stack.enter_context(copy.open("wb", buffering=0))
        except OSError as exc:
            if not keep_digest:
                raise collection_index.ScratchSpaceError.of(exc)
            scratch_error = exc
        digest = hashlib.sha256()
        size = copied = 0
        with collection_index.open_content(path) as handle:
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                digest.update(chunk)
                size += len(chunk)
                if sink is None or (limit is not None and copied >= limit):
                    continue
                part = chunk if limit is None else chunk[: limit - copied]
                try:
                    write_all(sink, part)
                except OSError as exc:
                    if not keep_digest:
                        raise collection_index.ScratchSpaceError.of(exc)
                    scratch_error, sink = exc, None
                    continue
                copied += len(part)
        hashes = {"sha256": digest.hexdigest()}
        if scratch_error is not None:
            yield StagedSource(None, hashes, size, 0, collection_index.ScratchSpaceError.of(scratch_error))
        else:
            yield StagedSource(copy, hashes, size, copied, None)


@contextmanager
def source_copy(path: Path) -> Iterator[tuple[Path, dict[str, str]]]:
    """A private copy of one open of ``path`` and the SHA-256 of exactly the copied bytes.

    For parsers that take a file name: they read the staged copy (same file name, in a private
    directory outside the evidence root, removed on exit), never the evidence path again.
    ``ChangedDuringCollectionError`` propagates; a copy that cannot be written raises
    ``ScratchSpaceError``.
    """
    with _staged(path, limit=None, keep_digest=False) as source:
        yield source.copy, source.hashes


def named_as_source(value: object, staged: Path, source: Path) -> object:
    """``value`` (nested dicts, lists, strings) with every mention of a ``source_copy`` path
    replaced by the evidence path, so messages from a parser of the copy name the evidence.

    The copy keeps the evidence file name in its own private directory, so a message cut short
    inside the file name (a decoder's truncated error) still names the evidence once that directory
    is renamed."""
    renames = [
        (name, str(target))
        for copy, target in ((staged, source), (staged.parent, source.parent))
        for name in dict.fromkeys((str(copy), str(copy.resolve())))
    ]

    def rename(item: object) -> object:
        if isinstance(item, str):
            for name, target in renames:
                item = item.replace(name, target)
            return item
        if isinstance(item, dict):
            return {key: rename(child) for key, child in item.items()}
        if isinstance(item, (list, tuple)):
            return type(item)(rename(child) for child in item)
        return item

    return rename(value)


def prefix_or_refuse(provider: str, path: Path, limit: int) -> Generator[ArtifactRecord, None, tuple[bytes, dict[str, str]]]:
    """``prefix, hashes = yield from prefix_or_refuse(...)``: ``source_prefix`` inside a collector generator.

    An input that changed during an indexed collection yields its ``collection-error`` row and
    returns ``(b"", {})``; other ``OSError`` propagate.
    """
    try:
        return source_prefix(path, limit)
    except collection_index.ChangedDuringCollectionError:
        yield changed_source_record(provider, path)
        return b"", {}


def read_or_refuse_hashes(provider: str, path: Path) -> Generator[ArtifactRecord, None, tuple[bytes, dict[str, str]]]:
    """``read_or_refuse`` citing MD5, SHA-1 and SHA-256 of the same bytes (``hash_cache.hash_stream``).

    An input that changed during an indexed collection yields its ``collection-error`` row and
    returns ``(b"", {})``; other ``OSError`` propagate.
    """
    data, hashes = yield from read_or_refuse(provider, path)
    if not hashes:
        return b"", {}
    return data, hash_stream(io.BytesIO(data))


@contextmanager
def source_copy_or_unreadable(path: Path, *, limit: int | None = None) -> Iterator[StagedSource]:
    """One read of ``path`` for file-name parsers that read at most its first ``limit`` bytes.

    The copy holds those bytes; ``hashes`` and ``size`` cover the whole input. An input that cannot
    be read (locked, no permission) is ``StagedSource(None, {}, None, 0, None)``, so it is still
    inventoried without reopening the evidence. A copy that cannot be written (``scratch_error``)
    keeps the digest and size of the read: the scratch fault is never recorded as the evidence's.
    ``ChangedDuringCollectionError`` propagates."""
    with ExitStack() as stack:
        try:
            source = stack.enter_context(_staged(path, limit=limit, keep_digest=True))
        except collection_index.ChangedDuringCollectionError:
            raise
        except OSError:
            source = StagedSource(None, {}, None, 0, None)
        yield source
