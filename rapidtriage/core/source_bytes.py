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

# Inputs up to this size stay in memory; larger ones spill to a private temporary file.
SPOOL_MEMORY_BYTES = 64 * 1024 * 1024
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


@contextmanager
def read_source(path: Path) -> Iterator[SourceRead]:
    """Yield one open's bytes (rewound) with their SHA-256; the buffer closes on exit."""
    with tempfile.SpooledTemporaryFile(max_size=SPOOL_MEMORY_BYTES, dir=collection_index.scratch_for(path)) as spool:
        digest = hashlib.sha256()
        size = 0
        with collection_index.open_content(path) as handle:
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                digest.update(chunk)
                spool.write(chunk)
                size += len(chunk)
        spool.seek(0)
        yield SourceRead(spool, digest.hexdigest(), size)  # type: ignore[arg-type]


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
    from .artifacts import (
        UNREADABLE_PARTIAL_STATUS,  # core.artifacts imports the collectors
    )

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


@contextmanager
def source_copy(path: Path) -> Iterator[tuple[Path, dict[str, str]]]:
    """A private copy of one open of ``path`` and the SHA-256 of exactly the copied bytes.

    For parsers that take a file name: they read the staged copy (same file name, in a private
    directory outside the evidence root, removed on exit), never the evidence path again.
    ``ChangedDuringCollectionError`` propagates.
    """
    with tempfile.TemporaryDirectory(prefix="rapidtriage-source-", dir=collection_index.scratch_for(path)) as scratch:
        staged = Path(scratch) / path.name
        digest = hashlib.sha256()
        with collection_index.open_content(path) as handle, staged.open("wb") as copy:
            for chunk in iter(lambda: handle.read(_CHUNK), b""):
                digest.update(chunk)
                copy.write(chunk)
        yield staged, {"sha256": digest.hexdigest()}


def named_as_source(value: object, staged: Path, source: Path) -> object:
    """``value`` (nested dicts, lists, strings) with every mention of a ``source_copy`` path
    replaced by the evidence path, so messages from a parser of the copy name the evidence."""
    names = {str(staged), str(staged.resolve())}

    def rename(item: object) -> object:
        if isinstance(item, str):
            for name in names:
                item = item.replace(name, str(source))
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
def source_copy_or_unreadable(path: Path) -> Iterator[tuple[Path, dict[str, str]]]:
    """``source_copy``, or for an input that cannot be read (locked, no permission) no digest and a path
    named like it in an empty private directory: file-name parsers given it take their unreadable branch
    without reopening the evidence, so the input is still inventoried. ``ChangedDuringCollectionError``
    propagates."""
    with ExitStack() as stack:
        try:
            staged, hashes = stack.enter_context(source_copy(path))
        except collection_index.ChangedDuringCollectionError:
            raise
        except OSError:
            scratch = stack.enter_context(
                tempfile.TemporaryDirectory(prefix="rapidtriage-source-", dir=collection_index.scratch_for(path))
            )
            staged, hashes = Path(scratch) / path.name, {}
        yield staged, hashes
