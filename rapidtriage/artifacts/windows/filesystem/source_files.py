"""Evidence file prefixes, content hashes and stable snapshots of imported exports."""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import io
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ....core import collection_index
from ....core.models import ArtifactRecord
from ..._coverage import unreadable_path_record
from .constants import PROVIDER_NAME

IMPORT_MEMORY_LIMIT = 1024 * 1024
# WHY: the collection index notes a file that was changed or removed during the collection, and the run reports it from there.
CHANGED_SOURCE_ERRORS = (collection_index.ChangedDuringCollectionError, FileNotFoundError)


@dataclasses.dataclass
class _ImportSnapshot:
    path: Path
    version: tuple[int, ...]
    scratch: Path | None
    content: BinaryIO = dataclasses.field(default_factory=io.BytesIO, init=False)
    sha256: str = ""

    def close(self) -> None:
        self.content.close()

    def capture(self, raw: BinaryIO) -> None:
        if _import_source_version(os.fstat(raw.fileno())) != self.version:
            raise collection_index.ChangedDuringCollectionError(self.path)
        size = self.version[2]
        if isinstance(self.content, io.BytesIO) and size > IMPORT_MEMORY_LIMIT:
            if self.scratch is None:
                raise OSError(errno.ENOSPC, "No temporary directory outside the evidence root for this import")
            self.content.close()
            self.content = tempfile.TemporaryFile(dir=self.scratch)
        self.content.seek(0)
        self.content.truncate()
        digest = hashlib.sha256()
        for chunk in iter(lambda: raw.read(1024 * 1024), b""):
            if self.content.tell() + len(chunk) > size:
                raise collection_index.ChangedDuringCollectionError(self.path)
            self.content.write(chunk)
            digest.update(chunk)
        if self.content.tell() != size or _import_source_version(os.fstat(raw.fileno())) != self.version:
            raise collection_index.ChangedDuringCollectionError(self.path)
        self.sha256 = digest.hexdigest()

    def refresh_indexed_growth(self, source_path: Path) -> None:
        # WHY: The original CSV digest no longer describes the file after bytes are appended.
        info = source_path.stat()
        live = _import_source_version(info)
        if (live[:2] == self.version[:2] and info.st_size > self.version[2]
                and _import_paths_match(self.path, source_path, live)):
            with collection_index.checked_open(source_path, info) as raw:
                self.version = live
                self.capture(raw)


def _import_source_version(info: os.stat_result) -> tuple[int, ...]:
    key = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # WHY: On Windows, stat and fstat can return different st_ctime timestamps for the same export.
    return key if os.name == "nt" else (*key, info.st_ctime_ns)


def _import_paths_match(path: Path, source_path: Path, version: tuple[int, ...]) -> bool:
    # WHY: A provider path can cache its stat result even after the evidence file has been replaced.
    return _import_source_version(Path(path).stat()) == version and (
        path == source_path or _import_source_version(source_path.stat()) == version
    )


def file_hashes(path: Path | _ImportSnapshot) -> dict[str, str]:
    if isinstance(path, _ImportSnapshot):
        if path.sha256:
            return {"sha256": path.sha256}
        try:
            with collection_index.open_content(path.path) as raw:
                path.capture(raw)
        except OSError:
            return {}
        return {"sha256": path.sha256}
    digest = hashlib.sha256()
    try:
        if collection_index.index_for(path) is not None:
            cached = collection_index.indexed_hashes(path, collection_index.indexed_stat(path))
            if cached is not None:
                return {"sha256": cached["sha256"]}
        with collection_index.open_content(path) as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except CHANGED_SOURCE_ERRORS:
        return {}
    return {"sha256": digest.hexdigest()}


def _hash_refusal(path: Path, exc: OSError) -> ArtifactRecord:
    return unreadable_path_record(PROVIDER_NAME, path, exc, subject_ko="해시를 계산할 파일을")


def hashes_or_refusal(path: Path) -> tuple[dict[str, str], list[ArtifactRecord]]:
    """The hashes of ``path``, or none and the error row to yield after the rows that could still be read."""
    try:
        return file_hashes(path), []
    except OSError as exc:
        return {}, [_hash_refusal(path, exc)]


class HashedPrefix(NamedTuple):
    """The first bytes of a source and the hashes of all of it, from one open of the file."""

    data: bytes
    hashes: dict[str, str]
    refusals: list[ArtifactRecord]
    """The error row of a file whose start was read and whose rest was not; to yield after the rows of the start."""


def read_hashed_prefix(path: Path, limit: int, *, wanted: Callable[[bytes], bool] | None = None) -> HashedPrefix:
    """The first ``limit`` bytes and the hashes of the whole file; without hashes when ``wanted`` refuses those bytes.

    A file that cannot be opened raises, so that it is not taken for an empty one.
    """
    try:
        if collection_index.index_for(path) is not None:
            # WHY: the index holds the start and often the hashes of the version it checked, and needs no other open for them.
            data = collection_index.read_current_head(path, limit) if limit <= collection_index.HEAD_BYTES else None
            if data is not None and wanted is not None and not wanted(data):
                return HashedPrefix(data, {}, [])
            cached = collection_index.indexed_hashes(path, collection_index.indexed_stat(path))
            if cached is not None:
                if data is None:
                    data = collection_index.read_current_head(path, limit)
                return HashedPrefix(data, {"sha256": cached["sha256"]}, [])
        with collection_index.open_content(path) as handle:
            data = handle.read(limit)
            if wanted is not None and not wanted(data):
                return HashedPrefix(data, {}, [])
            digest = hashlib.sha256(data)
            try:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            except CHANGED_SOURCE_ERRORS:
                return HashedPrefix(data, {}, [])
            except OSError as exc:
                return HashedPrefix(data, {}, [_hash_refusal(path, exc)])
        return HashedPrefix(data, {"sha256": digest.hexdigest()}, [])
    except CHANGED_SOURCE_ERRORS:
        return HashedPrefix(b"", {}, [])


def read_prefix(path: Path, limit: int) -> bytes:
    """The first ``limit`` bytes; a file that cannot be read raises, so that it is not taken for an empty one."""
    try:
        return collection_index.read_current_head(path, limit)
    except CHANGED_SOURCE_ERRORS:
        return b""
