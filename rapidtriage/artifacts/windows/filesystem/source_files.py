"""Evidence file prefixes, content hashes and stable snapshots of imported exports."""

from __future__ import annotations

import dataclasses
import errno
import hashlib
import io
import os
import tempfile
from pathlib import Path
from typing import BinaryIO

from ....core import collection_index
from ....core.stream_digest import BUFFER_BYTES, update_digests

IMPORT_MEMORY_LIMIT = 1024 * 1024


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
        for chunk in iter(lambda: raw.read(BUFFER_BYTES), b""):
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
            update_digests(handle, digest)
    except OSError:
        return {}
    return {"sha256": digest.hexdigest()}


def read_prefix(path: Path, limit: int) -> bytes:
    try:
        return collection_index.read_current_head(path, limit)
    except OSError:
        return b""
