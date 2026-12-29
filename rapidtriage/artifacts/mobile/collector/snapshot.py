"""One-read snapshot of an export file, with the citation path re-checked against its hash."""

from __future__ import annotations

import hashlib
import io
import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO

from ....core import collection_index
from ..._export_rows import export_text_reading
from ..._export_tables import worksheet_rows
from ..loaders import export_text, load_rows


class _SourcePath(type(Path())):  # type: ignore[misc]
    """Memoize the export path's non-strict ``resolve()`` while building one record.

    Every row of the file carries its resolved path about a dozen times, and each ``resolve``
    costs a getcwd plus an lstat per path component.
    """

    def resolve(self, strict: bool = False) -> Path:
        if strict:
            return super().resolve(strict=True)
        resolved = getattr(self, "_resolved", None)
        if resolved is None:
            resolved = super().resolve()
            self._resolved = resolved
        return resolved


class _HashingReader(io.RawIOBase):
    """Hash the raw bytes consumed by the text decoder, including BOMs and newlines."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.hashers = (hashlib.md5(usedforsecurity=False), hashlib.sha1(usedforsecurity=False), hashlib.sha256())

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        count = self.stream.readinto(buffer)
        chunk = memoryview(buffer)[:count]
        for hasher in self.hashers:
            hasher.update(chunk)
        return count


def _export_version(info: os.stat_result) -> tuple[int, ...]:
    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # WHY: On Windows, stat and fstat can return different st_ctime timestamps for the same export.
    return identity if os.name == "nt" else (*identity, info.st_ctime_ns)


@contextmanager
def _open_export(path: Path, target: Path) -> Iterator[tuple[BinaryIO, tuple[int, ...]]]:
    version = _export_version(target.stat())
    with collection_index.open_content(path) as stream:
        if _export_version(os.fstat(stream.fileno())) != version:
            raise collection_index.ChangedDuringCollectionError(path)
        yield stream, version
        if _export_version(os.fstat(stream.fileno())) != version or _export_version(target.stat()) != version:
            raise collection_index.ChangedDuringCollectionError(path)


class _ExportSnapshot:
    def __init__(self, path: Path, hint: Path | None = None) -> None:
        self.path = path
        # WHY: A run-scoped evidence path can cache its resolved target even after the link changes.
        self.target = Path(path).resolve()
        with _open_export(path, self.target) as (stream, self.version):
            self.read_errors: list[str] = []
            if path.suffix.lower() == ".xlsx":
                self.encoding = "xlsx"
                reader = _HashingReader(stream)
                with io.BufferedReader(reader) as binary:
                    for _chunk in iter(lambda: binary.read(1024 * 1024), b""):
                        pass
                stream.seek(0)
                self.rows = list(worksheet_rows(stream, self.read_errors))
            else:
                self.encoding, damage = export_text_reading(stream)
                stream.seek(0)
                reader = _HashingReader(stream)
                with export_text(io.BufferedReader(reader), path, self.encoding, damage, self.read_errors) as text:
                    self.rows = load_rows(path, hint=hint, stream=text, errors=self.read_errors)
                    # WHY: rows of an export that breaks half-way must still cite the digest of the whole evidence file.
                    for _chunk in iter(lambda: text.buffer.read(1024 * 1024), b""):
                        pass
            self.hashes = {hasher.name: hasher.hexdigest() for hasher in reader.hashers}
        self.checked_version = self.version
        self.matches = True

    def citation(self) -> Path:
        current = _SourcePath(self.path)
        try:
            target = current.resolve()
            version = _export_version(target.stat())
            if version != self.checked_version:
                matches = version == self.version
                if not matches and version[2] == self.version[2]:
                    # WHY: A replacement with the same bytes can still support the original citation.
                    digest = hashlib.sha256()
                    with _open_export(self.path, target) as (stream, version):
                        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                            digest.update(chunk)
                    matches = digest.hexdigest() == self.hashes["sha256"]
                self.checked_version, self.matches = version, matches
            if self.matches:
                return current
        except (OSError, RuntimeError):
            # WHY: The original evidence file may still be reachable after its link breaks.
            pass

        original = _SourcePath(self.target)
        try:
            if original.resolve() == self.target and _export_version(self.target.stat()) == self.version:
                return original
        except (OSError, RuntimeError) as exc:
            raise collection_index.ChangedDuringCollectionError(self.path) from exc
        raise collection_index.ChangedDuringCollectionError(self.path)
