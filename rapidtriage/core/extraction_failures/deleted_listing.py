"""The log of the deleted files an image extraction recovered, as the files stage uses it.

One JSON line per deleted file, next to the extraction root: written from ``$MFT`` by
``e01_native.ntfs_deleted``, or from the ``fls`` listing by ``deleted_versions``. The first line names
the source. A log made from ``$MFT`` covers the whole volume, so every other file of that tree exists
on it; one made from ``fls`` says nothing about the files it does not list.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from itertools import pairwise
from pathlib import Path
from typing import BinaryIO

from ..evidence_text import JSON_ERRORS
from .log_index import LogIndex
from .stage_files import (
    DELETED_SWEEP_DIR,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    SYSTEM_DIR_NAME,
    extended_length_path,
    normalize_relative_key,
)

DELETED_FILE_LOG_NAME = "deleted_files.jsonl"
DELETED_FILE_LOG_VERSION = "deleted-files-v1"
SOURCE_MFT = "mft"
SOURCE_FLS = "fls"

PATH_COMPLETE = "complete"
PATH_PARENT_GONE = "parent-gone"
PATH_PARENT_REUSED = "parent-reused"
PATH_UNNAMED = "unnamed"

CONTENT_RESIDENT = "resident"
CONTENT_EMPTY = "empty"
CONTENT_FREE = "free"
CONTENT_PARTLY_REUSED = "partly-reused"
CONTENT_REUSED = "reused"
CONTENT_UNKNOWN = "unknown"


class DeletedRows(LogIndex, Mapping[str, bytes]):
    """The log lines by path, read from the log at each look-up; the last line of a path counts.

    ``ambiguous``: likewise the record numbers of the deleted files one of which the copy at a path is."""

    def __init__(self, log: BinaryIO | None) -> None:
        self.ambiguous: dict[str, tuple[int, ...]] = {}
        super().__init__(log)

    def _keys(self, log: BinaryIO) -> Iterator[tuple[int, str]]:
        position = len(log.readline())
        for line in log:
            row = json.loads(line)
            key = normalize_relative_key(row["output_path"])
            if row.get("ambiguous_index"):
                self.ambiguous[key] = tuple(row["records"])
            else:
                yield position, key
            position += len(line)

    def __getitem__(self, key: str) -> bytes:
        lines = self.lines(key)
        if not lines:
            raise KeyError(key)
        return lines[-1]

    def __iter__(self) -> Iterator[str]:
        return (key for key, _line in self.entries())

    def __len__(self) -> int:
        return len(self._hashes)

    def entries(self) -> Iterator[tuple[str, bytes]]:
        """Every path with its line, in one pass over the log; ``items`` would look each path up."""
        if self._path is None:
            return
        shared = {
            position
            for (first, one), (second, other) in pairwise(zip(self._hashes, self._positions))
            if first == second
            for position in (one, other)
        }
        with self._path.open("rb") as log:
            position = len(log.readline())
            for line in log:
                row = json.loads(line)
                key = normalize_relative_key(row["output_path"])
                if row.get("ambiguous_index"):
                    position += len(line)
                    continue
                if position not in shared or self._found(key)[-1][0] == position:
                    yield key, line
                position += len(line)


@dataclass(frozen=True)
class DeletedListing:
    """``rows``: the log line of each deleted file by ``normalize_relative_key`` of its path below the root."""

    source: str = ""
    rows: DeletedRows = field(default_factory=lambda: DeletedRows(None))

    @property
    def ambiguous(self) -> Mapping[str, tuple[int, ...]]:
        return self.rows.ambiguous

    @property
    def covers_volume(self) -> bool:
        return self.source == SOURCE_MFT


def deleted_log_path(stage: Path) -> Path:
    return stage / SYSTEM_DIR_NAME / DELETED_FILE_LOG_NAME


@contextmanager
def open_file_log(path: Path, version: str, source: str) -> Iterator[Callable[[Mapping[str, object]], object]]:
    """Gives a function that adds a row to the log ``path``; an interrupted write leaves no log."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    partial = path.with_suffix(".tmp")
    encode = json.JSONEncoder(ensure_ascii=False).encode
    with partial.open("w", encoding="utf-8", errors=JSON_ERRORS, newline="\n") as log:
        log.write(encode({"log": version, "source": source}) + "\n")
        yield lambda row: log.write(encode(row) + "\n")
    partial.replace(path)


def write_deleted_log(stage: Path, source: str, rows: Iterable[Mapping[str, object]]) -> int:
    """Write the log of ``stage`` and return its row count."""
    count = 0
    with open_file_log(deleted_log_path(stage), DELETED_FILE_LOG_VERSION, source) as write:
        for row in rows:
            write(row)
            count += 1
    return count


def is_extraction_root(root: Path) -> bool:
    return root.name in (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)


def load_deleted_listing(root: Path) -> DeletedListing:
    """The deleted files recorded for the extraction ``root``; empty when no log was written."""
    log = deleted_log_path(root.parent)
    if not is_extraction_root(root) or not log.is_file():
        return DeletedListing()
    with log.open("rb") as lines:
        header = json.loads(lines.readline() or b"{}")
    if header.get("log") != DELETED_FILE_LOG_VERSION:
        return DeletedListing()
    return DeletedListing(str(header["source"]), DeletedRows(log.open("rb")))


def scan_deleted_folder(root: Path) -> Iterator[tuple[int, str]]:
    """``(record number, name)`` of the files in the deleted-file folder below ``root``."""
    try:
        listing = os.scandir(extended_length_path(root / DELETED_SWEEP_DIR))
    except FileNotFoundError:
        return
    with listing as entries:
        for entry in entries:
            number = entry.name.partition("-")[0]
            if number.isascii() and number.isdigit():
                yield int(number), entry.name
