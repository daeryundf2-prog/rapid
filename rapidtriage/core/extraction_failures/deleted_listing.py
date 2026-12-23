"""The log of the deleted files an image extraction recovered, as the files stage uses it.

One JSON line per deleted file, next to the extraction root: written from ``$MFT`` by
``e01_native.ntfs_deleted``, or from the ``fls`` listing by ``deleted_versions``. The first line names
the source. A log made from ``$MFT`` covers the whole volume, so every other file of that tree exists
on it; one made from ``fls`` says nothing about the files it does not list.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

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


@dataclass(frozen=True)
class DeletedListing:
    """``rows``: the log line of each deleted file by ``normalize_relative_key`` of its path below the root."""

    source: str = ""
    rows: Mapping[str, str] = field(default_factory=dict)

    @property
    def covers_volume(self) -> bool:
        return self.source == SOURCE_MFT


def deleted_log_path(stage: Path) -> Path:
    return stage / SYSTEM_DIR_NAME / DELETED_FILE_LOG_NAME


def write_deleted_log(stage: Path, source: str, rows: Iterable[Mapping[str, object]]) -> int:
    """Write the log of ``stage`` and return its row count; an interrupted write leaves no log."""
    path = deleted_log_path(stage)
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_suffix(".tmp")
    count = 0
    with partial.open("w", encoding="utf-8", newline="\n") as log:
        log.write(json.dumps({"log": DELETED_FILE_LOG_VERSION, "source": source}) + "\n")
        for row in rows:
            log.write(json.dumps(row, ensure_ascii=False) + "\n")
            count += 1
    partial.replace(path)
    return count


def is_extraction_root(root: Path) -> bool:
    return root.name in (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)


def load_deleted_listing(root: Path) -> DeletedListing:
    """The deleted files recorded for the extraction ``root``; empty when no log was written."""
    log = deleted_log_path(root.parent)
    if not is_extraction_root(root) or not log.is_file():
        return DeletedListing()
    with log.open(encoding="utf-8") as lines:
        header = json.loads(next(lines, "{}"))
        if header.get("log") != DELETED_FILE_LOG_VERSION:
            return DeletedListing()
        # WHY: a parsed row takes about three times the memory of its JSONL line, and a volume can hold a million.
        rows = {normalize_relative_key(json.loads(line)["output_path"]): line for line in lines}
    return DeletedListing(str(header["source"]), rows)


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
