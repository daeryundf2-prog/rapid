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
from pathlib import Path

from ..evidence_text import JSON_ERRORS
from .stage_files import (
    DELETED_POSSIBLY_REUSED_NAME,
    DELETED_SWEEP_DIR,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    SYSTEM_DIR_NAME,
    _load_json,
    _write_json,
    extended_length_path,
    normalize_relative_key,
)

DELETED_FILE_LOG_NAME = "deleted_files.jsonl"
DELETED_FILE_LOG_VERSION = "deleted-files-v2"
_LOG_WITHOUT_NAME_TIMES = "deleted-files-v1"
"""Its rows have ``name_times`` only where the $STANDARD_INFORMATION times were reset; a row without them says nothing of the name."""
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
    names_compared: bool = True
    """Whether a row without ``name_times`` means that the times of the file name are those of the row."""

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
    with log.open(encoding="utf-8") as lines:
        header = json.loads(next(lines, "{}"))
        if header.get("log") not in (DELETED_FILE_LOG_VERSION, _LOG_WITHOUT_NAME_TIMES):
            return DeletedListing()
        # WHY: a parsed row takes about three times the memory of its JSONL line, and a volume can hold a million.
        rows = {normalize_relative_key(json.loads(line)["output_path"]): line for line in lines}
    return DeletedListing(str(header["source"]), rows, names_compared=header["log"] == DELETED_FILE_LOG_VERSION)


def write_possibly_reused(stage: Path, rows: list[dict[str, object]]) -> None:
    """Keep, for the collectors, the recovered deleted files of a FAT volume on whose clusters another deleted file may have
    written later (``name`` in the deleted-file folder); the log of an NTFS volume says so in its own rows."""
    (stage / DELETED_POSSIBLY_REUSED_NAME).unlink(missing_ok=True)
    if rows:
        _write_json(stage / DELETED_POSSIBLY_REUSED_NAME, {"files": rows})


def load_possibly_reused(stage: Path) -> frozenset[str]:
    """Keys, like those of :func:`load_deleted_listing`, of the files :func:`write_possibly_reused` kept."""
    rows = (_load_json(stage / DELETED_POSSIBLY_REUSED_NAME) or {}).get("files")
    return frozenset(
        normalize_relative_key(f"{DELETED_SWEEP_DIR}/{row['name']}") for row in (rows if isinstance(rows, list) else ()) if isinstance(row, Mapping)
    )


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
