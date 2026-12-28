"""The log of the files and folders that exist on an extracted NTFS volume, as the files stage uses it.

``e01_native.ntfs_existing`` writes one JSON line per name next to the extraction root, with the keys of
the log of deleted files. It covers the volume, also what a limit kept from being extracted: the tree
says which files are there.
"""

from __future__ import annotations

import json
from array import array
from bisect import bisect_left
from contextlib import nullcontext
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO

from .deleted_listing import is_extraction_root
from .stage_files import SYSTEM_DIR_NAME, normalize_relative_key

EXISTING_FILE_LOG_NAME = "existing_files.jsonl"
EXISTING_FILE_LOG_VERSION = "existing-files-v1"

_HASH_MASK = (1 << 64) - 1
_POSITION_BITS = 48


def existing_log_path(stage: Path) -> Path:
    return stage / SYSTEM_DIR_NAME / EXISTING_FILE_LOG_NAME


class ExistingListing:
    """Finds the log row of an extracted file by its path below the extraction root.

    WHY: a volume can hold a million files; this keeps a hash and a byte offset (16 bytes) per file
    and reads the row from the log."""

    def __init__(self, log: BinaryIO | None) -> None:
        self._log = log
        self._path = Path(log.name) if log is not None else None
        packed: list[int] = []
        position = len(log.readline()) if log is not None else 0
        for line in log or ():
            try:
                row = json.loads(line)
            except ValueError:
                break
            if not row.get("folder"):
                key = hash(normalize_relative_key(row["output_path"])) & _HASH_MASK
                packed.append(key << _POSITION_BITS | position)
            position += len(line)
        packed.sort()
        self._hashes = array("Q", (item >> _POSITION_BITS for item in packed))
        self._positions = array("Q", (item & ((1 << _POSITION_BITS) - 1) for item in packed))

    def __len__(self) -> int:
        return len(self._hashes)

    def find(self, relative_path: str) -> dict[str, object] | None:
        """The row of the file at ``relative_path``; ``None`` where the log has none or several files for it."""
        if self._path is None:
            return None
        key = normalize_relative_key(relative_path)
        wanted = hash(key) & _HASH_MASK
        first = bisect_left(self._hashes, wanted)
        if first == len(self._hashes) or self._hashes[first] != wanted:
            return None
        with nullcontext(self._log) if self._log is not None else self._path.open("rb") as log:
            rows = self._rows(log, key, first)
        rows = [row for row in rows if row["output_path"] == relative_path] or rows
        return rows[0] if len({row["record"] for row in rows}) == 1 else None

    def _rows(self, log: BinaryIO, key: str, index: int) -> list[dict[str, object]]:
        rows, wanted = [], self._hashes[index]
        while index < len(self._hashes) and self._hashes[index] == wanted:
            log.seek(self._positions[index])
            row = json.loads(log.readline())
            if normalize_relative_key(row["output_path"]) == key:
                rows.append(row)
            index += 1
        return rows

    def close(self) -> None:
        """Let go of the log file, which Windows cannot replace while it is open; a later ``find`` opens it for itself."""
        if self._log is not None:
            self._log.close()
            self._log = None


def open_existing_listing(root: Path) -> ExistingListing:
    """The log of the extraction ``root``; empty when none was written."""
    path = existing_log_path(root.parent)
    if not is_extraction_root(root) or not path.is_file():
        return ExistingListing(None)
    log = path.open("rb")
    try:
        header = json.loads(log.readline() or b"{}")
        log.seek(0)
        if header.get("log") == EXISTING_FILE_LOG_VERSION:
            return ExistingListing(log)
    except ValueError:
        pass
    log.close()
    return ExistingListing(None)


def folder_exists(root: Path, folder: Path) -> bool | None:
    """Whether ``folder`` of the extracted tree ``root`` is a folder of the volume; ``None`` when no log was written.

    WHY: recovered deleted files of the evidence can be the only reason that a folder is in the tree."""
    folders = _folders_of(root)
    return None if folders is None else normalize_relative_key(folder.relative_to(root).as_posix()) in folders


def folder_times(root: Path, folder: Path) -> tuple[str | None, str | None]:
    """Creation and modification time the volume keeps for ``folder`` of the extracted tree ``root``; ``None`` where unknown."""
    return (_folders_of(root) or {}).get(normalize_relative_key(folder.relative_to(root).as_posix()), (None, None))


def renamed_outputs(root: Path) -> dict[str, str] | None:
    """Casefolded volume path of each file and folder the extraction ``root`` wrote under another name, with that
    path below ``root``; ``None`` when no log was written."""
    path = existing_log_path(root.parent)
    if not is_extraction_root(root) or not path.is_file():
        return None
    written = path.stat()
    return _renamed_outputs(path, (written.st_mtime_ns, written.st_ino))


@lru_cache(maxsize=1)
def _renamed_outputs(path: Path, _version: tuple[int, int]) -> dict[str, str] | None:
    with path.open("rb") as log:
        if json.loads(log.readline() or b"{}").get("log") != EXISTING_FILE_LOG_VERSION:
            return None
        rows = (json.loads(line) for line in log)
        return {str(row["source_path"]).casefold(): row["output_path"] for row in rows if row.get("source_path", row["output_path"]) != row["output_path"]}


def _folders_of(root: Path) -> dict[str, tuple[str | None, str | None]] | None:
    path = existing_log_path(root.parent)
    if not is_extraction_root(root) or not path.is_file():
        return None
    written = path.stat()
    return _existing_folders(path, (written.st_mtime_ns, written.st_ino))


@lru_cache(maxsize=1)
def _existing_folders(path: Path, _version: tuple[int, int]) -> dict[str, tuple[str | None, str | None]] | None:
    with path.open("rb") as log:
        if json.loads(log.readline() or b"{}").get("log") != EXISTING_FILE_LOG_VERSION:
            return None
        rows = (json.loads(line) for line in log if b'"folder": true' in line)
        return {
            normalize_relative_key(row["output_path"]): (row.get("created"), row.get("modified")) for row in rows if row.get("folder")
        }
