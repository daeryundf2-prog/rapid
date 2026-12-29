"""The log of the files and folders that exist on an extracted NTFS volume, as the files stage uses it.

``e01_native.ntfs_existing`` writes one JSON line per name next to the extraction root, with the keys of
the log of deleted files. It covers the volume, also what a limit kept from being extracted: the tree
says which files are there.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO

from .deleted_listing import is_extraction_root
from .log_index import LogIndex
from .stage_files import SYSTEM_DIR_NAME, normalize_relative_key

EXISTING_FILE_LOG_NAME = "existing_files.jsonl"
EXISTING_FILE_LOG_VERSION = "existing-files-v1"


def existing_log_path(stage: Path) -> Path:
    return stage / SYSTEM_DIR_NAME / EXISTING_FILE_LOG_NAME


class ExistingListing(LogIndex):
    """Finds the log row of an extracted file by its path below the extraction root."""

    def _keys(self, log: BinaryIO) -> Iterator[tuple[int, str]]:
        position = len(log.readline())
        for line in log:
            try:
                row = json.loads(line)
            except ValueError:
                break
            if not row.get("folder"):
                yield position, normalize_relative_key(row["output_path"])
            position += len(line)

    def __len__(self) -> int:
        return len(self._hashes)

    def find(self, relative_path: str) -> dict[str, object] | None:
        """The row of the file at ``relative_path``; ``None`` where the log has none or several files for it."""
        rows = [json.loads(line) for line in self.lines(normalize_relative_key(relative_path))]
        rows = [row for row in rows if row["output_path"] == relative_path] or rows
        return rows[0] if len({row["record"] for row in rows}) == 1 else None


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
