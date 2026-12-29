"""What the log of deleted files says about files of an extracted tree: reused storage, and copies of deleted records."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from .extraction_failures.deleted_listing import (
    CONTENT_PARTLY_REUSED,
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    PATH_COMPLETE,
    DeletedRows,
    deleted_log_path,
    is_extraction_root,
    load_deleted_listing,
)
from .extraction_failures.stage_files import DELETED_SWEEP_DIR, normalize_relative_key


class RecycledFile(NamedTuple):
    """A recovered deleted file that was in the Recycle Bin, by the path the log gives it."""

    output_path: str
    parts: tuple[str, ...]
    content: str
    record: int
    complete_path: bool

    def bin_entry(self) -> tuple[str, str, bool]:
        """``(SID, name in the bin, whether the file was in a recycled folder of that name)``; the SID is empty when its folder is not known."""
        at = next(index for index, part in enumerate(self.parts) if _is_bin_name(part))
        before = self.parts[at - 1] if at else ""
        return before if before.upper().startswith("S-1-") else "", self.parts[at], at < len(self.parts) - 1


class _Listing(NamedTuple):
    rows: DeletedRows
    any_in_place: bool
    recycled: Mapping[str, RecycledFile]


def storage_reuse(path: Path) -> str:
    """``start`` when other files use the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    listing, key = _listing_of(path)
    line = listing.rows.get(key) if listing else None
    row = json.loads(line) if line is not None else {"content": ""}
    if row["content"] not in (CONTENT_REUSED, CONTENT_PARTLY_REUSED):
        return ""
    return "start" if row["content"] == CONTENT_REUSED or row.get("start_reused") else "part"


def deleted_record_of(path: Path) -> int | None:
    """MFT record of the deleted file that ``path``, in the folder it was deleted from, is a copy of.

    WHY: a folder index of the evidence can still list a deleted file, which is then extracted there and in the deleted-file
    folder; Sleuth Kit writes every deleted file to its old path."""
    listing, key = _listing_of(path)
    if listing is None or key.startswith(f"{DELETED_SWEEP_DIR}/"):
        return None
    line = listing.rows.get(key)
    return int(json.loads(line)["record"]) if line is not None else None


def holds_only_deleted_files(folder: Path) -> bool:
    """Whether every file below ``folder`` is a copy of a deleted record; false for a folder without files."""
    listing, _key = _listing_of(folder / "x")
    if listing is None or not listing.any_in_place:
        return False
    found = False
    for base, _folders, names in os.walk(folder):
        for name in names:
            if deleted_record_of(Path(base, name)) is None:
                return False
            found = True
    return found


def recycled_files(volume: Path) -> Mapping[str, RecycledFile]:
    """The recovered deleted files of ``volume`` that were in the Recycle Bin, by ``normalize_relative_key`` of their path below it."""
    listing, _key = _listing_of(volume / DELETED_SWEEP_DIR)
    return listing.recycled if listing else {}


def deleted_content(path: Path) -> str:
    """The log's word (``CONTENT_*``) on the content of a deleted ``$I`` or ``$R`` file; ``""`` for a file that is not deleted.

    A file of the deleted-file folder that no log describes is ``unknown``."""
    listing, key = _listing_of(path)
    if listing and key in listing.recycled:
        return listing.recycled[key].content
    return CONTENT_UNKNOWN if path.parent.name == DELETED_SWEEP_DIR else ""


def _is_bin_name(part: str) -> bool:
    lowered = part.lower()
    return lowered[:2] in ("$i", "$r") and lowered != "$recycle.bin"


def _listing_of(path: Path) -> tuple[_Listing | None, str]:
    for root in path.parents:
        if is_extraction_root(root):
            try:
                written = deleted_log_path(root.parent).stat()
            except OSError:
                continue
            return _load(root, (written.st_mtime_ns, written.st_ino)), normalize_relative_key(path.relative_to(root).as_posix())
    return None, ""


@lru_cache(maxsize=2)
def _load(root: Path, _version: tuple[int, int]) -> _Listing:
    rows, any_in_place = load_deleted_listing(root).rows, False
    rows.close()
    recycled: dict[str, RecycledFile] = {}
    for key, line in rows.entries():
        row = json.loads(line)
        any_in_place = any_in_place or not key.startswith(f"{DELETED_SWEEP_DIR}/")
        parts = tuple(str(row.get("source_path") or "").split("/"))
        if row.get("written", True) and any(map(_is_bin_name, parts)):
            recycled[key] = RecycledFile(str(row["output_path"]), parts, str(row["content"]), int(row["record"]), row.get("path_state") == PATH_COMPLETE)
    return _Listing(rows, any_in_place, recycled)
