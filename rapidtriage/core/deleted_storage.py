"""What the log of deleted files says about files of an extracted tree: reused storage, and copies of deleted records."""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from .extraction_failures.deleted_listing import (
    CONTENT_PARTLY_REUSED,
    CONTENT_REUSED,
    deleted_log_path,
    is_extraction_root,
    load_deleted_listing,
)
from .extraction_failures.stage_files import normalize_relative_key


class _Listing(NamedTuple):
    reused: Mapping[str, str]
    still_indexed: Mapping[str, int]


def storage_reuse(path: Path) -> str:
    """``start`` when other files use the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    listing, key = _listing_of(path)
    return listing.reused.get(key, "") if listing else ""


def deleted_record_of(path: Path) -> int | None:
    """MFT record of the deleted file that ``path``, in the folder it was deleted from, is a copy of.

    WHY: a folder index of the evidence can still list a deleted file; it is then extracted there and in the deleted-file folder."""
    listing, key = _listing_of(path)
    return listing.still_indexed.get(key) if listing else None


def _listing_of(path: Path) -> tuple[_Listing | None, str]:
    for root in path.parents:
        if is_extraction_root(root):
            try:
                version = deleted_log_path(root.parent).stat().st_mtime_ns
            except OSError:
                continue
            return _load(root, version), normalize_relative_key(path.relative_to(root).as_posix())
    return None, ""


@lru_cache(maxsize=2)
def _load(root: Path, _version: int) -> _Listing:
    reused: dict[str, str] = {}
    still_indexed: dict[str, int] = {}
    for key, line in load_deleted_listing(root).rows.items():
        row = json.loads(line)
        if row["content"] in (CONTENT_REUSED, CONTENT_PARTLY_REUSED):
            reused[key] = "start" if row["content"] == CONTENT_REUSED or row.get("start_reused") else "part"
        if row.get("still_indexed"):
            still_indexed[key] = int(row["record"])
    return _Listing(reused, still_indexed)
