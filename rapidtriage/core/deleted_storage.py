"""Recovered deleted files whose storage other files use now, as the log of the image extraction says."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from .extraction_failures.deleted_listing import (
    CONTENT_PARTLY_REUSED,
    CONTENT_REUSED,
    deleted_log_path,
    is_extraction_root,
    load_deleted_listing,
)
from .extraction_failures.stage_files import normalize_relative_key


def storage_reuse(path: Path) -> str:
    """``start`` when other files use the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    for root in path.parents:
        if is_extraction_root(root):
            try:
                version = deleted_log_path(root.parent).stat().st_mtime_ns
            except OSError:
                continue
            return _reused(root, version).get(normalize_relative_key(path.relative_to(root).as_posix()), "")
    return ""


@lru_cache(maxsize=2)
def _reused(root: Path, _version: int) -> dict[str, str]:
    reused: dict[str, str] = {}
    for key, line in load_deleted_listing(root).rows.items():
        row = json.loads(line)
        if row["content"] in (CONTENT_REUSED, CONTENT_PARTLY_REUSED):
            reused[key] = "start" if row["content"] == CONTENT_REUSED or row.get("start_reused") else "part"
    return reused
