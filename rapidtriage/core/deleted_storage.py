"""Recovered deleted files whose storage other files use now, as the image extraction listed them."""

from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from .e01_native.output_names import DELETED_SWEEP_DIR
from .extraction_failures import extraction_stage_for_root
from .extraction_failures.stage_files import DELETED_REUSED_NAME, _load_json


def storage_reuse(path: Path) -> str:
    """``start`` when other files use the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
    if path.parent.name != DELETED_SWEEP_DIR:
        return ""
    stage = extraction_stage_for_root(path.parent.parent)
    if stage is None:
        return ""
    listing = stage / DELETED_REUSED_NAME
    try:
        version = listing.stat().st_mtime_ns
    except OSError:
        return ""
    return _reused(listing, version).get(path.name, "")


@lru_cache(maxsize=2)
def _reused(listing: Path, _version: int) -> dict[str, str]:
    rows = (_load_json(listing) or {}).get("files")
    return {
        str(row.get("name")): "start" if row.get("start_reused") else "part"
        for row in (rows if isinstance(rows, list) else ()) if isinstance(row, Mapping)
    }
