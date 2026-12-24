"""Recovered deleted files whose storage other files have taken since: as the image extraction listed them, or by their own end."""

from __future__ import annotations

import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from . import collection_index
from .e01_native.output_names import DELETED_SWEEP_DIR
from .extraction_failures import extraction_stage_for_root
from .extraction_failures.stage_files import DELETED_REUSED_NAME, _load_json

STORAGE_REUSED_FLAG = "signature-mismatch-class:storage-reused"
_END_MARKS = {
    ".png": b"\x00\x00\x00\x00IEND\xaeB`\x82",
    ".jpg": b"\xff\xd9",
    ".jpeg": b"\xff\xd9",
    ".pdf": b"%%EOF",
}
_NOT_TOLD_BY_THE_END = frozenset({"windows-pe", "zero-filled", "mostly-zero", "high-entropy-binary", "binary-unknown"})


def header_of_another_file(path: Path, detected_kind: str) -> bool:
    """Whether the header of a recovered deleted file, of ``detected_kind`` and not of its extension, was written there later by another file.

    WHY: when the MFT record of that later file is gone too, only the content tells: it still ends as its extension says.
    A program keeps its finding, since one can be put in front of a picture on purpose, and bytes of no known kind name no other file."""
    if storage_reuse(path) == "start":
        return True
    mark = _END_MARKS.get(path.suffix.lower())
    if mark is None or path.parent.name != DELETED_SWEEP_DIR or detected_kind in _NOT_TOLD_BY_THE_END:
        return False
    try:
        with collection_index.open_content(path) as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(handle.tell() - len(mark) - 2, 0))
            return handle.read().rstrip(b"\r\n").endswith(mark)
    except OSError:
        return False


def storage_reuse(path: Path) -> str:
    """``start`` when other files have taken the first cluster of the deleted file ``path`` was recovered from, ``part`` when only a later one, else ``""``."""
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
