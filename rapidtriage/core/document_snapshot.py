"""Record which file revision supplied a collected document's text."""

from __future__ import annotations

from pathlib import Path
from stat import S_ISREG
from typing import NamedTuple


class DocumentSnapshot(NamedTuple):
    path: str
    body: str
    error: str | None
    revision: str | None


def candidate_file_revision(path: Path) -> str | None:
    if not path.is_absolute():
        return None
    try:
        info = path.stat()
    except (OSError, ValueError):
        return None
    if not S_ISREG(info.st_mode):
        return None
    return ":".join(map(str, (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)))
