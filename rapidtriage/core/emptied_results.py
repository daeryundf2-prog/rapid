"""Which results of a run were written again without the small pictures in them, for a case file that leaves the copies of evidence out.

WHY: provenance: the case DB, the run summary and the audit record the content of the results as the run wrote them. The list beside them says,
for each file that was written again, what it held before, so that a file that changed in any other way still counts as changed."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

EMPTIED_NAME = "rapidtriage-emptied-results.json"


def read_emptied(folder: Path) -> Mapping[str, Mapping[str, str]]:
    """``files``: the SHA-256 of a file now and before, by its path below the folder of the run; ``marks`` and
    ``rows``: the same for the content mark of a row output and for the SHA-256 of a whole row."""
    path = folder / EMPTIED_NAME
    try:
        found = os.stat(path)
        return _read(str(path), found.st_size, found.st_mtime_ns)
    except OSError:
        return {}


@lru_cache(maxsize=64)
def _read(path: str, _size: int, _mtime_ns: int) -> Mapping[str, Mapping[str, str]]:
    try:
        payload = json.loads(Path(path).read_bytes())
    except (OSError, ValueError, RecursionError):
        return {}
    if not isinstance(payload, Mapping):
        return {}
    return {name: value for name in ("files", "marks", "rows") if isinstance(value := payload.get(name), Mapping)}


def mark_before(path: Path, mark: str) -> str:
    """The content mark that the row output at ``path`` had when the run wrote it."""
    return _before(path, "marks", mark)


def sha256_before(path: Path, digest: str) -> str:
    """The SHA-256 that the result at ``path`` had when the run wrote it."""
    return _before(path, "files", digest)


def row_sha256_before(path: Path, digest: str) -> str:
    """The SHA-256 that a row of the output at ``path`` had when the run wrote it."""
    return _before(path, "rows", digest)


def is_row(path: Path, now: str, recorded: object) -> bool:
    """Whether the row with the SHA-256 ``now``, read from the output at ``path``, is the one that was recorded.

    WHY: provenance: the case DB, the notes and the bookmarks keep the SHA-256 of the row as the run wrote it. Only a row that is, in every other
    value, the one that the export wrote has the SHA-256 that the list names, so a row that was changed afterwards does not fit."""
    return now == recorded or bool(recorded) and row_sha256_before(path, now) == recorded


def _before(path: Path, kind: str, now: str) -> str:
    # WHY: format: a row output lies in the folder of the run or in ``artifacts`` below it.
    for folder in (path.parent, path.parent.parent):
        if before := read_emptied(folder).get(kind, {}).get(now):
            return str(before)
    return now
