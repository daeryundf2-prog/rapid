"""App-data stores (SQLite/LevelDB/ESE) under ``Users/*/AppData`` no provider claims (N11).

Every built-in provider's covered paths are declared in ``collect_plan.WINDOWS_TARGETS``
(glob patterns such as ``Users/*/AppData/Local/*/*/User Data/*/History``); this walks
``Users/*/AppData`` once, bounded by depth and entry count, and counts files whose
extension marks a structured store (SQLite/LevelDB/ESE) but whose path matches none of
those declared patterns, so a new scan never double-counts a path a provider already
parses.
"""

from __future__ import annotations

import fnmatch
import os
from pathlib import Path

from .collect_plan import WINDOWS_TARGETS
from .evidence_volumes import windows_volumes
from .link_safe_walk import lstat_is_link

__all__ = ["scan_unclaimed_app_data"]

STORE_EXTENSIONS = frozenset({".sqlite", ".sqlite3", ".db", ".ldb", ".edb"})
MAX_SCAN_ENTRIES = 20000
MAX_SCAN_DEPTH = 10

# WHY: evidence of what a provider already claims is collect_plan's own declared glob targets.
_DECLARED_APPDATA_GLOBS: tuple[str, ...] = tuple(
    target.relative_path for target in WINDOWS_TARGETS if target.kind == "glob" and "AppData" in target.relative_path
)


def _is_claimed(rel_posix: str) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pattern) for pattern in _DECLARED_APPDATA_GLOBS)


def _is_link(path: str) -> bool:
    try:
        return lstat_is_link(path)
    except OSError:
        return False


def _app_folder(parts: tuple[str, ...]) -> str | None:
    """The vendor/app directory right under ``AppData/Local|Roaming|LocalLow``."""
    try:
        index = parts.index("AppData")
    except ValueError:
        return None
    if len(parts) <= index + 2:
        return None
    return parts[index + 2]


def scan_unclaimed_app_data(
    root: Path, *, max_entries: int = MAX_SCAN_ENTRIES, max_depth: int = MAX_SCAN_DEPTH
) -> dict[str, int]:
    """``{app folder: unclaimed store count}`` under ``Users/*/AppData`` of every volume in ``root``.

    Bounded: stops once ``max_entries`` files have been looked at, and does not
    descend past ``max_depth`` path segments below the volume. ``{}`` when
    no volume holds a ``Users`` folder.
    """
    counts: dict[str, int] = {}
    scanned = 0
    walks = ((volume.path, entry) for volume in windows_volumes(Path(root)) for entry in os.walk(volume.path / "Users"))
    for volume, (dirpath, dirnames, filenames) in walks:
        rel_dir = Path(dirpath).relative_to(volume)
        if len(rel_dir.parts) >= max_depth:
            dirnames[:] = []
            continue
        # WHY: a link such as ``Local\\Application Data`` repeats another folder and is no further store of the evidence.
        dirnames[:] = [name for name in dirnames if not _is_link(os.path.join(dirpath, name))]
        for name in filenames:
            if scanned >= max_entries:
                return counts
            scanned += 1
            ext = os.path.splitext(name)[1].lower()
            if ext not in STORE_EXTENSIONS:
                continue
            rel = rel_dir / name
            if _is_claimed(rel.as_posix()):
                continue
            app = _app_folder(rel.parts)
            if not app:
                continue
            counts[app] = counts.get(app, 0) + 1
    return counts
