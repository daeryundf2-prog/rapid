"""The entry log of the built-in FAT, exFAT and UDF reader, as the files stage uses it.

``e01_native.fat_extraction`` writes one JSON line per directory entry next to the extraction root. The
extracted copies alone do not say which files were deleted, and carry their times only as read in this
PC's time zone; the log has both as the volume stores them.
"""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Iterator, Mapping
from pathlib import Path

from .stage_files import (
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    normalize_relative_key,
)

SYSTEM_DIR_NAME = "_system"
FAT_ENTRY_LOG_NAME = "fat_entries.jsonl"
STATUS_ALLOCATED = "allocated"
STATUS_RECOVERED = "deleted-assumed"
STATUS_EARLIER_STATE = "deleted-earlier-state"
"""Recovered from an older state a write-once disc records: neither content nor place is assumed."""
STATUS_OVERWRITTEN = "deleted-overwritten"
STATUS_LOCATION_LOST = "deleted-location-lost"
STATUS_FOREIGN = "deleted-earlier-format"
STATUS_MOVED = "deleted-moved"
CONTENT_LOST_STATUSES = frozenset({STATUS_OVERWRITTEN, STATUS_LOCATION_LOST, STATUS_FOREIGN})
"""Deleted files without an ``output_path``; ``listed_path`` is where a recovered copy would be."""
FAT_ENTRY_SOURCE_ID = "fat-directory-entry"

_LISTING_TIMES = {"modified": "mtime", "accessed": "atime", "created": "crtime"}


def _entry_log(root: Path) -> Path | None:
    if root.name not in (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES):
        return None
    log = root.parent / SYSTEM_DIR_NAME / FAT_ENTRY_LOG_NAME
    return log if log.is_file() else None


def iter_fat_entries(root: Path) -> Iterator[dict[str, object]]:
    """Every row of the entry log of the extraction ``root``; none when a FAT reader did not write it."""
    log = _entry_log(root)
    if log is None:
        return
    with log.open(encoding="utf-8") as lines:
        for line in lines:
            yield json.loads(line)


def load_fat_listing(root: Path) -> dict[str, str]:
    """The log line of each file written below ``root``, by ``normalize_relative_key`` of its path.

    WHY: a parsed row takes about three times the memory of its line, and a card can hold a million files."""
    log = _entry_log(root)
    if log is None:
        return {}
    with log.open(encoding="utf-8") as lines:
        return {
            normalize_relative_key(output_path): line for line in lines if (output_path := json.loads(line).get("output_path"))
        }


def fat_entry_times(row: Mapping[str, object]) -> dict[str, str]:
    """The stored times under the names of an fls listing: UTC where the volume records an offset, else the
    wall clock as stored."""
    times = {}
    for name, key in _LISTING_TIMES.items():
        text = row.get(name)
        if isinstance(text, str):
            moment = dt.datetime.fromisoformat(text)
            times[key] = text if moment.tzinfo is None else moment.astimezone(dt.timezone.utc).isoformat()
    return times


def has_wall_clock(times: Mapping[str, str]) -> bool:
    """Whether any of ``fat_entry_times`` has no UTC offset."""
    return any(dt.datetime.fromisoformat(text).tzinfo is None for text in times.values())
