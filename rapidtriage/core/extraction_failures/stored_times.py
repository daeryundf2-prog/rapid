"""Times of FAT, exFAT and ISO 9660 files in an fls listing, as the volume stores them.

A listing alone gives the wall clock without a zone. For FAT and exFAT the extraction also reads the directory
entries of the image (``e01.fat_times``) and keeps their times here, with the offset exFAT records.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path

from ..filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .fat_listing import has_wall_clock
from .fls_listing import iter_fls_listing, listing_clock
from .stage_files import FLS_LISTING_NAME, extended_length_path

FAT_TIMES_NAME = "fat-listing-times.jsonl"


def write_fat_times(stage: Path, rows: Iterable[tuple[int, Mapping[str, str]]]) -> int:
    """Write ``(inode, times)`` rows for :func:`stored_listing_times`; returns their number."""
    path = stage / FAT_TIMES_NAME
    partial = path.with_name(path.name + ".tmp")
    count = 0
    with open(extended_length_path(partial), "w", encoding="utf-8") as handle:
        for inode, times in rows:
            handle.write(json.dumps({"inode": inode, **times}) + "\n")
            count += 1
    partial.replace(path)
    return count


def _fat_times(stage: Path) -> dict[int, dict[str, str]]:
    path = stage / FAT_TIMES_NAME
    if not path.is_file():
        return {}
    with open(extended_length_path(path), encoding="utf-8") as handle:
        return {int(row.pop("inode")): row for row in map(json.loads, handle)}


def stored_listing_times(stage: Path, inodes: Collection[int] | None = None) -> dict[int, dict[str, object]]:
    """Inode -> times and ``timezone`` of the regular files (of ``inodes``) when ``stage`` lists such a volume, else empty."""
    listing = stage / FLS_LISTING_NAME
    if not listing.is_file() or not listing_clock(listing):
        return {}
    exact = _fat_times(stage)
    found: dict[int, dict[str, object]] = {}
    for entry in iter_fls_listing(listing):
        if entry.is_regular and (inodes is None or entry.inode in inodes) and (entry.inode not in found or not entry.deleted):
            listed = entry.timestamps()
            times = exact.get(entry.inode) or {key: text for key, text in listed.items() if text}
            zone = UNDECLARED_WALL_CLOCK_TIMEZONE if has_wall_clock(times) else ""
            found[entry.inode] = {**dict.fromkeys(listed), **times, "timezone": zone}
    return found
