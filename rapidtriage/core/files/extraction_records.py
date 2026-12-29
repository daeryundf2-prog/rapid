"""What the extraction of an image recorded about the files of its tree: their original times and whether they were deleted.

The file list and the rows of the collectors take a file's times from here, so every row of one file agrees.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ..extraction_failures import (
    CONTENT_REUSED,
    DELETED_SWEEP_DIR,
    extraction_stage_for_root,
    is_extraction_root,
    load_deleted_listing,
    load_extraction_inode_index,
    load_fat_listing,
    normalize_relative_key,
    open_existing_listing,
)
from ..models import FileCandidate
from .candidates import (
    apply_deleted_file,
    apply_existing_file,
    apply_fat_entry,
    apply_listing_times,
    fat_listing_times,
    load_listing_time_index,
    logged_times,
    mark_unlisted_deleted_file,
    sync_deletion_state,
)


class ExtractionRecords:
    """The records beside the extracted tree ``root``; all empty for a folder that is no such tree."""

    def __init__(self, root: Path) -> None:
        # WHY: provenance: image extractions carry sidecars (inode map, long-path/zero-byte/ADS recoveries)
        # written by the extraction gap stage; plain folders do not.
        extracted = extraction_stage_for_root(root) is not None
        self.root = root
        self.inodes = load_extraction_inode_index(root) if extracted else {}
        self.listing_times = load_listing_time_index(root) if extracted else {}
        self.fat_rows = load_fat_listing(root)
        self.deleted = load_deleted_listing(root)
        self.existing = open_existing_listing(root)

    def times(self, relative: str) -> dict[str, object] | None:
        """The times recorded for the file at ``relative`` below the root, as ``apply_listing_times`` takes them.

        From the record :meth:`apply` uses; ``None`` when none has the file."""
        key = normalize_relative_key(relative)
        if key in self.fat_rows:
            return fat_listing_times(json.loads(self.fat_rows[key]))
        deleted_line = self.deleted.rows.get(key)
        if deleted_line is not None:
            return logged_times(self.deleted_row(deleted_line))
        existing = None if key.startswith(f"{DELETED_SWEEP_DIR}/") else self.existing.find(relative)
        if existing is not None:
            return logged_times(existing)
        inode = self.inodes.get(key)
        return (self.listing_times.get(inode) if inode is not None else None) or None

    def apply(self, candidate: FileCandidate, key: str, relative: str) -> None:
        """Give ``candidate`` what was recorded about the file at ``relative`` (normalized: ``key``) below the root."""
        inode = self.inodes.get(key)
        listing = self.listing_times.get(inode) if inode is not None else None
        if inode is not None:
            candidate.recovery["mft_ref"] = inode
            if listing:
                apply_listing_times(candidate, listing)
        fat_line, deleted_line = self.fat_rows.get(key), self.deleted.rows.get(key)
        if fat_line is not None:
            apply_fat_entry(candidate, json.loads(fat_line))
        elif deleted_line is not None:
            apply_deleted_file(candidate, self.deleted_row(deleted_line), self.deleted.source, written=True)
        elif key.startswith(f"{DELETED_SWEEP_DIR}/") and is_extraction_root(self.root):
            mark_unlisted_deleted_file(candidate)
        elif (existing := self.existing.find(relative)) is not None:
            apply_existing_file(candidate, existing)
        elif self.deleted.covers_volume:
            candidate.is_deleted = key in self.deleted.ambiguous
            sync_deletion_state(candidate)
            if candidate.is_deleted:
                candidate.recovery["mft_ref_candidates"] = list(self.deleted.ambiguous[key])

    def close(self) -> None:
        """Let go of the log files, which Windows cannot replace while they are open; a later look-up opens them again."""
        self.deleted.rows.close()
        self.existing.close()

    def deleted_row(self, line: bytes) -> dict[str, Any]:
        """The log row of a deleted file, with the times and zone an ``fls`` extraction read from the volume itself."""
        row = json.loads(line)
        # WHY: a record another file uses now has that file's times, not those of the deleted evidence file.
        own = not self.deleted.covers_volume and row["content"] != CONTENT_REUSED
        times: Mapping[str, object] | None = self.listing_times.get(row["record"]) if own else None
        if times:
            row.update(
                created=times["crtime"],
                modified=times["mtime"],
                changed=times["ctime"],
                accessed=times["atime"],
                timezone=times.get("timezone"),
            )
        return row
