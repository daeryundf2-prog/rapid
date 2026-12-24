"""Match extracted files to their fls listing rows."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from .fls_listing import FlsEntry
from .stage_files import extended_length_path, normalize_relative_key

# --------------------------------------------------------------------------
# Extracted path <-> inode matching
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ExtractedFile:
    relative_path: str
    size: int | None = None


def iter_extracted_files(root: Path) -> Iterator[ExtractedFile]:
    """Walk an extraction root with ``os.scandir`` (sizes come free on Windows)."""
    root_text = extended_length_path(root)
    pending: list[tuple[str, str]] = [(root_text, "")]
    while pending:
        current, prefix = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    relative = f"{prefix}/{entry.name}" if prefix else entry.name
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append((entry.path, relative))
                            continue
                        if not entry.is_file(follow_symlinks=False):
                            continue
                        size = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        size = None
                    yield ExtractedFile(relative, size)
        except OSError:
            continue


def is_deleted_file(entry: FlsEntry) -> bool:
    """A deleted name whose record is known; ``tsk_recover -e`` writes the content of only these."""
    return entry.meta_type == "r" and entry.inode > 0 and not entry.is_ads and (entry.deleted or entry.is_orphan)


def lossy_name_pattern(key: str) -> re.Pattern[str]:
    # TSK replaces each unrepresentable UTF-16 unit with '?'; a surrogate pair
    # may become one or two '?'.
    parts = [re.escape(part) for part in key.split("?")]
    return re.compile("^" + ".{1,2}".join(parts) + "$", re.DOTALL)


def match_extracted_to_listing(
    extracted: Iterable[ExtractedFile],
    entries: Sequence[FlsEntry],
) -> tuple[dict[str, tuple[FlsEntry, str]], list[ExtractedFile]]:
    """Map extracted relative paths to fls rows.

    Tiers, in order of precision:

    1. ``path-exact`` - NFC+casefold relative path equals the decoded fls name.
    2. ``path-wildcard`` - the fls name is lossy (``?`` from the ANSI code
       page) and is the unique regex match among unmatched rows with the same
       component count.
    3. ``parent-size`` - the extracted file's parent directory maps (via the
       directory correspondence learned from tiers 1-2) to an fls directory in
       which exactly one unmatched row has the same ``$DATA`` size.

    Only non-deleted, non-ADS regular rows are candidates (``tsk_recover -e``
    writes deleted files into the same tree; a deleted file whose path equals an
    allocated one can have different content). A conflicting known size at
    a reused path disqualifies the match. Equal sizes alone cannot distinguish versions.
    """
    candidates = [entry for entry in entries if entry.is_allocated_file and not entry.is_ads]
    by_key: dict[str, list[FlsEntry]] = {}
    for entry in candidates:
        by_key.setdefault(normalize_relative_key(entry.name_hint), []).append(entry)

    matches: dict[str, tuple[FlsEntry, str]] = {}
    used: set[int] = set()
    unmatched: list[ExtractedFile] = []
    deleted_paths = {normalize_relative_key(entry.name_hint) for entry in entries if entry.deleted and entry.is_regular}
    recovered_paths = {normalize_relative_key(entry.name_hint) for entry in entries if is_deleted_file(entry)}
    conflicts: list[ExtractedFile] = []
    for item in extracted:
        key = normalize_relative_key(item.relative_path)
        rows = by_key.get(key)
        if rows and key in deleted_paths and item.size is not None:
            rows = [row for row in rows if row.size == item.size]
            if not rows:
                # A deleted version can overwrite the allocated export. Keep
                # it out of all inference tiers, including parent-size.
                conflicts.append(item)
                continue
        if rows:
            choice = next((row for row in rows if id(row) not in used), rows[0])
            used.add(id(choice))
            matches[item.relative_path] = (choice, "path-exact")
        elif key in recovered_paths:
            # WHY: the tiers below infer an existing evidence file from its size; this path is known to be a deleted one.
            conflicts.append(item)
        else:
            unmatched.append(item)

    lossy_rows = [entry for entry in candidates if entry.name_lossy and id(entry) not in used]
    if unmatched and lossy_rows:
        buckets: dict[int, list[tuple[re.Pattern[str], FlsEntry]]] = {}
        for entry in lossy_rows:
            key = normalize_relative_key(entry.name_hint)
            buckets.setdefault(key.count("/"), []).append((lossy_name_pattern(key), entry))
        still: list[ExtractedFile] = []
        for item in unmatched:
            key = normalize_relative_key(item.relative_path)
            hits = [entry for pattern, entry in buckets.get(key.count("/"), ()) if id(entry) not in used and pattern.match(key)]
            if len(hits) == 1:
                used.add(id(hits[0]))
                matches[item.relative_path] = (hits[0], "path-wildcard")
            else:
                still.append(item)
        unmatched = still

    if unmatched:
        dir_map: dict[str, str] = {}
        for rel, (entry, _method) in matches.items():
            ext_parent = normalize_relative_key(rel).rpartition("/")[0]
            fls_parent = normalize_relative_key(entry.name_hint).rpartition("/")[0]
            dir_map.setdefault(ext_parent, fls_parent)
        leftovers: dict[tuple[str, int | None], list[FlsEntry]] = {}
        for entry in candidates:
            if id(entry) in used:
                continue
            parent = normalize_relative_key(entry.name_hint).rpartition("/")[0]
            leftovers.setdefault((parent, entry.size), []).append(entry)
        still = []
        for item in unmatched:
            ext_parent = normalize_relative_key(item.relative_path).rpartition("/")[0]
            fls_parent = dir_map.get(ext_parent)
            if fls_parent is None or item.size is None:
                still.append(item)
                continue
            pool = [entry for entry in leftovers.get((fls_parent, item.size), ()) if id(entry) not in used]
            if len(pool) == 1:
                used.add(id(pool[0]))
                matches[item.relative_path] = (pool[0], "parent-size")
            else:
                still.append(item)
        unmatched = still
    return matches, unmatched + conflicts
