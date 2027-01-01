"""The files of a folder that was moved to the Recycle Bin, found from its ``$I`` record."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from .client_waiting import raise_if_client_gone
from .content_signatures import SWEPT_RECYCLE_INDEX_NAME
from .deleted_storage import (
    RecycledFile,
    deleted_content,
    deleted_record_of,
    recycled_files,
)
from .extraction_failures import (
    DELETED_SWEEP_DIR,
    EXTRACTION_FAILURES_NAME,
    is_extraction_root,
    load_incomplete_copy_index,
    normalize_relative_key,
)
from .extraction_failures.deleted_listing import deleted_log_path
from .link_safe_walk import WalkStats, iter_files_no_links, lstat_is_link

RECYCLE_BIN_NAME = "$recycle.bin"
INCOMPLETE_COPY = "incomplete-copy"


class RecycledFolder(NamedTuple):
    files: tuple[tuple[str, Path], ...]
    """The path of each file below the folder, and where its copy is."""
    recovered: bool
    """WHY: evidence: the folder is gone from the bin, so these are only the files of it that could be recovered."""
    skipped: int
    """WHY: evidence: links and folders that could not be listed; what is behind them is not in ``files``."""


class RecycledFolderUnclear(LookupError):
    """Two users deleted a folder of this name, and nothing says whose the record is."""


def recycled_folder(index: Path) -> RecycledFolder:
    """The ``$R`` folder beside ``index``, or else the recovered files that were in it."""
    swept = SWEPT_RECYCLE_INDEX_NAME.fullmatch(index.name) if index.parent.name == DELETED_SWEEP_DIR else None
    name = f"$R{(swept[1] if swept else index.name)[2:]}"
    if swept is None:
        folder = index.with_name(name)
        if folder.is_dir():
            if lstat_is_link(folder):
                return RecycledFolder((), False, 1)
            live = _live_folder(folder, (_written(folder), *_logs_written(_volume_of(index))))
            if live is not None and live.skipped:
                # WHY: evidence: a folder that could not be listed now may be the next time.
                _live_folder.cache_clear()
            if live is not None:
                return live
    return RecycledFolder(_recovered(index, name, swept=swept is not None), True, 0)


def content_state(file: Path) -> str:
    """What is known of the content of ``file``: a word of the deletion log (``CONTENT_*``), ``incomplete-copy``, or ``""``."""
    # WHY: provenance: a folder of the evidence can have the name of an extraction folder.
    for volume in filter(is_extraction_root, file.parents):
        if normalize_relative_key(file.relative_to(volume).as_posix()) in _incomplete(volume, _logs_written(volume)):
            return INCOMPLETE_COPY
    return deleted_content(file)


@lru_cache(maxsize=4)
def _live_folder(folder: Path, _version: tuple[int, ...]) -> RecycledFolder | None:
    """The files of ``folder``; ``None`` when all of them are copies of deleted files, which Sleuth Kit writes to their old place."""
    stats = WalkStats()
    files = []
    only_deleted = True
    for path in iter_files_no_links(folder, stats=stats, check_cancel=raise_if_client_gone):
        raise_if_client_gone()
        only_deleted = only_deleted and deleted_record_of(path) is not None
        files.append((path.relative_to(folder).as_posix(), path))
    if files and only_deleted:
        return None
    return RecycledFolder(tuple(sorted(files)), False, stats.skipped_links + stats.pruned_dirs + stats.unreadable_dirs)


@lru_cache(maxsize=4)
def _incomplete(volume: Path, _version: tuple[int, ...]) -> frozenset[str]:
    return frozenset(load_incomplete_copy_index(volume))


def _logs_written(volume: Path) -> tuple[int, ...]:
    """WHY: provenance: another extraction into the same folder writes these again, and what was read of them no longer holds."""
    stages = [root.parent for root in (volume, *volume.parents) if is_extraction_root(root)]
    return tuple(_written(log) for stage in stages for log in (deleted_log_path(stage), stage / EXTRACTION_FAILURES_NAME))


def _written(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


def _volume_of(index: Path) -> Path:
    for folder in index.parents:
        if folder.name == DELETED_SWEEP_DIR or folder.name.casefold() == RECYCLE_BIN_NAME:
            return folder.parent
    return index.parent


def _recovered(index: Path, name: str, *, swept: bool) -> tuple[tuple[str, Path], ...]:
    volume = _volume_of(index)
    known = recycled_files(volume)
    if swept:
        record = known.get(normalize_relative_key(f"{DELETED_SWEEP_DIR}/{index.name}"))
        sid = record.bin_entry()[0] if record else ""
    else:
        sid = index.parent.name
    inside: dict[tuple[int, tuple[str, ...]], tuple[str, RecycledFile]] = {}
    # WHY: the evidence log names a deleted file that a folder still lists twice; its copy in the deleted-file folder comes first.
    for file in known.values():
        owner, folder, in_folder = file.bin_entry()
        if in_folder and folder.casefold() == name.casefold():
            inside.setdefault((file.record, file.parts), (owner, file))
    owners = {owner for owner, _file in inside.values()}
    if not sid and len(owners) > 1:
        raise RecycledFolderUnclear(name)
    wanted = {sid} if sid in owners else {""}
    return tuple(sorted(
        ("/".join(file.parts[_place(file, name) + 1 :]), volume / file.output_path)
        for owner, file in inside.values()
        if owner in wanted or not sid
    ))


def _place(file: RecycledFile, name: str) -> int:
    return next(at for at, part in enumerate(file.parts) if part.casefold() == name.casefold())
