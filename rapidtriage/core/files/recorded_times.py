"""The modification time of an evidence file for a row that describes the file, as the file list gives it.

A file taken out of an image is a copy on this computer. Its own time was set by reading a wall clock of the volume in
this computer's time zone (FAT), or is the time of the extraction, so a row takes the time the extraction recorded.
"""

from __future__ import annotations

import datetime as dt
import os
import threading
from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from ..collection_scope import IMAGE_COPY_INPUT_KINDS, evidence_kind
from ..connected_volume import FAT_ZONE, fat_clock_shift, fat_time
from ..extraction_failures import (
    is_extracted_copy,
    is_extraction_root,
)
from ..extraction_failures.deleted_listing import deleted_log_path
from ..extraction_failures.existing_listing import existing_log_path, folder_times
from ..extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME
from ..extraction_failures.stage_files import (
    EXTRACTION_INODE_MAP_NAME,
    FLS_LISTING_NAME,
    SYSTEM_DIR_NAME,
)
from ..extraction_failures.stored_times import FAT_TIMES_NAME
from ..filetime import event_timestamp_utc_ticks, parse_iso_utc
from ..models import FileCandidate
from .candidates import (
    TIME_ORIGIN_ACQUISITION_COPY,
    TIME_ORIGIN_LISTING,
    _epoch_to_iso,
    _stat_time_iso,
    apply_listing_times,
    file_time_origin_for_input_kind,
)
from .extraction_records import ExtractionRecords

FILE_TIME_PARSER_VERSION = "recorded-file-times-v1"
"""Named by every reader of this module, so ``--resume`` does not keep rows with the time of the extracted copy."""
NOT_IN_IMAGE_KO = "이미지에서 확인하지 못함"
_MICROSECOND = dt.timedelta(microseconds=1)


class FileTime(NamedTuple):
    text: str
    """ISO time: UTC, or the wall clock as recorded when ``timezone`` says so; empty when it is not known."""
    timezone: str = ""
    origin: str = ""
    """``modified_at_origin`` of the file list; empty when the caller did not say what kind of evidence it reads."""

    def fields(self, *names: str) -> dict[str, object]:
        """Row fields ``names`` with this time, and beside each what a reader must know about it."""
        found: dict[str, object] = dict.fromkeys(names, self.text or None)
        for name in names:
            if self.timezone:
                found[f"{name}_timezone"] = self.timezone
            if self.origin == TIME_ORIGIN_ACQUISITION_COPY:
                found[f"{name}_origin"] = self.origin
            elif self.origin == TIME_ORIGIN_LISTING and not self.text:
                found[f"{name}_status"] = NOT_IN_IMAGE_KO
        return found


def newest(times: Iterable[FileTime]) -> FileTime:
    """The latest of the times of several files; times without a zone come from one volume and are compared as written."""
    latest, at = FileTime(""), None
    for time in times:
        moment = parse_iso_utc(time.text)
        if moment is not None and (at is None or moment > at):
            latest, at = time, moment
    return latest


def is_copy_time(row: Mapping[str, object], name: str) -> bool:
    """Whether the time ``row[name]`` is that of the examined copy, which the evidence may not have."""
    return row.get(f"{name}_origin") == TIME_ORIGIN_ACQUISITION_COPY


def from_image(path: Path) -> bool:
    """Whether a run took ``path`` out of an image, so that its creation and access times are those of the extraction."""
    return evidence_kind.get() in IMAGE_COPY_INPUT_KINDS or is_extracted_copy(path) or _record_root(path) is not None


def file_modified(path: Path, status: os.stat_result | None = None, *, precise: bool = False) -> FileTime:
    """Keep 100 ns for comparisons; existing collection rows use the copy's microsecond text for matching times."""
    try:
        status = status or path.stat()
    except OSError:
        return FileTime("")
    own = (_stat_time_iso(status, "st_mtime") if precise else _epoch_to_iso(status.st_mtime)) or ""
    tree = _record_root(path)
    if tree is not None:
        recorded = _recorded(*tree, path)
        if recorded is not None:
            return recorded._replace(text=own) if not precise and _same_instant(recorded, own) else recorded
    kind = evidence_kind.get()
    if kind or from_image(path):
        return _own_time(own, path.parent, status.st_dev, file_time_origin_for_input_kind(kind))
    return _own_time(own, path.parent, status.st_dev, "")


def folder_modified(path: Path) -> FileTime:
    """When the folder ``path`` of the evidence was last modified."""
    if from_image(path):
        # WHY: the extraction sets the times of files only, so the time of the folder on this disk is not evidence.
        tree = _record_root(path)
        return FileTime((folder_times(tree[0], path)[1] if tree is not None else None) or "", origin=TIME_ORIGIN_LISTING)
    try:
        status = path.stat()
    except OSError:
        return FileTime("")
    kind = evidence_kind.get()
    return _own_time(_epoch_to_iso(status.st_mtime) or "", path, status.st_dev, file_time_origin_for_input_kind(kind) if kind else "")


def _own_time(text: str, folder: Path, device: int, origin: str) -> FileTime:
    """The time the file system of ``folder`` gives; the stored wall clock without a zone when that is FAT and holds no copy."""
    shift = None if origin == TIME_ORIGIN_ACQUISITION_COPY else fat_clock_shift(folder, device)
    return FileTime(text, origin=origin) if shift is None else FileTime(fat_time(text, shift), FAT_ZONE, origin)


def _same_instant(recorded: FileTime, own: str) -> bool:
    """Whether the copy has the recorded time. Its text is then kept: rows of earlier runs hold it to the microsecond."""
    if recorded.timezone:
        return False
    listed, copied = parse_iso_utc(recorded.text), parse_iso_utc(own)
    return listed is not None and copied is not None and abs(listed - copied) <= _MICROSECOND


def _record_files(root: Path) -> tuple[Path, ...]:
    stage = root.parent
    return (
        stage / SYSTEM_DIR_NAME / FAT_ENTRY_LOG_NAME,
        existing_log_path(stage),
        deleted_log_path(stage),
        stage / FLS_LISTING_NAME,
        stage / FAT_TIMES_NAME,
        stage / EXTRACTION_INODE_MAP_NAME,
    )


_Versions = tuple[tuple[int, int], ...]


def _versions(root: Path) -> _Versions:
    found = []
    for path in _record_files(root):
        try:
            written = path.stat()
        except OSError:
            found.append((0, 0))
        else:
            found.append((written.st_mtime_ns, written.st_size))
    return tuple(found)


def _record_root(path: Path) -> tuple[Path, _Versions] | None:
    """The extracted tree ``path`` is in and the state of its records, when the extraction left some."""
    trees = ((parent, _versions(parent)) for parent in path.parents if is_extraction_root(parent))
    return next((tree for tree in trees if any(map(any, tree[1]))), None)


_loading = threading.Lock()


@lru_cache(maxsize=2)
def _load(root: Path, _written: _Versions) -> ExtractionRecords:
    records = ExtractionRecords(root)
    records.close()
    return records


def _recorded(root: Path, written: _Versions, path: Path) -> FileTime | None:
    """The time the extraction recorded; ``None`` when it has no record of the file, an empty text when the record has no time."""
    # WHY: provenance: the collectors ask from several threads, and the records of a volume can name a million files.
    with _loading:
        records = _load(root, written)
    times = records.times(path.relative_to(root).as_posix())
    if times is None:
        return None
    copy = FileCandidate(
        path=str(path), name=path.name, extension=path.suffix, size=0, modified_at="", modified_epoch=0.0, categories=[], reasons={}
    )
    apply_listing_times(copy, times)
    text = copy.fs_modified_at or ""
    wall_clock = event_timestamp_utc_ticks(text)[1] == "iso-no-offset-assumed-utc"
    return FileTime(text, copy.fs_timezone if wall_clock else "", TIME_ORIGIN_LISTING)
