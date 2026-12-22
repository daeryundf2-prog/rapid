"""Files whose $STANDARD_INFORMATION times were set back after the file was made, read from $MFT and $UsnJrnl together.

$SI Created earlier than $FN Created is what every installation, extraction and synchronisation leaves, because these
programs give a new file the times of its original; it is a property of the row and no sign of manipulation by itself.
The journal shows more: the creation of the file, and a later change of its attributes on its own. If the times now lie
before the creation that the journal recorded, they were written after it.
"""

from __future__ import annotations

import datetime as dt
from bisect import bisect_left, bisect_right
from collections.abc import Hashable, Iterable
from dataclasses import dataclass
from typing import Generic, TypeVar

from .ntfs_timestamps import SI_BEFORE_FN_MIN_DELTA_SECONDS

Key = TypeVar("Key", bound=Hashable)

BATCH_SECONDS = 60
BATCH_FILES = 5
FIRST_ORIGINAL_YEAR = 1980


@dataclass(slots=True)
class FileHistory:
    """What the journal says about one file: when it was created and when its attributes were last changed on their own."""

    created: dt.datetime
    changed: dt.datetime | None = None


@dataclass(frozen=True, slots=True)
class SetBack:
    grade: str
    created: dt.datetime
    changed: dt.datetime
    entry_modified_set_back: bool
    no_original_time: bool
    batch_files: int


class JournalHistory(Generic[Key]):
    """:class:`FileHistory` of the files that the journal saw being created; records are added in journal order."""

    def __init__(self) -> None:
        self.files: dict[Key, FileHistory] = {}

    def add(self, key: Key, moment: dt.datetime, reasons: str) -> None:
        history = self.files.get(key)
        if history is None:
            if "FILE_CREATE" in reasons:
                self.files[key] = FileHistory(moment)
        # WHY: Record format: the reasons add up until the file is closed (USN_RECORD_V2.Reason), so only the record with
        # CLOSE tells whether the times were set together with the content, as copying and installing programs do.
        elif "CLOSE" in reasons and "BASIC_INFO_CHANGE" in reasons and "FILE_CREATE" not in reasons and "DATA_" not in reasons:
            history.changed = moment

    def set_back(
        self,
        files: Iterable[tuple[Key, dt.datetime | None, dt.datetime | None, dt.datetime | None, dt.datetime | None]],
        *,
        min_seconds: float = SI_BEFORE_FN_MIN_DELTA_SECONDS,
        batch_seconds: float = BATCH_SECONDS,
        batch_files: int = BATCH_FILES,
    ) -> dict[Key, SetBack]:
        """The files of ``files`` (key, $FN created, $SI created, modified and entry-modified) whose $SI times lie before their creation.

        A file that was renamed after its times were set has them in $FN too; ``ntfs.fn_manipulation`` reports it.
        Grade ``A``: the entry-modified time was set back too, which SetFileTime cannot do and which installers and
        synchronisation programs do not do. ``B``: created and modified only. One grade lower when ``batch_files`` files
        were changed within ``batch_seconds`` (extraction, installation, synchronisation). A creation time before 1980 is
        not the time of an original file, so it is ``A`` in any case.
        """
        tolerance, window = dt.timedelta(seconds=min_seconds), dt.timedelta(seconds=batch_seconds)
        found: list[tuple[dt.datetime, Key, FileHistory, bool, dt.datetime]] = []
        for key, fn_created, created, modified, entry_modified in files:
            history = self.files.get(key)
            if history is None or history.changed is None or fn_created is None or created is None or modified is None:
                continue
            limit = history.created - tolerance
            if created < limit and modified < limit and created < fn_created - tolerance:
                found.append((history.changed, key, history, entry_modified is not None and entry_modified < limit, created))
        moments = sorted(item[0] for item in found)
        result: dict[Key, SetBack] = {}
        for changed, key, history, entry_too, created in found:
            near = bisect_right(moments, changed + window) - bisect_left(moments, changed - window)
            batch = near >= batch_files
            # WHY: Timestamp format: MS-DOS dates (FAT, ZIP, CAB) begin in 1980. The wiping tool Eraser sets 1601-01-01 00:00:00.001: the
            # CFReDS data leakage image has it in the nine files that the published answer names.
            invented = created.year < FIRST_ORIGINAL_YEAR
            grade = "A" if invented else "AB"[batch] if entry_too else "BC"[batch]
            result[key] = SetBack(grade, history.created, changed, entry_too, invented, near)
        return result
