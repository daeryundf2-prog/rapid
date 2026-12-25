"""Renames, creations and deletions in the part of a $UsnJrnl the bounded scan does not reach, and the paths of all listed records.

A journal of a Windows PC holds hundreds of thousands of records, and the scan window ends within the first
seconds of them. This walks the rest record by record and decodes only the changes a reviewer asks about. The folder
of a change is the one of that moment: the folder names of the $MFT are taken back through the journal.
"""

from __future__ import annotations

import struct
from collections import OrderedDict, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from ....core import collection_index
from ....core.files.categories import CATEGORY_RULES
from ....core.ntfs_timestamps import FULL_PATH_STATUS, in_os_folder
from .constants import NATIVE_SCAN_LIMIT
from .folder_history import FolderHistory
from .usn_records import (
    _USN_NONZERO_BYTE,
    USN_FILE_OFFSETS,
    USN_V2_LAYOUT,
    USN_V3_LAYOUT,
    parse_usn_record_at,
)

USER_FILE_CATEGORIES = ("documents", "archives", "databases", "emails", "disk-images", "images", "videos")
USER_FILE_EXTENSIONS = tuple(
    sorted({extension for name in USER_FILE_CATEGORIES for extension in CATEGORY_RULES[name]["extensions"]})
)
_LISTED_IN_APP_DATA = (*USER_FILE_EXTENSIONS, *CATEGORY_RULES["executables"]["extensions"])
RENAME_LIMIT = 5000
"""Renames listed per journal: those in the folders of users first, then the newest; each has a record with the old
and one with the new name."""
FILE_EVENT_LIMIT = 5000
"""Creations and deletions listed per journal: those outside application data first, then the newest."""
_POOL = 300_000
"""Changes of each kind held in memory while the journal is read, the newest."""
_CREATE, _DELETE, _RENAME_OLD, _RENAME_NEW, _CLOSE = 0x100, 0x200, 0x1000, 0x2000, 0x80000000
_DIRECTORY = 0x10
_LAYOUTS = {2: USN_V2_LAYOUT, 3: USN_V3_LAYOUT}
_MAX_RECORD_BYTES = 65_536
_OPEN_FILES = 10_000
_APP_DATA_FOLDERS = frozenset({"appdata", "local settings", "application data"})
# WHY: evidence: Windows puts what a user chose for a disc here before burning it: Vista and later, and XP.
_USER_FOLDERS_IN_APP_DATA = ("\\microsoft\\windows\\burn\\", "\\microsoft\\cd burning\\")
_MACHINE_WRITTEN_FOLDERS = frozenset({"temp", "tmp", "cookies", "temporary internet files"})

_Raw = tuple[int, bytes]


@dataclass
class LaterChanges:
    """``listed``: parsed records in journal order. With the $MFT of the volume each has ``event_path``, its path at that
    moment, empty when a folder above is unknown."""

    renames: int = 0
    renames_to_list: int = 0
    created: int = 0
    deleted: int = 0
    events_to_list: int = 0
    listed: list[dict[str, object]] = field(default_factory=list)
    error: str = ""

    def notes(self) -> list[str]:
        """What of the journal behind the scanned part is in the list, in Korean."""
        if self.error:
            return [f"$UsnJrnl의 뒷부분을 끝까지 읽지 못해 이름 변경, 생성, 삭제 기록이 빠졌을 수 있습니다({self.error})."]
        notes = []
        if self.renames:
            text = (
                f"$UsnJrnl의 나머지 부분에 이름 변경이 {self.renames:,}건 있고, 이 가운데 사용자 폴더 등 운영체제와 프로그램 폴더 밖의 것과 "
                f"문서, 사진, 영상, 압축 파일, 메일, 데이터베이스 이름이 들어간 것 {self.renames_to_list:,}건을 "
            )
            if self.renames_to_list > RENAME_LIMIT:
                text += f"골라 {RENAME_LIMIT:,}건까지만 목록에 넣었습니다. 운영체제와 프로그램 폴더 밖의 최근 기록이 먼저입니다."
            else:
                text += "목록에 넣었습니다."
            notes.append(text)
        if self.created or self.deleted:
            text = (
                f"$UsnJrnl의 나머지 부분에 파일·폴더 생성이 {self.created:,}건, 삭제가 {self.deleted:,}건 있습니다. 이 가운데 "
                f"운영체제와 프로그램 폴더 밖의 기록과 응용 프로그램 데이터 폴더의 문서, 사진, 실행 파일 등 {self.events_to_list:,}건을 "
            )
            if self.events_to_list > FILE_EVENT_LIMIT:
                text += f"골라 {FILE_EVENT_LIMIT:,}건까지만 목록에 넣었습니다. 응용 프로그램 데이터의 기록과 오래된 기록부터 뺐습니다."
            else:
                text += "목록에 넣었습니다."
            if self.created + self.deleted > _POOL:
                text += f" 최근 {_POOL:,}건보다 오래된 생성·삭제는 살펴보지 않았습니다."
            notes.append(text)
        if notes:
            notes[-1] += (
                " 운영체제·프로그램·캐시·임시 폴더의 생성·삭제와 그 밖의 변경 기록은 목록에 없습니다. "
                "디스크 이미지라면 콘솔의 'NTFS 메타 분석'으로 저널 전체를 읽으세요."
            )
        return notes


@dataclass
class _Walk:
    """The records kept while the journal is read from its start to its end."""

    renames: deque[tuple[_Raw, _Raw]] = field(default_factory=lambda: deque(maxlen=_POOL))
    renaming: OrderedDict[bytes, _Raw] = field(default_factory=OrderedDict)
    creating: OrderedDict[bytes, None] = field(default_factory=OrderedDict)
    events: deque[_Raw] = field(default_factory=lambda: deque(maxlen=_POOL))
    folders: deque[_Raw] = field(default_factory=lambda: deque(maxlen=_POOL))


def find_later_changes(path: Path, start: int, mft: Path | None = None, scanned: Sequence[dict[str, object]] = ()) -> LaterChanges:
    """The renames, creations and deletions recorded after byte ``start``. ``mft``: the $MFT of the same volume.

    ``scanned``: the parsed records before ``start``; with an ``mft`` they get their ``event_path`` too."""
    result = LaterChanges()
    walk = _Walk()
    try:
        with collection_index.open_content(path) as journal:
            for record in _open_renames(scanned):
                journal.seek(offset := int(record["record_offset"]))  # type: ignore[call-overload]
                raw = journal.read(int(record["record_length"]))  # type: ignore[call-overload]
                walk.renaming[_file(raw)] = (offset, raw)
            journal.seek(start)
            base, blob = start, b""
            while chunk := journal.read(NATIVE_SCAN_LIMIT):
                blob += chunk
                used = _read_records(blob, base, walk, result, reserve=_MAX_RECORD_BYTES)
                base, blob = base + used, blob[used:]
            _read_records(blob, base, walk, result, reserve=0)
    except OSError as exc:
        result.error = str(exc)
    folders = FolderHistory()
    if mft is not None and (walk.renames or walk.events or scanned):
        try:
            folders.read_mft(mft)
        except OSError as exc:
            result.error = result.error or str(exc)
    placed, known_from = _placed(walk, folders, result)
    # WHY: evidence rows: the old name of a rename across the end of the scanned part is one of its rows already.
    listed = {offset: row for offset, row in placed.items() if offset >= start}
    if mft is not None:
        _place_scanned(scanned, folders, known=not known_from)
    result.listed = [
        {**parsed, **({"event_path": place} if mft is not None or place else {})}
        for offset, (raw, place) in sorted(listed.items())
        if (parsed := _parsed(offset, raw))
    ]
    return result


def _open_renames(records: Sequence[dict[str, object]]) -> Iterable[dict[str, object]]:
    """The records with the old name of a file whose new name is not among ``records``."""
    waiting: dict[object, dict[str, object]] = {}
    for record in records:
        reason = int(record.get("reason_raw") or 0)  # type: ignore[call-overload]
        if reason & (_RENAME_OLD | _RENAME_NEW) and not reason & _CLOSE:
            if reason & _RENAME_NEW:
                waiting.pop(record["file_reference_number"], None)
            else:
                waiting[record["file_reference_number"]] = record
    return waiting.values()


def _place_scanned(records: Sequence[dict[str, object]], folders: FolderHistory, *, known: bool) -> None:
    """Give the records of the scanned part their paths, from the newest back; ``folders`` stands where that part ends."""
    for record in reversed(records):
        name = str(record.get("file_name") or "")
        folder = folders.path(int(record["parent_file_reference_number"])) if known and name else ""  # type: ignore[call-overload]
        record["event_path"] = f"{folder.rstrip(chr(92))}\\{name}" if folder else ""
        if name and int(record.get("file_attributes") or 0) & _DIRECTORY:  # type: ignore[call-overload]
            folders.undo(int(record["file_reference_number"]), int(record["parent_file_reference_number"]), name)  # type: ignore[call-overload]


def _placed(walk: _Walk, folders: FolderHistory, result: LaterChanges) -> tuple[dict[int, tuple[bytes, str]], int]:
    """The records to list by journal offset, each with its path, and the offset before which no path is known.

    Goes from the newest record back to the oldest."""
    renamed: dict[int, tuple[bytes, str]] = {}
    user, app_data = [], []
    # WHY: evidence paths: with folder changes left out, the names before the oldest one held may be those of a later moment.
    known_from = walk.folders[0][0] if len(walk.folders) == walk.folders.maxlen else 0
    changes = sorted(
        (
            *((offset, 0, raw) for offset, raw in walk.folders),
            *((offset, 1, raw) for offset, raw in walk.events),
            *((offset, 2, raw) for pair in walk.renames for offset, raw in pair),
        ),
        reverse=True,
    )
    for offset, role, raw in changes:
        parent, name = _parent(raw), _name(raw)
        if role == 0:
            folders.undo(int.from_bytes(_file(raw), "little"), parent, name)
            continue
        folder = folders.path(parent) if offset >= known_from else ""
        place = f"{folder.rstrip(chr(92))}\\{name}" if folder else ""
        if role == 2:
            renamed[offset] = (raw, place)
        elif _in_user_folder(place):
            user.append((offset, (raw, place)))
        elif name.lower().endswith(_LISTED_IN_APP_DATA) and _in_app_data(place):
            app_data.append((offset, (raw, place)))
    result.events_to_list = len(user) + len(app_data)
    listed = dict([*user, *app_data][:FILE_EVENT_LIMIT])
    first, other = [], []
    for pair in reversed(walk.renames):
        if any(_in_user_folder(renamed[offset][1]) for offset, _raw in pair):
            first.append(pair)
        elif any(_name(raw).lower().endswith(USER_FILE_EXTENSIONS) for _offset, raw in pair):
            other.append(pair)
    result.renames_to_list = len(first) + len(other)
    listed.update((offset, renamed[offset]) for pair in [*first, *other][:RENAME_LIMIT] for offset, _raw in pair)
    return listed, known_from


def _in_user_folder(place: str) -> bool:
    """Outside the folders of Windows, of programs and of application data; ``False`` for an unknown path."""
    if not place or in_os_folder(place, FULL_PATH_STATUS):
        return False
    folder = place.lower().rpartition("\\")[0] + "\\"
    return _APP_DATA_FOLDERS.isdisjoint(folder.split("\\")) or any(name in folder for name in _USER_FOLDERS_IN_APP_DATA)


def _in_app_data(place: str) -> bool:
    """In application data but no cache or temporary folder; ``True`` for an unknown path."""
    if not place:
        return True
    above = place.lower().split("\\")[1:-1]
    return (
        not in_os_folder(place, FULL_PATH_STATUS)
        and _MACHINE_WRITTEN_FOLDERS.isdisjoint(above)
        and not any("cache" in part for part in above)
    )


def _read_records(blob: bytes, base: int, walk: _Walk, result: LaterChanges, *, reserve: int) -> int:
    """Read the records of ``blob``, which starts at offset ``base`` of the journal; returns the bytes used.

    A record in the last ``reserve`` bytes may go on in the next part and is left for it."""
    offset, end = 0, len(blob) - reserve
    while offset + 60 <= end:
        length, major = struct.unpack_from("<IH", blob, offset)
        if not length:
            padding = _USN_NONZERO_BYTE.search(blob, offset)
            # WHY: Record format: records start at multiples of 8 bytes.
            offset = len(blob) if padding is None else max(padding.start() & ~7, offset + 8)
            continue
        if length % 8 or not 60 <= length <= _MAX_RECORD_BYTES or major not in (2, 3, 4):
            offset += 8
            continue
        layout = _LAYOUTS.get(major)
        if layout is not None and layout["minimum_length"] <= length and offset + length <= len(blob):
            (reason,) = struct.unpack_from("<I", blob, offset + layout["reason_offset"])
            if reason & (_CREATE | _DELETE | _RENAME_OLD | _RENAME_NEW):
                _keep((base + offset, blob[offset : offset + length]), reason, layout, walk, result)
        offset += length
    return min(offset, len(blob))


def _keep(record: _Raw, reason: int, layout: dict[str, int], walk: _Walk, result: LaterChanges) -> None:
    file = _file(record[1])
    (attributes,) = struct.unpack_from("<I", record[1], layout["file_attributes_offset"])
    if attributes & _DIRECTORY:
        walk.folders.append(record)
    if reason & (_RENAME_OLD | _RENAME_NEW) and not reason & _CLOSE:
        _pair(record, file, bool(reason & _RENAME_NEW), walk, result)
    # WHY: Record format: the reasons add up until the file is closed, so every record up to there repeats FILE_CREATE.
    if reason & _CREATE and file not in walk.creating:
        result.created += 1
        walk.events.append(record)
        walk.creating[file] = None
        if len(walk.creating) > _OPEN_FILES:
            walk.creating.popitem(last=False)
    # WHY: Record format: a deletion is recorded when the last handle is closed. One record can hold both.
    if reason & _DELETE and reason & _CLOSE:
        result.deleted += 1
        if not walk.events or walk.events[-1] is not record:
            walk.events.append(record)
    if reason & _CLOSE:
        walk.creating.pop(file, None)


def _pair(record: _Raw, file: bytes, renamed: bool, walk: _Walk, result: LaterChanges) -> None:
    if not renamed:
        walk.renaming[file] = record
        if len(walk.renaming) > _OPEN_FILES:
            walk.renaming.popitem(last=False)
        return
    before = walk.renaming.pop(file, None)
    if before is None:
        return
    result.renames += 1
    walk.renames.append((before, record))


def _layout(raw: bytes) -> dict[str, int]:
    return _LAYOUTS[int.from_bytes(raw[4:6], "little")]


def _file(raw: bytes) -> bytes:
    layout = _layout(raw)
    return raw[layout["file_reference_offset"] :][: layout["reference_size"]]


def _parent(raw: bytes) -> int:
    layout = _layout(raw)
    return int.from_bytes(raw[layout["parent_reference_offset"] :][: layout["reference_size"]], "little")


def _name(raw: bytes) -> str:
    length, offset = struct.unpack_from("<HH", raw, _layout(raw)["name_length_offset"])
    return raw[offset : offset + length].decode("utf-16-le", "replace")


def _parsed(offset: int, raw: bytes) -> dict[str, object]:
    record = parse_usn_record_at(raw, 0) or {}
    return {key: int(value) + offset if key in USN_FILE_OFFSETS else value for key, value in record.items()}
