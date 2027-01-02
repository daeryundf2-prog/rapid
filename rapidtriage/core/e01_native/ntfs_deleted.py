"""What ``$MFT`` and ``$Bitmap`` still say about the deleted files of an NTFS volume.

Layout: MFT record header, ``$FILE_NAME`` parent reference and ``$ATTRIBUTE_LIST`` as in libfsntfs'
NTFS format documentation. NTFS adds one to a record's sequence number when it frees the record, so a
reference to a folder that is itself deleted matches the folder's number minus one.
"""

from __future__ import annotations

import os
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, NamedTuple

from ..extraction_failures.deleted_listing import (
    CONTENT_EMPTY,
    CONTENT_FREE,
    CONTENT_PARTLY_REUSED,
    CONTENT_RESIDENT,
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    DELETED_FILE_LOG_NAME,
    PATH_COMPLETE,
    PATH_PARENT_GONE,
    PATH_PARENT_REUSED,
    PATH_UNNAMED,
    scan_deleted_folder,
)
from ..extraction_failures.stage_files import (
    DELETED_SWEEP_DIR,
    _hash_file,
    extended_length_path,
)
from ..filetime import FILETIME_UNIX_OFFSET_TICKS, unix_ns_to_iso
from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups, ntfs_name, previous_mft_sequence
from .media import NativeImageError
from .ntfs_streams import (
    _DOS_NAMESPACE,
    _MAX_PATH_DEPTH,
    ROOT_RECORD,
    NtfsMetadataStreams,
    NtfsStream,
)
from .ntfs_volume_facts import (
    _ATTR_ATTRIBUTE_LIST,
    _ATTR_DATA,
    _ATTR_FILE_NAME,
    _ATTR_STANDARD_INFORMATION,
    _COPY_BYTES,
    _MAX_ATTRIBUTE_LIST_BYTES,
    _Attribute,
    _restorable_times,
    record_attributes,
)
from .output_names import _OutputNames, _safe_component

BITMAP_RECORD = 6
_IN_USE, _DIRECTORY = 1, 2
_ATTR_BITMAP = 0xB0
_MFT_BITMAP_MAX_BYTES = 1 << 26
"""One bit per record: more than 500 million of them."""
_NUMBERED_RECORD_OFFSET = 0x30
"""Records of NTFS 3.1 and later have their update sequence here and their own number, 4 bytes, before it."""
FIRST_USER_RECORD = 24
"""NTFS keeps the records before it for its own files and does not fill all of them."""
_BITMAP_CHUNK_BYTES = 1 << 20
_BITMAP_CHUNKS = 32
PARENT_CACHE_RECORDS = 65_536
_RECENT_TIMES = 16_384
_TIME_NAMES = ("created", "modified", "changed", "accessed")


class _Name(NamedTuple):
    namespace: int
    parent: int
    parent_sequence: int
    text: str
    times: bytes


class _Folder(NamedTuple):
    in_use: bool
    is_dir: bool
    sequence: int
    name: _Name | None


def _was_freed_from(sequence: int, reference: int) -> bool:
    """Whether a freed record with ``sequence`` is the one ``reference`` named; 0 is never a sequence number."""
    return reference in (sequence, previous_mft_sequence(sequence))


def _reference(raw: bytes, offset: int) -> tuple[int, int]:
    return int.from_bytes(raw[offset : offset + 6], "little"), int.from_bytes(raw[offset + 6 : offset + 8], "little")


def _names(attributes: list[_Attribute]) -> list[_Name]:
    """The record's names in the order the extraction engines prefer them."""
    found = []
    for attribute in attributes:
        value = attribute.value() if attribute.type_code == _ATTR_FILE_NAME and attribute.resident else b""
        if len(value) >= 66 and value[64]:
            parent, sequence = _reference(value, 0)
            text = ntfs_name(value[66 : 66 + 2 * value[64]])
            found.append(_Name(value[65], parent, sequence, text, value[8:40]))
    return sorted(found, key=lambda name: name.namespace)


@lru_cache(maxsize=_RECENT_TIMES)
def _iso(ticks: int) -> str | None:
    return unix_ns_to_iso((ticks - FILETIME_UNIX_OFFSET_TICKS) * 100) if ticks else None


def iso_times(raw: bytes) -> dict[str, str | None]:
    """The four times at the start of ``raw``, in the order both attributes store them."""
    return {name: _iso(int.from_bytes(raw[8 * index : 8 * index + 8], "little")) for index, name in enumerate(_TIME_NAMES)}


def _times(attributes: list[_Attribute], names: list[_Name]) -> dict[str, object]:
    """The four times of ``$STANDARD_INFORMATION``, else of the file name, and which of them it was."""
    standard = next((a.value() for a in attributes if a.type_code == _ATTR_STANDARD_INFORMATION and a.resident), b"")
    raw, source = (standard, "$STANDARD_INFORMATION") if len(standard) >= 36 else (b"", "")
    if not raw and names:
        raw, source = names[0].times, "$FILE_NAME"
    facts: dict[str, object] = {
        **iso_times(raw),
        "time_source": source,
        "attributes": int.from_bytes(standard[32:36], "little"),
    }
    written = [ticks for index in (0, 1, 3) if (ticks := int.from_bytes(standard[8 * index : 8 * index + 8], "little"))]
    if names and any(ticks < FILETIME_UNIX_OFFSET_TICKS for ticks in written):
        # WHY: cleaners set the $STANDARD_INFORMATION timestamps to 1601 before deleting; the name keeps older ones.
        facts["name_times"] = iso_times(names[0].times)
    return facts


class _ClusterUse:
    """Counts the clusters of a run that ``$Bitmap`` marks as in use now."""

    def __init__(self, volume: NtfsMetadataStreams) -> None:
        self._volume = volume
        try:
            self._stream: NtfsStream | None = volume.open_stream(BITMAP_RECORD)
        except (NativeImageError, NtfsUnallocError, OSError):
            self._stream = None
        self._gaps: list[tuple[int, int]] = []
        if self._stream is not None:
            bit = 0
            for lcn, count in self._stream.runs:
                end = bit + count * volume.cluster_size * 8
                if lcn is None:
                    self._gaps.append((bit, end))
                bit = end
        self._chunk = lru_cache(maxsize=_BITMAP_CHUNKS)(self._read_chunk)

    def _read_chunk(self, index: int) -> bytes:
        stream = self._stream
        if stream is None:
            return b""
        offset = index * _BITMAP_CHUNK_BYTES
        size = min(_BITMAP_CHUNK_BYTES, min(stream.size, stream.valid_size) - offset)
        if size <= 0:
            return b""
        if stream.content is not None:
            return stream.content[offset : offset + size]
        return self._volume._read_runs(list(stream.runs), offset, size)

    def used(self, first: int, count: int) -> int | None:
        """Clusters in use of ``count`` from ``first``; ``None`` where the bitmap does not reach."""
        if first < 0:
            return None
        used, cluster, end = 0, first, first + count
        if self._gaps and any(low < end and first < high for low, high in self._gaps):
            return None
        while cluster < end:
            index, offset = divmod(cluster // 8, _BITMAP_CHUNK_BYTES)
            chunk = self._chunk(index)
            last = min(end, (index * _BITMAP_CHUNK_BYTES + len(chunk)) * 8)
            if last <= cluster:
                return None
            bits = int.from_bytes(chunk[offset : (last + 7) // 8 - index * _BITMAP_CHUNK_BYTES], "little") >> (cluster % 8)
            used += (bits & ((1 << (last - cluster)) - 1)).bit_count()
            cluster = last
        return used


class DeletedFiles:
    """Rows of the deleted files, read from the ``$MFT`` copy ``mft`` and the volume it came from.

    ``on_existing`` gets the number and the raw record of everything that is not deleted on the way."""

    def __init__(
        self, volume: NtfsMetadataStreams, mft: BinaryIO, extract_dir: Path, on_existing: Callable[[int, bytes], object]
    ) -> None:
        self._on_existing = on_existing
        self._volume = volume
        self._mft = mft
        self._extract_dir = extract_dir
        self._record_size = volume.record_size
        self._clusters = _ClusterUse(volume)
        self.folder = lru_cache(maxsize=PARENT_CACHE_RECORDS)(self._read_folder)
        self._written = dict(scan_deleted_folder(extract_dir))
        self.counts: Counter[str] = Counter()
        self._in_place = bytearray()

    def _records(self) -> Iterator[tuple[int, bytes]]:
        step = max(_COPY_BYTES // self._record_size, 1) * self._record_size
        start = 0
        while True:
            self._mft.seek(start)
            chunk = self._mft.read(step)
            self._in_place.extend(bytes(max((start + len(chunk)) // self._record_size // 8 + 1 - len(self._in_place), 0)))
            for offset in range(0, len(chunk) - self._record_size + 1, self._record_size):
                if chunk[offset : offset + 4] == b"FILE":
                    number = (start + offset) // self._record_size
                    if chunk[offset + 4] < _NUMBERED_RECORD_OFFSET or chunk[offset + 0x2C : offset + 0x30] == number.to_bytes(4, "little"):
                        self._in_place[number >> 3] |= 1 << (number & 7)
                    yield number, chunk[offset : offset + self._record_size]
            if len(chunk) < step:
                return
            start += step

    def records_not_in_place(self) -> tuple[int, bool]:
        """How many records the ``$BITMAP`` of the ``$MFT`` has in use that :meth:`rows` did not find in their place, and whether it was read whole.

        WHY: format: the bitmap is stored apart from the run list, the size and the valid length of the table. When one of those is damaged,
        records are read as zeros or from another place, and only the bitmap still tells that files are missing."""
        attributes, whole = self.all_attributes(0, self._volume.mft_record)
        parts = [part for part in attributes if part.type_code == _ATTR_BITMAP and not part.named]
        if not parts:
            return 0, False
        try:
            if parts[0].resident:
                bitmap = parts[0].value()
                whole = whole and len(parts) == 1
            else:
                parts.sort(key=_Attribute.first_cluster)
                size = min(parts[0].data_size(), parts[0].valid_data_length(), _MFT_BITMAP_MAX_BYTES)
                runs = []
                vcn = 0
                for part in parts:
                    if part.resident or part.first_cluster() != vcn:
                        whole = False
                        break
                    for lcn, count in part.runs():
                        if lcn is None and vcn * self._volume.cluster_size < size:
                            whole = False
                        runs.append((lcn, count))
                        vcn += count
                bitmap = self._volume._read_runs(runs, 0, size)
        except (NtfsUnallocError, NativeImageError, OSError):
            return 0, False
        missing = int.from_bytes(bitmap, "little") & ~int.from_bytes(self._in_place, "little")
        whole = whole and len(bitmap) == parts[0].data_size() and len(bitmap) * 8 >= self._volume.mft_record_count
        return (missing >> FIRST_USER_RECORD).bit_count(), whole

    def _record(self, number: int) -> bytes | None:
        self._mft.seek(number * self._record_size)
        return apply_fixups(self._mft.read(self._record_size))

    def _read_folder(self, number: int) -> _Folder | None:
        record = self._record(number)
        if record is None:
            return None
        # WHY: NTFS lets a folder with an $ATTRIBUTE_LIST keep its $FILE_NAME in another MFT record.
        names = [name for name in _names(self.all_attributes(number, record)[0]) if name.namespace != _DOS_NAMESPACE]
        flags = int.from_bytes(record[0x16:0x18], "little")
        sequence = int.from_bytes(record[0x10:0x12], "little")
        return _Folder(bool(flags & _IN_USE), bool(flags & _DIRECTORY), sequence, names[0] if names else None)

    def _path(self, name: _Name) -> tuple[str, str, list[int]]:
        """The path, its state and parent record numbers from the immediate folder upwards."""
        parts = [name.text]
        parents: list[int] = []
        for _ in range(_MAX_PATH_DEPTH):
            if name.parent == ROOT_RECORD:
                return "/".join(reversed(parts)), PATH_COMPLETE, parents
            folder = self.folder(name.parent)
            if folder is None or (folder.is_dir and folder.name is None):
                state = PATH_PARENT_GONE
            elif folder.is_dir and (
                folder.sequence == name.parent_sequence
                if folder.in_use
                else _was_freed_from(folder.sequence, name.parent_sequence)
            ):
                assert folder.name is not None
                parents.append(name.parent)
                name = folder.name
                parts.append(name.text)
                continue
            else:
                state = PATH_PARENT_REUSED
            why = "기록 없음" if state == PATH_PARENT_GONE else "기록이 다른 파일에 재사용됨"
            return "/".join([f"(상위 폴더 {name.parent}번 {why})", *reversed(parts)]), state, parents
        return "/".join(["(상위 폴더 기록이 서로를 가리킴)", *reversed(parts)]), PATH_PARENT_GONE, parents

    def all_attributes(self, number: int, record: bytes) -> tuple[list[_Attribute], bool]:
        """The attributes of a record and its extension records, and whether all of them are still there."""
        attributes = list(record_attributes(record))
        listing = next((a for a in attributes if a.type_code == _ATTR_ATTRIBUTE_LIST), None)
        if listing is None:
            return attributes, True
        try:
            content = (
                listing.value()
                if listing.resident
                else self._volume._read_runs(listing.runs(), 0, min(listing.data_size(), _MAX_ATTRIBUTE_LIST_BYTES))
            )
        except (NtfsUnallocError, NativeImageError, OSError):
            return attributes, False
        sequence = int.from_bytes(record[0x10:0x12], "little")
        whole, offset, extensions = True, 0, set()
        while offset + 26 <= len(content):
            length = int.from_bytes(content[offset + 4 : offset + 6], "little")
            if length < 26:
                whole = False
                break
            extensions.add(_reference(content, offset + 16)[0])
            offset += length
        for extension in sorted(extensions - {number}):
            other = self._record(extension)
            base, base_sequence = _reference(other, 0x20) if other is not None else (0, 0)
            if other is None or base != number or not _was_freed_from(sequence, base_sequence):
                whole = False
            else:
                attributes += record_attributes(other)
        return attributes, whole

    def _content(self, attributes: list[_Attribute], whole: bool) -> dict[str, object]:
        """Size of the unnamed stream and how many of its clusters another file uses now."""
        parts = [a for a in attributes if a.type_code == _ATTR_DATA and not a.named]
        resident = next((a for a in parts if a.resident), None)
        if resident is not None:
            size = len(resident.value())
            return {"size": size, "content": CONTENT_RESIDENT if size else CONTENT_EMPTY}
        parts.sort(key=lambda part: int.from_bytes(part.raw[0x10:0x18], "little"))
        if not parts:
            return {"size": 0, "content": CONTENT_UNKNOWN}
        size = parts[0].data_size()
        facts: dict[str, object] = {"size": size}
        # WHY: NTFS returns zeros past the valid data length and so do the extraction engines: clusters there hold none of the file.
        valid = min(parts[0].valid_data_length(), size)
        if valid < size:
            facts["valid_size"] = valid
        unknown: dict[str, object] = {**facts, "content": CONTENT_UNKNOWN}
        needed = -(-valid // self._volume.cluster_size)
        vcn = total = used = 0
        start_reused = False
        try:
            for part in parts:
                if int.from_bytes(part.raw[0x10:0x18], "little") != vcn:
                    return unknown
                for lcn, count in part.runs():
                    wanted = min(count, needed - vcn)
                    vcn += count
                    if lcn is None or wanted <= 0:
                        continue
                    in_use = self._clusters.used(lcn, wanted)
                    if in_use is None:
                        return unknown
                    if vcn == count:
                        start_reused = self._clusters.used(lcn, 1) == 1
                    total, used = total + wanted, used + in_use
        except (NtfsUnallocError, NativeImageError, OSError):
            return unknown
        if not whole or vcn < needed:
            return unknown
        state = CONTENT_FREE if not used else CONTENT_REUSED if used == total else CONTENT_PARTLY_REUSED
        return {
            **facts,
            "content": state if size else CONTENT_EMPTY,
            "content_clusters": total,
            "reused_clusters": used,
            "start_reused": start_reused,
        }

    def rows(
        self, walked: _OutputNames | None = None, renamed: Mapping[tuple[object, object], str] | None = None
    ) -> Iterator[dict[str, object]]:
        """A row per deleted file, then one more for each that a stale folder index still leads to."""
        indexed: dict[tuple[int, str], tuple[str, list[dict[str, object]]]] = {}
        for number, raw in self._records():
            if raw[0x16] & (_IN_USE | _DIRECTORY):
                self._on_existing(number, raw)
                continue
            record = apply_fixups(raw)
            if record is None:
                continue
            attributes, whole = self.all_attributes(number, record)
            names = _names(attributes)
            if not names and number not in self._written:
                continue
            path, state, parents = self._path(names[0]) if names else (f"(이름 없는 MFT 레코드 {number})", PATH_UNNAMED, [])
            content = self._content(attributes, whole)
            written = self._written.get(number)
            leaf = written or f"{number}-{_safe_component(names[0].text)}"
            row: dict[str, object] = {
                "output_path": f"{DELETED_SWEEP_DIR}/{leaf}",
                "source_path": path,
                "path_state": state,
                "record": number,
                "sequence": int.from_bytes(record[0x10:0x12], "little"),
                "written": written is not None,
                **content,
                **_times(attributes, names),
            }
            self._count(row)
            yield row
            if state != PATH_COMPLETE:
                continue
            if walked is not None:
                listed = self._walked_path(walked, parents, number)
            elif renamed is not None and (number, path) in renamed:
                listed = renamed[number, path]
            else:
                if listed := self._listed_as_existing(path, content, attributes):
                    key = names[0].parent, names[0].text.casefold()
                    indexed.setdefault(key, (listed, []))[1].append(row)
                continue
            if listed and os.path.isfile(extended_length_path(self._extract_dir / listed)):
                yield {**row, "output_path": listed, "still_indexed": True}
        if indexed:
            existing = self._existing_names(set(indexed))
            for key, (listed, copies) in indexed.items():
                if key not in existing:
                    match = copies[0] if len(copies) == 1 else self._matching_copy(listed, copies)
                    yield {**match, "output_path": listed, "still_indexed": True}

    def _walked_path(self, walked: _OutputNames, parents: list[int], number: int) -> str:
        """Follow the records the walk actually copied, even if two names or two versions coincide."""
        entry = walked.root
        for segment in (*reversed(parents), number):
            child = entry.children.get(segment)
            if child is None:
                return ""
            entry = child
        return entry.path.relative_to(self._extract_dir).as_posix() if entry.path is not None else ""

    def _matching_copy(self, listed: str, copies: list[dict[str, object]]) -> dict[str, object]:
        """Without the walk's record numbers, distinguish identical paths, sizes and modification times by content."""
        try:
            body = _hash_file(self._extract_dir / listed)
            matches = [row for row in copies if _hash_file(self._extract_dir / str(row["output_path"])) == body]
            if len(matches) == 1:
                return matches[0]
        except (OSError, ValueError):
            pass
        return {
            "source_path": copies[0]["source_path"], "path_state": PATH_COMPLETE, "record": None,
            "written": True, "size": copies[0]["size"], "content": CONTENT_UNKNOWN,
        }

    def _count(self, row: dict[str, object]) -> None:
        self.counts["listed"] += 1
        self.counts["recovered"] += bool(row["written"])
        self.counts[f"path-{row['path_state']}"] += 1
        self.counts[f"content-{row['content']}"] += 1
        self.counts["not-written-whole"] += "valid_size" in row

    def _listed_as_existing(self, path: str, content: dict[str, object], attributes: list[_Attribute]) -> str:
        """The place in the tree of existing files when the file there can only be a copy of this record."""
        relative = "/".join(_safe_component(part) for part in path.split("/"))
        times = _restorable_times(attributes)
        try:
            found = os.stat(extended_length_path(self._extract_dir / relative))
        except (OSError, ValueError):
            return ""
        return relative if times is not None and (found.st_mtime_ns, found.st_size) == (times[1], content["size"]) else ""

    def _existing_names(self, wanted: set[tuple[int, str]]) -> set[tuple[int, str]]:
        """Which of the ``(folder, case-folded name)`` pairs a record in use holds now."""
        found: set[tuple[int, str]] = set()
        folders = re.compile(b"|".join(re.escape(parent.to_bytes(6, "little")) for parent, _name in wanted))
        for _number, raw in self._records():
            record = apply_fixups(raw) if raw[0x16] & _IN_USE else None
            if record is not None and folders.search(record):
                found.update((name.parent, name.text.casefold()) for name in _names(list(record_attributes(record))))
        return found & wanted


def deleted_file_notes(facts: dict[str, object]) -> list[str]:
    """Korean statements on what the recovered deleted files do and do not prove."""
    if facts.get("error"):
        return [
            f"삭제 파일의 원래 경로와 시각을 $MFT에서 읽지 못했습니다({facts['error']}). "
            f"{DELETED_SWEEP_DIR} 폴더의 파일은 삭제 파일이지만 목록에 원래 경로가 없습니다."
        ]
    counts = facts.get("counts")
    if not isinstance(counts, dict) or not counts.get("listed"):
        return []

    def number(key: str) -> int:
        return int(counts.get(key, 0))

    text = f"MFT에 기록이 남은 삭제 파일은 {number('listed'):,}개이고 이 가운데 {number('recovered'):,}개를 추출했습니다."
    reused, partly = number(f"content-{CONTENT_REUSED}"), number(f"content-{CONTENT_PARTLY_REUSED}")
    if reused or partly:
        text += (
            f" 저장 위치 전체를 지금 다른 파일이 쓰는 것이 {reused:,}개, 일부를 쓰는 것이 {partly:,}개입니다. "
            "그 부분의 내용은 삭제된 파일의 것이 아닙니다."
        )
    if number(f"content-{CONTENT_FREE}"):
        text += (
            f" 저장 위치가 지금 비어 있는 {number(f'content-{CONTENT_FREE}'):,}개도 "
            "그 사이 다른 파일이 썼다가 지웠다면 내용이 다를 수 있습니다."
        )
    if number("not-written-whole"):
        text += (
            f" {number('not-written-whole'):,}개는 정해 둔 크기만큼 내용이 기록되지 않은 파일이라 "
            "뒷부분은 Windows에서처럼 0으로 채웠습니다."
        )
    broken = number(f"path-{PATH_PARENT_GONE}") + number(f"path-{PATH_PARENT_REUSED}")
    if broken:
        text += f" {broken:,}개는 상위 폴더 기록이 없거나 재사용되어 원래 경로의 앞부분을 알 수 없습니다."
    return [f"{text} 목록은 {DELETED_FILE_LOG_NAME}에 있습니다."]
