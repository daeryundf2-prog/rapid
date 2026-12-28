"""Renames of user files in the part of a $UsnJrnl the bounded scan does not reach.

A journal of a Windows PC holds hundreds of thousands of records, and the scan window ends within the first
seconds of them. This walks the rest record by record and decodes only the renames a reviewer asks about.
"""

from __future__ import annotations

import struct
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from pathlib import Path

from ....core import collection_index
from ....core.files.categories import CATEGORY_RULES
from .constants import NATIVE_SCAN_LIMIT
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
RENAME_LIMIT = 5000
"""Renames listed per journal, the newest; each has a record with the old and one with the new name."""
_RENAME_OLD, _RENAME_NEW, _CLOSE = 0x1000, 0x2000, 0x80000000
_LAYOUTS = {2: USN_V2_LAYOUT, 3: USN_V3_LAYOUT}
_MAX_RECORD_BYTES = 65_536
_OPEN_RENAMES = 10_000
_NOTED_OFFSETS = 5


@dataclass
class LaterRenames:
    """``listed``: parsed records in journal order; ``found``: every rename seen."""

    found: int = 0
    of_user_files: int = 0
    listed: list[dict[str, object]] = field(default_factory=list)
    unread_offsets: list[int] = field(default_factory=list)
    """Journal offsets of the records of listed renames whose name could not be read."""
    error: str = ""

    def note(self) -> str:
        """What of the journal behind the scanned part is in the list, in Korean; empty when there is no rename."""
        if self.error:
            return f"$UsnJrnl의 뒷부분을 끝까지 읽지 못해 이름 변경 기록이 빠졌을 수 있습니다({self.error})."
        if not self.found:
            return ""
        text = (
            f"$UsnJrnl의 나머지 부분에 이름 변경이 {self.found:,}건 있고, 이 가운데 문서, 사진, 영상, 압축 파일, "
            f"메일, 데이터베이스 이름이 들어간 {self.of_user_files:,}건을 "
        )
        text += "찾았습니다." if self.unread_offsets else "찾아 목록에 넣었습니다."
        if self.of_user_files > RENAME_LIMIT:
            text += f" 최근 {RENAME_LIMIT:,}건까지만 넣었습니다."
        if self.unread_offsets:
            offsets = ", ".join(f"{offset:,}" for offset in self.unread_offsets[:_NOTED_OFFSETS])
            more = " 등" if len(self.unread_offsets) > _NOTED_OFFSETS else ""
            text += (
                f" 이전 이름이나 새 이름 기록 {len(self.unread_offsets):,}개는 읽지 못해 목록에 없습니다"
                f"(저널 오프셋 {offsets}{more})."
            )
        return text + " 그 밖의 변경 기록은 목록에 없습니다."


def find_later_renames(path: Path, start: int) -> LaterRenames:
    """The renames recorded after byte ``start`` whose old or new name is that of a user file."""
    result = LaterRenames()
    kept: deque[tuple[tuple[int, bytes], tuple[int, bytes]]] = deque(maxlen=RENAME_LIMIT)
    opened: OrderedDict[bytes, tuple[int, bytes]] = OrderedDict()
    try:
        with collection_index.open_content(path) as journal:
            # Rebuild pending OLD records across the scan boundary. Completed prefix pairs
            # are already listed by the caller and must not consume the tail quota.
            if start:
                offset = max(0, start - NATIVE_SCAN_LIMIT)
                journal.seek(offset)
                prefix = journal.read(start - offset)
                _walk(prefix, offset, opened, deque(maxlen=0), LaterRenames(), reserve=0, phase=None)
            journal.seek(start)
            base, blob, phase = start, b"", None
            while chunk := journal.read(NATIVE_SCAN_LIMIT):
                blob += chunk
                used, phase = _walk(blob, base, opened, kept, result, reserve=_MAX_RECORD_BYTES, phase=phase)
                base, blob = base + used, blob[used:]
            _walk(blob, base, opened, kept, result, reserve=0, phase=phase)
    except OSError as exc:
        result.error = str(exc)
    for pair in kept:
        for record in pair:
            if record[0] < start:
                continue
            parsed = _parsed(*record)
            if parsed:
                result.listed.append(parsed)
            else:
                result.unread_offsets.append(record[0])
    return result


def _record_phase(blob: bytes, base: int, nonzero: int) -> int | None:
    """The journal offset modulo 8 at which records start.

    It is 0 in a whole journal. A copy cut at another place holds its records at a shifted phase. ``blob`` can start
    within a record whose bytes look like a header, so only a record that another one follows shows the phase."""
    # Up to two low bytes of the little-endian record length can be zero.
    for first in range(max(0, nonzero - 2), min(nonzero + 2 * _MAX_RECORD_BYTES, len(blob) - 6)):
        length, major = struct.unpack_from("<IH", blob, first)
        if _is_header(length, major) and first + length + 6 <= len(blob):
            if _is_header(*struct.unpack_from("<IH", blob, first + length)):
                return (base + first) % 8
    return None  # Another read may supply the next header.


def _is_header(length: int, major: int) -> bool:
    if length % 8 or length > _MAX_RECORD_BYTES:
        return False
    if major == 4:
        return length >= 64
    return major in _LAYOUTS and length >= _LAYOUTS[major]["minimum_length"]


def _walk(
    blob: bytes,
    base: int,
    opened: OrderedDict[bytes, tuple[int, bytes]],
    kept: deque[tuple[tuple[int, bytes], tuple[int, bytes]]],
    result: LaterRenames,
    *,
    reserve: int,
    phase: int | None,
) -> tuple[int, int | None]:
    """Read the records of ``blob``, which starts at offset ``base`` of the journal; return bytes used and the detected phase.

    A record in the last ``reserve`` bytes may go on in the next part and is left for it."""
    if len(blob) <= reserve:
        return 0, phase
    if phase is None:
        first = _USN_NONZERO_BYTE.search(blob)
        if first is None:
            # Only the two low bytes of a length can precede the first nonzero
            # byte in the next read. Empty space establishes no alignment.
            return max(0, len(blob) - 2), None
        phase = _record_phase(blob, base, first.start())
    alignment = phase or 0
    offset, end = (alignment - base) % 8, len(blob) - reserve
    while offset + 60 <= end:
        length, major = struct.unpack_from("<IH", blob, offset)
        if not length:
            padding = _USN_NONZERO_BYTE.search(blob, offset, end)
            # WHY: Record format: records start at multiples of 8 bytes of the journal, not of this read buffer.
            next_byte = padding.start() if padding is not None else end
            aligned = next_byte - (base + next_byte - alignment) % 8
            offset = max(aligned, offset + 8)
            continue
        if not _is_header(length, major) or offset + length > len(blob):
            offset += 8
            continue
        layout = _LAYOUTS.get(major)
        if layout is not None:
            (reason,) = struct.unpack_from("<I", blob, offset + layout["reason_offset"])
            if reason & (_RENAME_OLD | _RENAME_NEW) and not reason & _CLOSE:
                record = (base + offset, blob[offset : offset + length])
                file = record[1][layout["file_reference_offset"] :][: layout["reference_size"]]
                _pair(record, file, bool(reason & _RENAME_NEW), opened, kept, result)
        offset += length
    return min(offset, len(blob)), phase


def _pair(
    record: tuple[int, bytes],
    file: bytes,
    renamed: bool,
    opened: OrderedDict[bytes, tuple[int, bytes]],
    kept: deque[tuple[tuple[int, bytes], tuple[int, bytes]]],
    result: LaterRenames,
) -> None:
    if not renamed:
        opened[file] = record
        if len(opened) > _OPEN_RENAMES:
            opened.popitem(last=False)
        return
    before = opened.pop(file, None)
    if before is None:
        return
    result.found += 1
    if any(_name(raw).lower().endswith(USER_FILE_EXTENSIONS) for _offset, raw in (before, record)):
        result.of_user_files += 1
        kept.append((before, record))


def _name(raw: bytes) -> str:
    layout = _LAYOUTS[int.from_bytes(raw[4:6], "little")]
    length, offset = struct.unpack_from("<HH", raw, layout["name_length_offset"])
    return raw[offset : offset + length].decode("utf-16-le", "replace")


def _parsed(offset: int, raw: bytes) -> dict[str, object]:
    record = parse_usn_record_at(raw, 0) or {}
    return {key: int(value) + offset if key in USN_FILE_OFFSETS else value for key, value in record.items()}
