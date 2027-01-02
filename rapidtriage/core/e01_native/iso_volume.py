"""Read-only ISO 9660 and Joliet discs (ECMA-119, Joliet Specification 1995), every session of them.

A multisession CD-R gets a new volume descriptor set with each session, and its extents count from the
start of the disc. The last session is the disc as it is shown; the ones before it are its older states.
"""

from __future__ import annotations

import datetime as dt
import struct
from collections.abc import Generator, Iterator
from typing import Any

from ..iso9660 import (
    FIRST_DESCRIPTOR_SECTOR,
    JOLIET_ESCAPES,
    SECTOR,
    _text,
    file_name,
    volume_time,
)
from .disc_volume import (
    LATER_RECORDS,
    MAX_STATES,
    OLDER_STATE_SHOWN,
    DiscNode,
    DiscVolume,
    Extent,
    Session,
)
from .fat_volume import (
    ATTR_DIRECTORY,
    BROKEN_CHAIN,
    CHAIN_LOOP,
    INVALID_ENTRY,
    OUT_OF_VOLUME,
    ClusterMap,
    FatEntryError,
    FatNode,
    FatTime,
)
from .media import NativeImageError

PRIMARY_DESCRIPTOR = b"\x01CD001\x01"
_MAX_DIRECTORY_BYTES = 64 << 20
_HIDDEN, _DIRECTORY, _MORE_EXTENTS = 0x01, 0x02, 0x80


def is_iso(head: bytes) -> bool:
    """Whether the descriptors ``head`` (from byte 32768) begin with an ISO 9660 one."""
    return head[1:6] == b"CD001"


def _time(data: bytes) -> FatTime | None:
    year, month, day, hour, minute, second, quarters = struct.unpack("<BBBBBBb", data)
    try:
        return FatTime(dt.datetime(1900 + year, month, day, hour, minute, second), 15 * quarters)
    except ValueError:
        return None


class IsoVolume(DiscVolume):
    """The ISO 9660 volume at ``base`` of an opened image, as ``_FatWalk`` reads a volume."""

    filesystem = "ISO9660"

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        self.serial = 0
        self._set_blocks(SECTOR)
        self._stated_ends: dict[int, tuple[int, int]] = {}
        """Where a session ends by its own size, by the block of its root: when the size counts from the disc, and from the session."""
        self._written: dict[int, tuple[int, str | None]] = {}
        """First block of a session and when it was written, by the block of its root."""
        self._cut_sessions: list[tuple[int, int]] = []
        """Block of the descriptor and of the root of each session whose root lies behind the end of the image."""
        # WHY: File format: a session has its root behind its descriptors. Those of an ISO file stored on the disc can name an earlier folder of
        # the disc, which is no state of it; they serve only where no session has descriptors of its own.
        found = list(self._find_sessions())
        own = [session for number, session in found if number < session[1].first_cluster]
        self._sessions = own or [session for _number, session in found]
        if not self._sessions:
            raise NativeImageError("ISO 9660 볼륨 정보를 읽지 못해 파일을 추출할 수 없습니다(이미지가 잘렸거나 디스크가 손상됨)")
        # WHY: An ISO 9660 size field can be wrong, but a verified next session bounds the current one.
        self._next_session: dict[int, int] = {}
        self._size_mismatch = False
        for (_, root, _), (_, following, _) in zip(self._sessions, self._sessions[1:]):
            start = self._written[following.first_cluster][0] * SECTOR
            if start > root.first_cluster * SECTOR:
                self._next_session[root.first_cluster] = start
        self.volume_name, self._root, self._joliet = self._sessions[-1]
        # WHY: Rewritten ISO 9660 descriptors can repeat the newest root.
        self._next_session.pop(self._root.first_cluster, None)

    def _find_sessions(self) -> Iterator[tuple[int, tuple[str, DiscNode, bool]]]:
        """Each session with the block of its first descriptor."""
        for offset, data in self.readable_blocks():
            position = data.find(PRIMARY_DESCRIPTOR)
            while position >= 0:
                if position % SECTOR == 0 and position + SECTOR <= len(data):
                    number = (offset + position) // SECTOR
                    session = self._session(number, data[position : position + SECTOR])
                    if session is not None:
                        yield number, session
                position = data.find(PRIMARY_DESCRIPTOR, position + 1)

    @property
    def has_full_names(self) -> bool:
        """Whether the session in force has the names of Joliet; the others are cut to a few capital letters."""
        return self._joliet

    def files_by_session(self) -> dict[int, dict[str, DiscNode]]:
        """The files of each session by path, under its first block."""
        found = {}
        for _ in self._states():
            assert self._root is not None
            found[self._written[self._root.first_cluster][0]] = dict(self._tree())
        return found

    def sessions(self) -> list[Session]:
        found = []
        for _ in self._states():
            assert self._root is not None
            start, written = self._written[self._root.first_cluster]
            found.append(Session(start, None if written is None else dt.datetime.fromisoformat(written), self._content_places()))
        return found[::-1]

    def _session(self, number: int, primary: bytes) -> tuple[str, DiscNode, bool] | None:
        """The session whose primary descriptor is block ``number``; None for one of an ISO file stored on the disc."""
        joliet, chosen = False, primary
        for following in range(number + 1, number + FIRST_DESCRIPTOR_SECTOR):
            data = self._try_read(following * SECTOR, SECTOR)
            if not isinstance(data, bytes) or data[1:6] != b"CD001" or data[0] == 255:
                break
            if data[0] == 2 and data[88:91] in JOLIET_ESCAPES:
                joliet, chosen = True, data
        extent, size = struct.unpack_from("<I4xI", chosen, 158)
        start = extent + chosen[157]  # WHY: ISO 9660 puts an extended attribute record before the content
        begin, stated = (number - FIRST_DESCRIPTOR_SECTOR) * SECTOR, self._stated_size(primary)
        head = self._try_read(start * SECTOR, 34)
        # WHY: ISO 9660 extents count from the start of the disc, so only a session of this disc finds its root there.
        if not isinstance(head, bytes) or head[0] < 34 or head[32:34] != b"\x01\0" or struct.unpack_from("<I", head, 2)[0] != extent:
            # WHY: File format: a root lies inside its session. The first descriptor is that of the disc; a rewritable one has the last session there.
            if self._image_end <= start * SECTOR and (not begin or start * SECTOR < begin + stated):
                self._cut_sessions.append((number, start))
            return None
        self._written[start] = number - FIRST_DESCRIPTOR_SECTOR, volume_time(primary[813:830])
        if number < start:
            self._stated_ends[start] = stated, begin + stated
        root = DiscNode("", True, size, start, 0, ATTR_DIRECTORY, extents=((start, size),))
        return _text(chosen[40:72], joliet), root, joliet

    @staticmethod
    def _stated_size(primary: bytes) -> int:
        """Bytes of the volume by its descriptor, which has the number of blocks in both byte orders; 0 when they differ."""
        blocks, same = struct.unpack_from("<I", primary, 80)[0], struct.unpack_from(">I", primary, 84)[0]
        return blocks * struct.unpack_from("<H", primary, 128)[0] if blocks == same else 0

    def missing_end(self, *, unread: bool) -> tuple[str, str]:
        assert self._root is not None
        root = self._root.first_cluster
        if any(newer > root and not self.in_a_file(number) for number, newer in self._cut_sessions):
            return (
                "마지막에 구운 세션의 폴더 목록이 이미지의 끝보다 뒤에 있습니다. 이미지의 끝이 잘려 그 앞 세션의 파일 목록으로 읽었습니다. "
                f"{OLDER_STATE_SHOWN}"
            ), ""
        if self.later_records:
            return LATER_RECORDS, ""
        # WHY: File format: a burner counts the size of a later session from the start of that session or from that of the disc. A size that
        # ends before the root is of the first kind. Else only a file behind the end of the image tells, so that no whole disc is called cut.
        of_disc, of_session = self._stated_ends.get(root, (0, 0))
        end = of_session if unread or of_disc <= root * SECTOR else of_disc
        if end <= self._image_end:
            if self._size_mismatch:
                return "", (
                    "ISO 9660 볼륨에 적힌 크기와 폴더 목록의 파일 위치가 다릅니다. "
                    "이미지 안에서 다음 세션이 시작되기 전까지 목록에 적힌 범위를 읽었습니다. 해당 파일의 내용을 확인하세요."
                )
            return "", ""
        return (
            f"이미지가 디스크에 적힌 크기보다 {end - self._image_end:,}바이트 짧습니다"
            f"(적힌 끝 {end:,}바이트, 이미지의 끝 {self._image_end:,}바이트). 이미지의 끝이 잘린 것으로 보입니다. "
            "빠진 자리에 있던 파일은 결과에 없습니다. 그 뒤에 이어 구운 세션이 있었다면 이 이미지로는 알 수 없고, "
            "그때는 지워진 파일이 지금 있는 파일로 나올 수 있습니다. 이미지를 원본 디스크나 취득 기록의 크기, 해시와 비교하세요."
        ), ""

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        folder = self._root if directory is None else directory
        assert isinstance(folder, DiscNode)
        if folder.size > _MAX_DIRECTORY_BYTES or not 0 < folder.first_cluster < self.last_cluster:
            raise FatEntryError(INVALID_ENTRY if folder.size > _MAX_DIRECTORY_BYTES else OUT_OF_VOLUME)
        if not claims.claim(folder.first_cluster, 1):
            raise FatEntryError(CHAIN_LOOP)
        if directory is None and not self._within_session(folder.first_cluster * SECTOR + folder.size):
            raise FatEntryError(OUT_OF_VOLUME)
        data = b"".join(self._content(folder))
        position = 0
        parts: list[bytes] = []
        opened = b""
        offset = 0
        while position < len(data):
            length = data[position]
            if not length:
                position = (position // SECTOR + 1) * SECTOR  # WHY: ISO 9660 records never span two sectors
                continue
            record = data[position : position + length]
            valid = length >= 34 and len(record) == length and 33 + record[32] <= length
            name = record[33 : 33 + record[32]] if valid else b""
            if parts and name != opened:
                yield self._node(opened, parts, offset)
                parts.clear()
            if not valid:
                yield FatEntryError(INVALID_ENTRY)
                position = (position // SECTOR + 1) * SECTOR
                continue
            if name not in (b"\0", b"\x01"):
                parts.append(record)
                opened = name
                offset = folder.first_cluster * SECTOR + position
                if not record[25] & _MORE_EXTENTS:
                    yield self._node(name, parts, offset)
                    parts.clear()
            position += length
        if parts:
            yield self._node(opened, parts, offset)

    def _within_session(self, end: int) -> bool:
        """An extent may contradict the descriptor but cannot take bytes from another session."""
        assert self._root is not None
        root = self._root.first_cluster
        limit = self._next_session.get(root, self._size)
        if end > limit:
            return False
        stated = self._stated_ends.get(root)
        if stated is not None and end > stated[0] and not end <= stated[1] <= limit:
            self._size_mismatch = True
        return True

    def _node(self, raw_name: bytes, parts: list[bytes], offset: int) -> DiscNode:
        flags = parts[-1][25]
        name = (_text if flags & _DIRECTORY else file_name)(raw_name, self._joliet)
        error = BROKEN_CHAIN if flags & _MORE_EXTENTS else ""
        extents: list[Extent] = []
        interleaved = False
        size = 0
        for record in parts:
            first, length = struct.unpack_from("<I4xI", record, 2)
            size += length
            first += record[1]
            unit, gap = record[26:28]
            if gap and not unit:
                error = INVALID_ENTRY
                continue
            count = (length - 1) // (unit * SECTOR) if length and gap else 0
            if length and not self._within_session(first * SECTOR + length + count * gap * SECTOR):
                error = OUT_OF_VOLUME
                continue
            interleaved |= count > 0
            extents.append((first, length))
        return DiscNode(
            name=name or "_",
            is_dir=bool(flags & _DIRECTORY),
            size=size,
            first_cluster=int.from_bytes(parts[0][2:6], "little") + parts[0][1],
            entry_offset=offset,
            attributes=(flags & _HIDDEN) << 1 | (ATTR_DIRECTORY if flags & _DIRECTORY else 0),
            modified=_time(parts[-1][18:25]),
            extents=tuple(extents),
            interleave=tuple((part[26], part[27]) for part in parts) if interleaved and not error else (),
            content_error=error,
        )

    def _earlier_states(self) -> Generator[None, None, None]:
        newest = self._root, self._joliet
        try:
            for session in self._sessions[-2 : -MAX_STATES : -1]:
                _label, self._root, self._joliet = session
                yield
        finally:
            self._root, self._joliet = newest
