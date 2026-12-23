"""Read-only UDF 1.02-2.01 discs, with the earlier states a write-once disc keeps.

Written from the published specifications only: ECMA-167 (3rd edition) for the structures and OSTA
*Universal Disk Format Specification* revision 2.01 (sections 2.1.5 domain, 2.1.1 character sets, 2.2.8
virtual partition map, 2.2.10 virtual allocation table, 3.1.1 time stamps).

Windows writes a CD-R "like a USB flash drive" by appending: every change leaves a new virtual allocation
table (VAT) that points to the one before it. The newest table gives the disc as it is shown; each older
one gives it as it was then, so files deleted or renamed since are still there under their old names.
"""

from __future__ import annotations

import binascii
import datetime as dt
import struct
from array import array
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from .fat_volume import (
    ATTR_DIRECTORY,
    BROKEN_CHAIN,
    CHAIN_LOOP,
    COPY_BYTES,
    INVALID_ENTRY,
    OUT_OF_VOLUME,
    ClusterMap,
    EarlierEntry,
    FatEntryError,
    FatFamilyVolume,
    FatNode,
    FatTime,
)
from .media import NativeImageError

_RECOGNITION_BLOCK = 2048
UDF_RECOGNITION_OFFSET = 32 << 10
UDF_RECOGNITION_BYTES = 16 * _RECOGNITION_BLOCK
_BLOCK_SIZES = (2048, 512, 4096)
_ANCHOR, _TERMINATOR = 2, 8
_PRIMARY, _PARTITION, _LOGICAL_VOLUME = 1, 5, 6
_FILE_SET, _FILE_IDENTIFIER, _ALLOCATION_EXTENT = 256, 257, 258
_FILE_ENTRY, _EXTENDED_FILE_ENTRY = 261, 266
_DIRECTORY_TYPE, _STREAM_TYPE, _VAT_TYPE = 4, 13, 248
_UNUSED = 0xFFFF_FFFF
_FID_HIDDEN, _FID_DIRECTORY, _FID_DELETED, _FID_PARENT = 1, 2, 4, 8
_ATTR_HIDDEN = 0x02
_NO_ZONE = -2047
_MAX_DESCRIPTORS = 256
_MAX_EXTENTS = 1 << 20
_MAX_DIRECTORY_BYTES = 64 << 20
_MAX_VAT_BYTES = 64 << 20
_MAX_STATES = 4096
_VAT_TAIL_BLOCKS = 512

Extent = tuple[int | None, int]
"""``(first block on the disc, bytes)``; no block for a part that was never recorded and reads as zeros."""


@dataclass(slots=True)
class UdfNode(FatNode):
    """A file or directory with its content located: extents, or bytes kept in the file entry itself."""

    extents: tuple[Extent, ...] = ()
    inline: bytes | None = None
    inline_offset: int = 0
    content_error: str = ""


def is_udf(head: bytes) -> bool:
    """Whether the volume recognition sequence ``head`` (from byte 32768) names UDF (ECMA-167 2/8.1, 3/9.1)."""
    names = [head[offset + 1 : offset + 6] for offset in range(0, len(head), _RECOGNITION_BLOCK)]
    return b"NSR02" in names or b"NSR03" in names


def _checked(data: bytes) -> int:
    """Tag identifier of a descriptor whose checksum and CRC hold, else 0 (ECMA-167 3/7.2)."""
    if len(data) < 16 or (sum(data[:4]) + sum(data[5:16])) & 0xFF != data[4]:
        return 0
    crc, length = struct.unpack_from("<HH", data, 8)
    if 16 + length > len(data) or binascii.crc_hqx(data[16 : 16 + length], 0) != crc:
        return 0
    return int.from_bytes(data[:2], "little")


def _characters(data: bytes) -> str:
    """OSTA compressed Unicode: the first byte gives the bits of each character."""
    if data[:1] == b"\x10":
        return data[1:].decode("utf-16-be", "replace")
    return data[1:].decode("latin-1") if data[:1] == b"\x08" else ""


def _dstring(field: bytes) -> str:
    return _characters(field[: min(field[-1], len(field) - 1)])


def _time(data: bytes) -> FatTime | None:
    zone, year, month, day, hour, minute, second, centi, hundred, micro = struct.unpack("<HhBBBBBBBB", data)
    offset = (zone & 0xFFF) - (0x1000 if zone & 0x800 else 0)
    try:
        moment = dt.datetime(year, month, day, hour, minute, second, centi * 10_000 + hundred * 100 + micro)
    except ValueError:
        return None
    return FatTime(moment, None if offset == _NO_ZONE or abs(offset) > 1440 else offset)


class UdfVolume(FatFamilyVolume):
    """The UDF volume at ``base`` of an opened image, as ``_FatWalk`` reads a volume."""

    filesystem = "UDF"

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        self.volume_name = ""
        self.revision = 0
        self.serial = 0
        self._partitions: dict[int, tuple[int, int]] = {}
        self._maps: list[tuple[int, bool]] = []
        self._vat: array[int] | None = None
        self._vat_block = _UNUSED
        self._file_set = b""
        try:
            self._read_volume()
        except FatEntryError:
            raise NativeImageError("UDF 볼륨 정보를 읽지 못해 파일을 추출할 수 없습니다(이미지가 잘렸거나 디스크가 손상됨)") from None

    def _block(self, number: int, count: int = 1) -> bytes:
        return self.read(number * self.cluster_size, count * self.cluster_size)

    def _read_volume(self) -> None:
        anchor = self._anchor()
        length, start = struct.unpack_from("<II", anchor, 16)
        self._read_descriptors(start, min(length // self.cluster_size, _MAX_DESCRIPTORS))
        if not self._file_set or not self._maps:
            raise FatEntryError(INVALID_ENTRY)
        if any(virtual for _number, virtual in self._maps):
            self._vat_block, self._vat = self._newest_vat()

    def _anchor(self) -> bytes:
        for block_size in _BLOCK_SIZES:
            blocks = self._size // block_size
            for number in (256, blocks - 1, blocks - 257, 512):
                if number * block_size + 512 > self._size or number < 0:
                    continue
                data = self.read(number * block_size, 512)
                if _checked(data) == _ANCHOR and int.from_bytes(data[12:16], "little") == number:
                    self._set_heap(2 * block_size, block_size, blocks)
                    self.last_cluster = blocks
                    self._heap_offset = 2 * block_size
                    return data
        raise FatEntryError(INVALID_ENTRY)

    def _read_descriptors(self, start: int, count: int) -> None:
        for number in range(start, start + count):
            data = self._block(number)
            kind = _checked(data)
            if kind == _TERMINATOR or not kind:
                return
            if kind == _PRIMARY and not self.volume_name:
                self.volume_name = _dstring(data[24:56])
            elif kind == _PARTITION:
                self._partitions[int.from_bytes(data[22:24], "little")] = struct.unpack_from("<II", data, 188)
            elif kind == _LOGICAL_VOLUME:
                self._read_logical_volume(data)

    def _read_logical_volume(self, data: bytes) -> None:
        self.volume_name = _dstring(data[84:212]) or self.volume_name
        self.revision = int.from_bytes(data[240:242], "little")
        self._file_set = data[248:264]
        self._maps = []
        offset = 440
        for _ in range(int.from_bytes(data[268:272], "little")):
            kind, length = data[offset], data[offset + 1]
            identifier = data[offset + 5 : offset + 28].rstrip(b"\0")
            if kind == 1 and length == 6:
                self._maps.append((int.from_bytes(data[offset + 4 : offset + 6], "little"), False))
            elif kind == 2 and identifier == b"*UDF Virtual Partition":
                self._maps.append((int.from_bytes(data[offset + 38 : offset + 40], "little"), True))
            else:
                name = identifier.decode("ascii", "replace").strip("*") or f"종류 {kind}"
                raise NativeImageError(
                    f"UDF {self.revision >> 8}.{self.revision & 0xFF:02x} 디스크이지만 이 판독기가 읽지 못하는 구조({name})를 씁니다. "
                    "Windows에서 이미지를 읽기 전용으로 연결해 파일을 복사한 뒤 그 폴더를 분석하십시오."
                )
            offset += length

    def _newest_vat(self) -> tuple[int, array[int]]:
        """The last VAT on the disc is the one in force (UDF 2.2.10); it is normally the last block written."""
        last = self._size // self.cluster_size - 1
        for number in range(last, -1, -1):
            if last - number == _VAT_TAIL_BLOCKS and self._partitions:
                last = -1  # WHY: an unfinished disc can end in unwritten blocks; the rest is searched as well
            vat = self._vat_at(number)
            if vat is not None:
                return number, vat[0]
        raise NativeImageError(
            "이 CD-R/DVD-R의 파일 위치표(VAT)를 찾지 못했습니다. 디스크 끝부분이 빠진 이미지일 수 있으니 전체를 다시 이미징하십시오."
        )

    def _vat_at(self, number: int) -> tuple[array[int], int] | None:
        """The VAT whose file entry is block ``number``, and the block of the VAT before it."""
        try:
            data = self._block(number)
            if _checked(data) not in (_FILE_ENTRY, _EXTENDED_FILE_ENTRY) or data[27] not in (0, _VAT_TYPE):
                return None
            node = self._node(data, number, self._virtual_owner(), "", 0)
            if node.size > _MAX_VAT_BYTES:
                return None
            table = b"".join(self._content(node))
        except FatEntryError:
            return None
        if data[27] == _VAT_TYPE and len(table) >= 152:
            header = int.from_bytes(table[:2], "little")
            previous = int.from_bytes(table[132:136], "little")
            table = table[header:]
        elif table[-35:-13].startswith(b"*UDF Virtual Alloc Tbl"):
            previous = int.from_bytes(table[-4:], "little")
            table = table[:-36]
        else:
            return None
        start = self._partitions[self._maps[self._virtual_owner()][0]][0]
        return array("I", table[: len(table) // 4 * 4]), _UNUSED if previous == _UNUSED else start + previous

    def _virtual_owner(self) -> int:
        """Reference of the real partition that the virtual one lies in."""
        number = next(number for number, virtual in self._maps if virtual)
        return next((index for index, entry in enumerate(self._maps) if entry == (number, False)), 0)

    def _place(self, block: int, reference: int) -> int:
        """Block on the disc of logical ``block`` of the partition ``reference``."""
        if reference >= len(self._maps):
            raise FatEntryError(OUT_OF_VOLUME)
        number, virtual = self._maps[reference]
        if virtual:
            if self._vat is None or block >= len(self._vat) or self._vat[block] == _UNUSED:
                raise FatEntryError(OUT_OF_VOLUME)
            block = self._vat[block]
        if number not in self._partitions:
            raise FatEntryError(OUT_OF_VOLUME)
        start, length = self._partitions[number]
        if block >= length:
            raise FatEntryError(OUT_OF_VOLUME)
        return start + block

    def _extents(self, data: bytes, kind: int, reference: int) -> Iterator[Extent]:
        """Allocation descriptors (ECMA-167 4/14.14.1): short ones or long ones, continued elsewhere if need be."""
        width = 16 if kind else 8
        seen: set[int] = set()
        position = 0
        while position + width <= len(data):
            length, block = struct.unpack_from("<II", data, position)
            target = int.from_bytes(data[position + 8 : position + 10], "little") if kind else reference
            position += width
            state, length = length >> 30, length & 0x3FFF_FFFF
            if not length:
                return
            if state == 3:
                place = self._place(block, target)
                following = self._block(place)
                if place in seen or _checked(following) != _ALLOCATION_EXTENT:
                    raise FatEntryError(CHAIN_LOOP if place in seen else BROKEN_CHAIN)
                seen.add(place)
                data = following[24 : 24 + int.from_bytes(following[20:24], "little")]
                position = 0
            elif state:
                yield None, length
            elif self._maps[target][1] if target < len(self._maps) else False:
                for index in range(self.clusters_for(length)):
                    yield self._place(block + index, target), min(self.cluster_size, length - index * self.cluster_size)
            else:
                yield self._place(block, target), length

    def _node(self, data: bytes, place: int, reference: int, name: str, entry_offset: int) -> UdfNode:
        """The file whose (extended) file entry is ``data`` (ECMA-167 4/14.9, 4/14.17)."""
        extended = _checked(data) == _EXTENDED_FILE_ENTRY
        if not extended and _checked(data) != _FILE_ENTRY:
            raise FatEntryError(INVALID_ENTRY)
        lengths, times = (208, (80, 92, 104)) if extended else (168, (72, 84, None))
        attributes_length, descriptors_length = struct.unpack_from("<II", data, lengths)
        size = int.from_bytes(data[56:64], "little")
        start = lengths + 8 + attributes_length
        descriptors = data[start : start + descriptors_length]
        kind = data[34] & 7
        created = _time(data[times[2] : times[2] + 12]) if times[2] else self._attribute_time(data[176:start])
        node = UdfNode(
            name=name,
            is_dir=data[27] in (_DIRECTORY_TYPE, _STREAM_TYPE),
            size=size,
            first_cluster=place,
            entry_offset=entry_offset,
            attributes=ATTR_DIRECTORY if data[27] == _DIRECTORY_TYPE else 0,
            created=created,
            modified=_time(data[times[1] : times[1] + 12]),
            accessed=_time(data[times[0] : times[0] + 12]),
        )
        if kind == 3:
            node.inline, node.inline_offset = descriptors, place * self.cluster_size + start
        elif kind > 1:
            node.content_error = INVALID_ENTRY
        else:
            try:
                extents = []
                for extent in self._extents(descriptors, kind, reference):
                    extents.append(extent)
                    if len(extents) > _MAX_EXTENTS:
                        raise FatEntryError(INVALID_ENTRY)
                node.extents = tuple(extents)
            except FatEntryError as exc:
                node.content_error = exc.reason
        return node

    @staticmethod
    def _attribute_time(attributes: bytes) -> FatTime | None:
        """Creation time in the File Times attribute (ECMA-167 4/14.10.5) of a plain file entry."""
        position = 24
        while position + 12 <= len(attributes):
            kind, length = struct.unpack_from("<I4xI", attributes, position)
            if length < 12:
                break
            if kind == 5 and length >= 32 and attributes[position + 16] & 1:
                return _time(attributes[position + 20 : position + 32])
            position += length
        return None

    def _content(self, node: UdfNode) -> Iterator[bytes]:
        if node.content_error:
            raise FatEntryError(node.content_error)
        left = node.size
        if node.inline is not None:
            yield node.inline[:left]
            return
        for block, length in node.extents:
            offset, length = (block or 0) * self.cluster_size, min(length, left)
            left -= length
            while length:
                piece = min(length, COPY_BYTES)
                yield bytes(piece) if block is None else self.read(offset, piece)
                offset += piece
                length -= piece
        if left:
            raise FatEntryError(BROKEN_CHAIN)

    def read_file(self, node: FatNode, claims: ClusterMap) -> Iterator[bytes]:
        """WHY: ``claims`` is left alone, since two names of one file (hard links) are allowed on UDF."""
        assert isinstance(node, UdfNode)
        return self._content(node)

    def deleted_content(self, node: FatNode) -> tuple[Iterator[bytes], int, str]:
        assert isinstance(node, UdfNode)
        return self._content(node), node.size, "earlier-state-recorded"

    def _root(self) -> UdfNode:
        block, reference = struct.unpack_from("<IH", self._file_set, 4)
        data = self._block(self._place(block, reference))
        if _checked(data) != _FILE_SET:
            raise FatEntryError(INVALID_ENTRY)
        return self._entry(data[400:416], "", 0)

    def _entry(self, icb: bytes, name: str, entry_offset: int) -> UdfNode:
        block, reference = struct.unpack_from("<IH", icb, 4)
        place = self._place(block, reference)
        return self._node(self._block(place), place, reference, name, entry_offset)

    def _identifiers(self, directory: UdfNode) -> Iterator[tuple[str, int, bytes, int] | FatEntryError]:
        """``(name, characteristics, ICB, position on the disc)`` of a directory's entries (ECMA-167 4/14.4)."""
        if directory.size > _MAX_DIRECTORY_BYTES:
            raise FatEntryError(INVALID_ENTRY)
        data = b"".join(self._content(directory))
        starts = [(directory.inline_offset, len(data))]
        if directory.inline is None:
            starts = [((block or 0) * self.cluster_size, length) for block, length in directory.extents]
        position = extent = passed = 0
        while position + 38 <= len(data):
            identifier, extra = data[position + 19], int.from_bytes(data[position + 36 : position + 38], "little")
            length = 38 + extra + identifier + 3 & ~3
            while extent + 1 < len(starts) and position >= passed + starts[extent][1]:
                passed += starts[extent][1]
                extent += 1
            if _checked(data[position : position + length]) != _FILE_IDENTIFIER:
                yield FatEntryError(INVALID_ENTRY)
                return
            name = _characters(data[position + 38 + extra : position + 38 + extra + identifier])
            yield name, data[position + 18], data[position + 20 : position + 36], starts[extent][0] + position - passed
            position += length

    def entries(self, directory: FatNode | None, claims: ClusterMap) -> Iterator[FatNode | FatEntryError]:
        folder = self._root() if directory is None else directory
        assert isinstance(folder, UdfNode)
        if not claims.claim(folder.first_cluster, 1):
            raise FatEntryError(CHAIN_LOOP)
        for found in self._identifiers(folder):
            if isinstance(found, FatEntryError):
                yield found
                continue
            name, flags, icb, offset = found
            if flags & (_FID_PARENT | _FID_DELETED):
                continue  # WHY: a deleted entry's ICB is cleared; an older VAT still has the entry as it was
            try:
                node = self._entry(icb, name or "_", offset)
            except FatEntryError as exc:
                yield exc
                continue
            if flags & _FID_HIDDEN:
                node.attributes |= _ATTR_HIDDEN
            yield node

    def orphan_directories(self, known: ClusterMap, tick: Callable[[], None]) -> Iterator[tuple[int, bool]]:
        return iter(())

    def earlier_entries(self) -> Iterator[EarlierEntry]:
        """What the older VATs show and the newest does not, from the most recent one back."""
        if self._vat is None:
            return
        newest, number = self._vat, self._vat_block
        named = {self._content_key(node): path for path, node in self._tree()}
        seen = {(key, path) for key, path in named.items()}
        states = {number}
        try:
            while len(states) < _MAX_STATES:
                state = self._vat_at(number)
                number = _UNUSED if state is None else state[1]
                earlier = None if number in states or number == _UNUSED else self._vat_at(number)
                if earlier is None:
                    return
                states.add(number)
                self._vat = earlier[0]
                for path, node in self._tree():
                    key = self._content_key(node)
                    if (key, path) not in seen:
                        seen.add((key, path))
                        node.deleted = True
                        yield EarlierEntry(node, path, named.get(key, ""))
                        named.setdefault(key, path)
        finally:
            self._vat = newest

    @staticmethod
    def _content_key(node: UdfNode) -> object:
        """What a rename, a move or changed attributes leave as it was; an empty file has only its name."""
        return (node.size, node.created, node.extents or node.inline) if node.size else node.name

    def _tree(self) -> Iterator[tuple[str, UdfNode]]:
        """Every file below the root under the VAT in force, with its path."""
        claims = ClusterMap(self.last_cluster)
        try:
            pending = [("", self._root())]
        except FatEntryError:
            return
        while pending:
            parent, folder = pending.pop()
            try:
                for entry in self.entries(folder, claims):
                    if isinstance(entry, UdfNode):
                        path = f"{parent}/{entry.name}" if parent else entry.name
                        if entry.is_dir:
                            pending.append((path, entry))
                        else:
                            yield path, entry
            except FatEntryError:
                continue
