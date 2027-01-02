"""Read-only UDF 1.02-2.50 discs, with the earlier states a write-once disc keeps.

Written from the published specifications only: ECMA-167 (3rd edition) for the structures and OSTA
*Universal Disk Format Specification* revision 2.01 (sections 2.1.5 domain, 2.1.1 character sets, 2.2.8
virtual partition map, 2.2.10 virtual allocation table, 3.1.1 time stamps) and, for the metadata partition,
revision 2.50 (section 2.2.10).

Windows writes a CD-R "like a USB flash drive" by appending: every change leaves a new virtual allocation
table (VAT) that points to the one before it. The newest table gives the disc as it is shown; each older
one gives it as it was then, so files deleted or renamed since are still there under their old names.
"""

from __future__ import annotations

import binascii
import datetime as dt
import struct
from array import array
from collections import Counter
from collections.abc import Generator, Iterable, Iterator, Mapping
from pathlib import PurePosixPath
from typing import Any

from .disc_volume import (
    LATER_RECORDS,
    MAX_STATES,
    OLDER_STATE_SHOWN,
    DiscNode,
    DiscVolume,
    Extent,
    Place,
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
_REAL, _VIRTUAL, _METADATA = "", "*UDF Virtual Partition", "*UDF Metadata Partition"
_FID_HIDDEN, _FID_DIRECTORY, _FID_DELETED, _FID_PARENT = 1, 2, 4, 8
_ATTR_HIDDEN = 0x02
_NO_ZONE = -2047
_MAX_DESCRIPTORS = 256
_MAX_EXTENTS = 1 << 20
_MAX_DIRECTORY_BYTES = 64 << 20
_MAX_VAT_BYTES = 64 << 20
_LINK_BLOCKS = 7
"""Blocks that a CD burner puts between two packets. They hold no data, and what a drive returns for them is not defined."""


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


def _is_short_for(short: str, path: str) -> bool:
    """Whether the ISO 9660 path ``short`` can be that of the file at ``path``.

    WHY: File format: such a name keeps the first letters, in capitals, and the extension; ``_`` or a byte that is
    no letter of ASCII stands for what it cannot have, and digits at its end keep it apart from others."""
    cut = PurePosixPath(short)

    def fits(name: PurePosixPath) -> bool:
        return bool(cut.suffix) == bool(name.suffix) and all(
            there == letter or not (there.isascii() and there.isalnum())
            for given, whole, length in ((cut.name, name.name, 5), (cut.suffix, name.suffix, 4))
            for there, letter in zip(given.upper()[:length], whole)
        )

    bytewise = "".join(char.upper() if char.isascii() else "_" * len(char.encode("utf-8", "replace")) for char in path)
    return fits(PurePosixPath(path.upper())) or fits(PurePosixPath(bytewise))


class UdfVolume(DiscVolume):
    """The UDF volume at ``base`` of an opened image, as ``_FatWalk`` reads a volume."""

    filesystem = "UDF"

    def __init__(self, handle: Any, base: int, size: int, *, anchor: int | None = None, start: int = 0) -> None:
        """``anchor``: block of an anchor of a later session, which begins at block ``start``; the first one is found by itself."""
        super().__init__(handle, base, size)
        self._anchors = None if anchor is None else (anchor,)
        self._start = start
        self._written: FatTime | None = None
        self._content_of: dict[int, DiscNode] = {}
        """The file that has the content of the one with this file entry, which states none itself."""
        self.fill_is_certain = True
        """False when the ISO 9660 folders list another number of files with a content than would have it: one of them can be empty by now."""
        self.volume_name = ""
        self.revision = 0
        self.serial = 0
        self._partitions: dict[int, tuple[int, int]] = {}
        self._maps: list[tuple[int, str]] = []
        self._metadata_files: dict[int, int] = {}
        self._metadata: dict[int, tuple[Extent, ...]] = {}
        self._vat: array[int] | None = None
        self._vat_block = _UNUSED
        self._recorded_behind_vat = False
        self._file_set = b""
        try:
            self._read_volume()
        except FatEntryError:
            raise NativeImageError("UDF 볼륨 정보를 읽지 못해 파일을 추출할 수 없습니다(이미지가 잘렸거나 디스크가 손상됨)") from None

    def _block(self, number: int) -> bytes:
        return self.read(number * self.cluster_size, self.cluster_size)

    def _read_volume(self) -> None:
        anchor = self._anchor()
        length, start = struct.unpack_from("<II", anchor, 16)
        self._read_descriptors(start, min(length // self.cluster_size, _MAX_DESCRIPTORS))
        if not self._file_set or not self._maps:
            raise FatEntryError(INVALID_ENTRY)
        for reference, (number, kind) in enumerate(self._maps):
            if kind == _METADATA:
                place = self._partitions[number][0] + self._metadata_files[reference]
                self._metadata[reference] = self._node(self._block(place), place, self._real(number), "", 0).extents
        if any(kind == _VIRTUAL for _number, kind in self._maps):
            self._vat_block, self._vat = self._newest_vat()

    def _anchor(self) -> bytes:
        for block_size in _BLOCK_SIZES:
            blocks = self._size // block_size
            for number in self._anchors or (256, blocks - 1, blocks - 257, 512):
                if number * block_size + 512 > self._size or number < 0:
                    continue
                data = self.read(number * block_size, 512)
                if self.anchored_sequence(data, number) is not None:
                    self._set_blocks(block_size)
                    return data
        raise FatEntryError(INVALID_ENTRY)

    @staticmethod
    def anchored_sequence(data: bytes, number: int) -> int | None:
        """Block of the descriptors that ``data`` leads to when it is the anchor of block ``number`` of a disc, else None."""
        # WHY: File format: an anchor names its own block (ECMA-167 3/7.2.8), which that of a disc image stored in a file does not match.
        if _checked(data) != _ANCHOR or int.from_bytes(data[12:16], "little") != number:
            return None
        return int.from_bytes(data[20:24], "little")

    def sessions(self) -> list[Session]:
        written = None if self._written is None or self._written.utc_offset_minutes is None else dt.datetime.fromisoformat(self._written.text())
        return [Session(self._start, written, self._content_places())]

    @property
    def partition_end(self) -> int | None:
        """The block behind the partitions; None for a write-once disc whose file table (VAT) finds the last state itself."""
        if self._vat is not None:
            return None
        return max((sum(self._partitions[number]) for number, _kind in self._maps if number in self._partitions), default=None)

    def _read_descriptors(self, start: int, count: int) -> None:
        for number in range(start, start + count):
            data = self._block(number)
            kind = _checked(data)
            if kind == _TERMINATOR or not kind:
                return
            if kind == _PRIMARY and not self.volume_name:
                self.volume_name = _dstring(data[24:56])
                self._written = _time(data[376:388])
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
                self._maps.append((int.from_bytes(data[offset + 4 : offset + 6], "little"), _REAL))
            elif kind == 2 and identifier in (_VIRTUAL.encode(), _METADATA.encode()):
                self._metadata_files[len(self._maps)] = int.from_bytes(data[offset + 40 : offset + 44], "little")
                self._maps.append((int.from_bytes(data[offset + 38 : offset + 40], "little"), identifier.decode()))
            else:
                name = identifier.decode("ascii", "replace").strip("*") or f"종류 {kind}"
                raise NativeImageError(
                    f"UDF {self.revision >> 8}.{self.revision & 0xFF:02x} 디스크이지만 이 판독기가 읽지 못하는 구조({name})를 씁니다. "
                    "이미지를 ISO 파일로 내보내 Windows에서 연결한 뒤 파일을 폴더로 복사해 그 폴더를 분석하십시오."
                )
            offset += length

    def _newest_vat(self) -> tuple[int, array[int]]:
        """The last VAT on the disc is the one in force (UDF 2.2.10); it is normally the last block written,
        but an unfinished disc can end in unwritten ones."""
        last_recorded, described = -1, False
        for number in range(self._size // self.cluster_size - 1, -1, -1):
            vat = self._vat_at(number)
            if vat is not None:
                self._recorded_behind_vat = described or last_recorded > number + _LINK_BLOCKS
                return number, vat[0]
            if not described:
                data = self._try_read(number * self.cluster_size, self.cluster_size)
                if isinstance(data, bytes) and data.count(data[0]) != len(data):
                    described = bool(_checked(data))
                    last_recorded = max(last_recorded, number)
        raise NativeImageError(
            "이 CD-R/DVD-R의 파일 위치표(VAT)를 찾지 못했습니다. 디스크 끝부분이 빠진 이미지일 수 있으니 전체를 다시 이미징하십시오."
        )

    def missing_end(self, *, unread: bool) -> tuple[str, str]:
        if self._recorded_behind_vat:
            return (
                "이 디스크에서 찾은 마지막 파일 위치표(VAT) 뒤에 기록이 더 있는데, 그 기록의 위치표를 찾지 못했습니다. 이미지의 끝이 잘렸거나, 위치표가 "
                "손상되었거나, 굽기가 끝까지 되지 않았거나, 다른 방식으로 이어 구운 디스크일 수 있어 어느 쪽인지 확정할 수 없습니다. 찾은 위치표의 상태로 파일을 읽었습니다. "
                f"{OLDER_STATE_SHOWN}"
            ), ""
        if self.later_records:
            return LATER_RECORDS, ""
        # WHY: File format: the partition of a write-once disc is as large as the blank disc, so its end says nothing there.
        ends = [sum(self._partitions[number]) for number, kind in self._maps if kind != _VIRTUAL and number in self._partitions]
        missing = max(ends, default=0) * self.cluster_size - self._image_end
        if self._vat is not None or missing <= 0:
            return "", ""
        short = f"이미지가 디스크에 적힌 파티션의 끝보다 {missing:,}바이트 짧습니다."
        compare = "이미지를 원본 디스크나 취득 기록의 크기, 해시와 비교하세요."
        if unread:
            return f"{short} 이미지의 끝이 잘린 것으로 보입니다. 빠진 자리에 있던 파일은 결과에 없습니다. {compare}", ""
        return "", (
            f"{short} 파일 목록에 있는 파일은 모두 이미지 안에 있습니다. 이미지의 끝이 잘렸는지, 다 쓰지 않은 디스크여서 짧은지는 확정할 수 없습니다. {compare}"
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

    def _real(self, number: int) -> int:
        """Reference of the partition ``number`` itself, where the structures of its other maps lie."""
        return next((index for index, entry in enumerate(self._maps) if entry == (number, _REAL)), 0)

    def _virtual_owner(self) -> int:
        return self._real(next(number for number, kind in self._maps if kind == _VIRTUAL))

    def _place(self, block: int, reference: int) -> int:
        """Block on the disc of logical ``block`` of the partition ``reference``."""
        if reference >= len(self._maps):
            raise FatEntryError(OUT_OF_VOLUME)
        number, kind = self._maps[reference]
        if kind == _METADATA:
            return self._metadata_place(block, reference)
        if kind == _VIRTUAL:
            if self._vat is None or block >= len(self._vat) or self._vat[block] == _UNUSED:
                raise FatEntryError(OUT_OF_VOLUME)
            block = self._vat[block]
        if number not in self._partitions:
            raise FatEntryError(OUT_OF_VOLUME)
        start, length = self._partitions[number]
        if block >= length:
            raise FatEntryError(OUT_OF_VOLUME)
        return start + block

    def _runs_past_partition(self, first: int, length: int) -> bool:
        """Whether an extent that begins in a partition ends behind it. Bytes of another partition are never part of the file."""
        end = first + self.clusters_for(length)
        past = any(start <= first < start + size < end for start, size in self._partitions.values())
        if past and any(first < start < end for start, _size in self._partitions.values()):
            raise FatEntryError(OUT_OF_VOLUME)
        return past

    def _metadata_place(self, block: int, reference: int) -> int:
        """UDF 2.50 section 2.2.10: the blocks of the metadata file, one after another, are the partition."""
        for start, length in self._metadata.get(reference, ()):
            blocks = length // self.cluster_size
            if block < blocks and start is not None:
                return start + block
            block -= blocks
        raise FatEntryError(OUT_OF_VOLUME)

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
            elif target < len(self._maps) and self._maps[target][1] != _REAL:
                for index in range(self.clusters_for(length)):
                    yield self._place(block + index, target), min(self.cluster_size, length - index * self.cluster_size)
            else:
                yield self._place(block, target), length

    def _node(self, data: bytes, place: int, reference: int, name: str, entry_offset: int) -> DiscNode:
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
        node = DiscNode(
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
                for first, length in self._extents(descriptors, kind, reference):
                    extents.append((first, length))
                    # WHY: evidence: the stated partition or file size is wrong. The bytes in the image are kept, and the file is marked.
                    node.past_partition |= first is not None and self._runs_past_partition(first, length)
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

    def _root(self) -> DiscNode:
        block, reference = struct.unpack_from("<IH", self._file_set, 4)
        data = self._block(self._place(block, reference))
        if _checked(data) != _FILE_SET:
            raise FatEntryError(INVALID_ENTRY)
        return self._entry(data[400:416], "", 0)

    def _entry(self, icb: bytes, name: str, entry_offset: int) -> DiscNode:
        block, reference = struct.unpack_from("<IH", icb, 4)
        place = self._place(block, reference)
        node = self._node(self._block(place), place, reference, name, entry_offset)
        if (former := self._content_of.get(place)) is not None:
            node.size, node.extents, node.inline, node.inline_offset = former.size, former.extents, former.inline, former.inline_offset
            node.content_error = former.content_error
            node.interleave = former.interleave
            node.past_partition = former.past_partition
        return node

    def fill_from(self, earlier: Iterable[UdfVolume], listed: Mapping[str, DiscNode]) -> None:
        """Give the files of this session that have no readable content the one that its ISO 9660 folders list (``listed``: file by path).

        WHY: File format: mkisofs records the files of earlier sessions as empty, or at a place outside the partition, in its UDF folders.
        Those of the ``earlier`` sessions, the last one first, state the whole size, and the path where the ISO 9660 name is a shortened one."""
        lacking = {path: node.first_cluster for path, node in self._tree() if not node.size or node.content_error}
        former: dict[str, DiscNode] = {}
        by_place: dict[Place | bytes | None, DiscNode] = {}
        for volume in earlier:
            for path, node in volume._tree():
                former.setdefault(path, node)
                by_place.setdefault(self._place_of(node), node)
        content: dict[str, DiscNode] = {}
        names: dict[Place, list[str]] = {}
        certain = True
        empty = [path for path, node in listed.items() if not node.size]
        for path, node in listed.items():
            place = node.first_cluster, node.size
            if node.size:
                content[path] = by_place.get(place, node)
                names.setdefault(place, []).append(path)
            elif place in by_place:
                # WHY: File format: a size that is a multiple of 4 GiB is 0 in an ISO 9660 folder, and an empty file begins where the next one does.
                before = former.get(path)
                certain = certain and before is not None
                if before is not None and self._place_of(before) == place:
                    content[path] = before
        for path, node in former.items():
            found = self._place_of(node)
            if path not in listed and isinstance(found, tuple) and any(_is_short_for(name, path) for name in names.get(found, ())):
                content[path] = node
                # WHY: evidence: the short name of a file that is empty by now can fit as well, and nothing else tells the two apart.
                certain = certain and not any(_is_short_for(name, path) for name in empty)
        self._content_of = {entry: content[path] for path, entry in lacking.items() if path in content}
        given = Counter(self._place_of(node) for _path, node in self._tree())
        self.fill_is_certain = certain and (not self._content_of or all(given[place] == len(paths) for place, paths in names.items()))

    def _identifiers(self, directory: DiscNode) -> Iterator[tuple[str, int, bytes, int] | FatEntryError]:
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
        assert isinstance(folder, DiscNode)
        if not claims.claim(folder.first_cluster, 1):
            raise FatEntryError(CHAIN_LOOP)
        for found in self._identifiers(folder):
            if isinstance(found, FatEntryError):
                yield found
                continue
            name, flags, icb, offset = found
            if flags & (_FID_PARENT | _FID_DELETED):
                continue  # WHY: the UDF specification clears a deleted entry's ICB
            try:
                node = self._entry(icb, name or "_", offset)
            except FatEntryError as exc:
                yield exc
                continue
            if flags & _FID_HIDDEN:
                node.attributes |= _ATTR_HIDDEN
            yield node

    def _earlier_states(self) -> Generator[None, None, None]:
        """Each older VAT in force in turn, from the most recent one back."""
        newest, number = self._vat, self._vat_block
        if newest is None:
            return
        states = {number}
        try:
            while len(states) < MAX_STATES:
                state = self._vat_at(number)
                number = _UNUSED if state is None else state[1]
                earlier = None if number in states or number == _UNUSED else self._vat_at(number)
                if earlier is None:
                    return
                states.add(number)
                self._vat = earlier[0]
                yield
        finally:
            self._vat = newest
