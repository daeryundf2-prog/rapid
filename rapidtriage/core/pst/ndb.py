"""Node database layer of a PST/OST file: header, B-tree pages, blocks, data trees and subnodes ([MS-PST] 2.2)."""

from __future__ import annotations

import struct
import zlib
from array import array
from bisect import bisect_right
from collections import OrderedDict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import BinaryIO

from ..collection_index import ChangedDuringCollectionError
from .encoding import CRYPT_NAMES, CRYPT_NONE, crc32, decode, signature
from .errors import (
    BLOCK_CRC,
    BLOCK_SIGNATURE,
    FILE_CUT,
    HEADER_CRC,
    PAGE_CRC,
    PAGE_UNREADABLE,
    ProblemLog,
    PstError,
    PstFormatError,
)

MAGIC = b"!BDN"
CLIENT_MAGICS = {b"SM": "PST", b"SO": "OST", b"AB": "PAB"}
PAGE_BBT = 0x80
PAGE_NBT = 0x81
MAX_TREE_LEVEL = 8
MAX_DATA_BLOCKS = 1 << 21
CACHED_PAGES = 256
CACHED_SUBNODE_BLOCKS = 32


@dataclass(frozen=True)
class Layout:
    """Sizes and field positions that differ between the format versions."""

    name: str
    wide: bool
    page_size: int
    checked_size: int
    entry_area: int
    align: int
    block_trailer: int
    max_block: int
    heap_index_bits: int


ANSI = Layout("ANSI", False, 512, 500, 496, 64, 12, 8192, 11)
UNICODE = Layout("Unicode", True, 512, 496, 488, 64, 16, 8192, 11)
# WHY: [MS-PST] does not describe wVer 36 (Outlook 2013+ OST). Sizes checked against Outlook files: 4 KB pages, blocks
# aligned to 512 bytes with a 24-byte trailer that also holds the inflated size, 14-bit heap item index.
UNICODE_4K = Layout("Unicode 4K", True, 4096, 4072, 4056, 512, 24, 65536, 14)

_WIDE_BRANCH, _ANSI_BRANCH = struct.Struct("<QQQ"), struct.Struct("<III")
_WIDE_NODE, _ANSI_NODE = struct.Struct("<QQQI"), struct.Struct("<IIII")
_WIDE_BLOCK, _ANSI_BLOCK = struct.Struct("<QQH"), struct.Struct("<IIH")


@dataclass(frozen=True)
class Node:
    nid: int
    data_bid: int
    subnode_bid: int
    parent_nid: int = 0


class _Cache:
    def __init__(self, size: int) -> None:
        self._size = size
        self._items: OrderedDict[int, tuple] = OrderedDict()

    def get(self, key: int, load: Callable[[], tuple]) -> tuple:
        found = self._items.get(key)
        if found is None:
            found = self._items[key] = load()
            if len(self._items) > self._size:
                self._items.popitem(last=False)
        else:
            self._items.move_to_end(key)
        return found


class NodeDatabase:
    """Positional, read-only access to nodes and blocks; damaged structures raise :class:`PstError` or are noted."""

    def __init__(self, stream: BinaryIO, size: int, problems: ProblemLog) -> None:
        self._stream = stream
        self.size = size
        self.problems = problems
        self._pages = _Cache(CACHED_PAGES)
        self._subnodes = _Cache(CACHED_SUBNODE_BLOCKS)
        self._read_header()

    def read_at(self, offset: int, size: int) -> bytes:
        if offset + size > self.size:
            raise PstError(f"위치 0x{offset:X}가 파일 밖임")
        try:
            self._stream.seek(offset)
            data = self._stream.read(size)
        except ChangedDuringCollectionError:
            raise
        except OSError as exc:
            raise PstError(f"위치 0x{offset:X} 읽기 오류: {exc.strerror or exc}") from exc
        if len(data) != size:
            raise PstError(f"위치 0x{offset:X}에서 일부만 읽힘")
        return data

    def _read_header(self) -> None:
        if self.size < 512:
            raise PstFormatError("PST 머리글보다 짧은 파일")
        head = self.read_at(0, min(self.size, 568))
        if head[:4] != MAGIC or head[8:10] not in CLIENT_MAGICS:
            raise PstFormatError("PST/OST 서명이 없음")
        self.file_type = CLIENT_MAGICS[head[8:10]]
        self.version = int.from_bytes(head[10:12], "little")
        if self.version in (14, 15):
            self.layout = ANSI
            self._nbt, self._bbt = struct.unpack_from("<II", head, 184), struct.unpack_from("<II", head, 192)
            self.crypt_method = head[461]
        elif self.version >= 23 and len(head) == 568:
            self._nbt, self._bbt = struct.unpack_from("<QQ", head, 216), struct.unpack_from("<QQ", head, 232)
            self.crypt_method = head[513]
            self.layout = self._unicode_layout()
            if crc32(head[8:524]) != int.from_bytes(head[524:528], "little"):
                self.problems.note(HEADER_CRC, "파일 머리글")
        else:
            raise PstFormatError(f"알 수 없는 형식 버전 {self.version}")
        if crc32(head[8:479]) != int.from_bytes(head[4:8], "little"):
            self.problems.note(HEADER_CRC, "파일 머리글")
        # WHY: [MS-PST] 2.2.2.5: ROOT.ibFileEof is the size the file has, 4 bytes in the ANSI format and 8 in the Unicode one.
        stated = int.from_bytes(head[168:172] if self.layout is ANSI else head[184:192], "little")
        if stated > self.size:
            self.problems.note(FILE_CUT, f"{stated:,}바이트 중 {self.size:,}바이트")
        if self.crypt_method not in CRYPT_NAMES:
            raise PstFormatError(f"지원하지 않는 블록 부호화 0x{self.crypt_method:02X}")

    def _unicode_layout(self) -> Layout:
        # WHY: format version 37 marks a file of an Outlook with information protection, whatever its page size.
        for layout in (UNICODE_4K, UNICODE) if self.version >= 36 else (UNICODE, UNICODE_4K):
            at = self._nbt[1] + layout.checked_size
            if at + 2 <= self.size and self.read_at(at, 2) == bytes((PAGE_NBT, PAGE_NBT)):
                return layout
        return UNICODE_4K if self.version >= 36 else UNICODE

    def _page(self, bid: int, offset: int, page_type: int) -> tuple[int, list[int], list[tuple]]:
        """``(level, keys, entries)`` of a B-tree page."""
        return self._pages.get(offset, lambda: self._load_page(bid, offset, page_type))

    def _load_page(self, bid: int, offset: int, page_type: int) -> tuple[int, list[int], list[tuple]]:
        layout = self.layout
        data = self.read_at(offset, layout.page_size)
        checked = layout.checked_size
        if data[checked] != page_type or data[checked + 1] != page_type:
            raise PstError(f"위치 0x{offset:X}에 색인 페이지가 없음")
        if layout.wide:
            crc, stored_bid = struct.unpack_from("<IQ", data, checked + 4)
        else:
            stored_bid, crc = struct.unpack_from("<II", data, checked + 4)
        if stored_bid != bid:
            raise PstError(f"위치 0x{offset:X}의 색인 페이지가 다른 번호의 것임")
        if crc32(data[:checked]) != crc:
            self.problems.note(PAGE_CRC, f"위치 0x{offset:X}")
        if layout is UNICODE_4K:
            count, _capacity, entry_size, level = struct.unpack_from("<HHBB", data, layout.entry_area)
        else:
            count, _capacity, entry_size, level = struct.unpack_from("<BBBB", data, layout.entry_area)
        if level:
            record = _WIDE_BRANCH if layout.wide else _ANSI_BRANCH
        elif page_type == PAGE_NBT:
            record = _WIDE_NODE if layout.wide else _ANSI_NODE
        else:
            record = _WIDE_BLOCK if layout.wide else _ANSI_BLOCK
        if entry_size < record.size or count * entry_size > layout.entry_area or level > MAX_TREE_LEVEL:
            raise PstError(f"위치 0x{offset:X}의 색인 페이지가 손상됨")
        entries = [record.unpack_from(data, index * entry_size) for index in range(count)]
        return level, [entry[0] for entry in entries], entries

    def _lookup(self, root: tuple[int, int], page_type: int, key: int) -> tuple | None:
        (bid, offset), expected = root, None
        while True:
            level, keys, entries = self._page(bid, offset, page_type)
            if expected is not None and level != expected:
                raise PstError(f"위치 0x{offset:X}의 색인 페이지 단계가 맞지 않음")
            index = bisect_right(keys, key) - 1
            if index < 0:
                return None
            if level == 0:
                return entries[index] if keys[index] == key else None
            _key, bid, offset = entries[index]
            expected = level - 1

    def node(self, nid: int) -> Node | None:
        entry = self._lookup(self._nbt, PAGE_NBT, nid)
        return None if entry is None else Node(nid, entry[1], entry[2], entry[3])

    def nodes(self) -> Iterator[Node]:
        """Every node in id order; an unreadable index page loses its nodes and is noted."""
        stack: list[tuple[int, int, int | None]] = [(*self._nbt, None)]
        while stack:
            bid, offset, expected = stack.pop()
            try:
                level, _keys, entries = self._page(bid, offset, PAGE_NBT)
                if expected is not None and level != expected:
                    raise PstError(f"위치 0x{offset:X}의 색인 페이지 단계가 맞지 않음")
            except PstError as exc:
                self.problems.note(PAGE_UNREADABLE, f"{exc}")
                continue
            if level:
                stack.extend((child, at, level - 1) for _key, child, at in reversed(entries))
            else:
                for entry in entries:
                    yield Node(entry[0] & 0xFFFFFFFF, entry[1], entry[2], entry[3])

    def block(self, bid: int) -> bytes:
        """Decoded content of the block ``bid``; its CRC and signature are checked and a mismatch is noted."""
        # WHY: the format reserves bit 0 of a block id; some writers set it, and the block index stores the id without it.
        bid &= ~1
        entry = self._lookup(self._bbt, PAGE_BBT, bid)
        if entry is None:
            raise PstError(f"블록 0x{bid:X}이 블록 색인에 없음")
        offset, size = entry[1], entry[2]
        layout = self.layout
        stored = (size + layout.block_trailer + layout.align - 1) // layout.align * layout.align
        if not size or stored > layout.max_block:
            raise PstError(f"블록 0x{bid:X}의 크기 {size}가 잘못됨")
        raw = self.read_at(offset, stored)
        trailer = stored - layout.block_trailer
        data = raw[:size]
        inflated = 0
        if layout.wide:
            stored_size, sign, crc, stored_bid = struct.unpack_from("<HHIQ", raw, trailer)
            if layout is UNICODE_4K:
                inflated = int.from_bytes(raw[trailer + 18 : trailer + 20], "little")
        else:
            stored_size, sign, stored_bid, crc = struct.unpack_from("<HHII", raw, trailer)
        if stored_bid & ~1 != bid or stored_size != size:
            raise PstError(f"블록 0x{bid:X}의 자리(0x{offset:X})에 다른 내용이 있음")
        if crc32(data) != crc:
            self.problems.note(BLOCK_CRC, f"블록 0x{bid:X}, 위치 0x{offset:X}")
        if signature(offset, stored_bid) != sign:
            self.problems.note(BLOCK_SIGNATURE, f"블록 0x{bid:X}, 위치 0x{offset:X}")
        if inflated and inflated != size:
            data = self._inflate(bid, data, inflated)
        if self.crypt_method != CRYPT_NONE and not bid & 2:
            data = decode(data, self.crypt_method, stored_bid)
        return data

    @staticmethod
    def _inflate(bid: int, data: bytes, size: int) -> bytes:
        try:
            result = zlib.decompressobj().decompress(data, size)
        except zlib.error as exc:
            raise PstError(f"블록 0x{bid:X}의 압축을 풀 수 없음: {exc}") from exc
        if len(result) != size:
            raise PstError(f"블록 0x{bid:X}의 압축이 {size}바이트 중 {len(result)}바이트만 풀림")
        return result

    def data(self, bid: int) -> DataTree:
        return DataTree(self, bid)

    def subnodes(self, bid: int) -> SubnodeTree:
        return SubnodeTree(self, bid)

    def subnode_block(self, bid: int) -> tuple[int, list[int], list[tuple]]:
        return self._subnodes.get(bid, lambda: self._load_subnode_block(bid))

    def _load_subnode_block(self, bid: int) -> tuple[int, list[int], list[tuple]]:
        data = self.block(bid)
        if not bid & 2 or len(data) < 4 or data[0] != 2 or data[1] > 1:
            raise PstError(f"블록 0x{bid:X}이 하위 노드 목록이 아님")
        level, count = data[1], int.from_bytes(data[2:4], "little")
        width = (2 if level else 3) * (8 if self.layout.wide else 4)
        start = 8 if self.layout.wide else 4
        record = struct.Struct("<" + ("Q" if self.layout.wide else "I") * (2 if level else 3))
        if start + count * width > len(data):
            raise PstError(f"하위 노드 목록 0x{bid:X}이 중간에 끊김")
        entries = [record.unpack_from(data, start + index * width) for index in range(count)]
        keys = [entry[0] & 0xFFFFFFFF for entry in entries]
        return level, keys, entries


class DataTree:
    """The data blocks of a node, read one at a time (XBLOCK, XXBLOCK or a single block, [MS-PST] 2.2.2.8.3)."""

    def __init__(self, ndb: NodeDatabase, bid: int) -> None:
        self._ndb = ndb
        self.size: int | None = None
        if bid == 0:
            self.bids, self.size = array("Q"), 0
        elif not bid & 2:
            self.bids = array("Q", [bid])
        else:
            level, self.size, self.bids = self._children(bid)
            if level == 2:
                parents, self.bids = self.bids, array("Q")
                for parent in parents:
                    child_level, _size, children = self._children(parent)
                    if child_level != 1 or len(self.bids) + len(children) > MAX_DATA_BLOCKS:
                        raise PstError(f"블록 0x{parent:X}의 데이터 목록이 손상됨")
                    self.bids.extend(children)

    def _children(self, bid: int) -> tuple[int, int, array]:
        data = self._ndb.block(bid)
        width = 8 if self._ndb.layout.wide else 4
        if len(data) < 8 or not bid & 2 or data[0] != 1 or data[1] not in (1, 2):
            raise PstError(f"블록 0x{bid:X}이 데이터 목록이 아님")
        count, size = struct.unpack_from("<HI", data, 2)
        if 8 + count * width > len(data):
            raise PstError(f"데이터 목록 0x{bid:X}이 중간에 끊김")
        return data[1], size, array("Q", struct.unpack_from(f"<{count}{'Q' if width == 8 else 'I'}", data, 8))

    def __len__(self) -> int:
        return len(self.bids)

    def block(self, index: int) -> bytes:
        if index >= len(self.bids):
            raise PstError(f"{index}번째 블록이 노드의 끝을 넘음")
        bid = self.bids[index]
        if bid & 2:
            raise PstError(f"블록 0x{bid:X}이 데이터 블록이 아님")
        return self._ndb.block(bid)

    def __iter__(self) -> Iterator[bytes]:
        size = 0
        for index in range(len(self.bids)):
            block = self.block(index)
            size += len(block)
            if self.size is not None and size > self.size:
                raise PstError(f"블록 크기 합계가 데이터 목록의 {self.size:,}바이트를 넘음")
            yield block
        if self.size is not None and size < self.size:
            raise PstError(f"{self.size:,}바이트 중 {size:,}바이트만 저장됨")

    def read(self, limit: int) -> bytes:
        """The whole content; more than ``limit`` bytes are refused."""
        if self.size is not None and self.size > limit:
            raise PstError(f"값 {self.size:,}바이트가 읽기 한도를 넘음")
        out = bytearray()
        for data in self:
            out += data
            if len(out) > limit:
                raise PstError(f"값이 읽기 한도 {limit:,}바이트를 넘음")
        return bytes(out)


class SubnodeTree:
    """The nodes stored inside another node (SLBLOCK, SIBLOCK, [MS-PST] 2.2.2.8.3.3)."""

    def __init__(self, ndb: NodeDatabase, bid: int) -> None:
        self._ndb = ndb
        self._bid = bid

    def get(self, nid: int) -> Node | None:
        if self._bid == 0:
            return None
        level, keys, entries = self._ndb.subnode_block(self._bid)
        if level:
            index = bisect_right(keys, nid) - 1
            if index < 0:
                return None
            level, keys, entries = self._ndb.subnode_block(entries[index][1])
            if level:
                raise PstError(f"하위 노드 목록 0x{self._bid:X}의 단계가 너무 깊음")
        index = bisect_right(keys, nid) - 1
        if index < 0 or keys[index] != nid:
            return None
        return Node(nid, entries[index][1], entries[index][2])

    def __iter__(self) -> Iterator[Node]:
        if self._bid == 0:
            return
        level, keys, entries = self._ndb.subnode_block(self._bid)
        if not level:
            yield from (Node(key, entry[1], entry[2]) for key, entry in zip(keys, entries))
            return
        for entry in entries:
            level, keys, leaves = self._ndb.subnode_block(entry[1])
            if level:
                raise PstError(f"하위 노드 목록 0x{self._bid:X}의 단계가 너무 깊음")
            yield from (Node(key, leaf[1], leaf[2]) for key, leaf in zip(keys, leaves))
