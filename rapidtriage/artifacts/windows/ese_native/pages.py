"""ESE columns, page tags, B-tree nodes, and pages."""

from __future__ import annotations

import struct
from collections.abc import Iterable

from .constants import (
    COLUMN_TYPES,
    PAGE_FLAG_LEAF,
    PAGE_FLAG_NEW_CHECKSUM_FORMAT,
    PAGE_FLAG_ROOT,
    TAG_FLAG_COMPRESSED,
    TAG_FLAG_DELETED,
)


def read_u16(buf: bytes | memoryview, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 2], "little")


def read_u32(buf: bytes | memoryview, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 4], "little")


def _xor_dwords(data: bytes) -> int:
    value, bits = int.from_bytes(data, "little"), len(data) * 8
    while bits > 32:
        bits //= 2
        value = (value >> bits) ^ (value & ((1 << bits) - 1))
    return value


def page_checksum_matches(num: int, buf: bytes) -> bool:
    """Whether the XOR half of the page checksum holds; True for a page in the older format, which is not checked.

    Format (Extensible-Storage-Engine sources, ``checksum.cxx``): the XOR of all 32 bit words after the first eight bytes,
    and of the page number. A page over 8 KiB has four of them, one per quarter, the last three from offset 40 on.
    """
    if not read_u32(buf, 36) & PAGE_FLAG_NEW_CHECKSUM_FORMAT:
        return True
    parts = 1 if len(buf) <= 8192 else 4
    size = len(buf) // parts
    for index in range(parts):
        data = buf[index * size : (index + 1) * size] if index else bytes(8) + buf[8:size]
        if _xor_dwords(data) ^ num != read_u32(buf, 32 + 8 * index if index else 0):
            return False
    return True


class EseColumn:
    __slots__ = (
        "catalog_record_offset",
        "codepage",
        "coltyp",
        "default",
        "fixed_offset",
        "identifier",
        "name",
        "offset_trusted",
        "size",
    )

    def __init__(self, identifier: int, name: str, coltyp: int, *, size: int = 0, codepage: int = 0):
        self.identifier = identifier
        self.name = name
        self.coltyp = coltyp
        self.size = size or (COLUMN_TYPES.get(coltyp) or (None, 0))[1] or 0
        self.codepage = codepage
        # Raw catalog DefaultValue bytes; value() parses them like stored data.
        self.default: bytes | None = None
        self.fixed_offset = 0
        # Fixed columns: the catalog RecordOffset (offset from the record
        # start, >= 4) when stored. ESE itself reads fixed values there; a
        # deleted fixed column may be gone from the catalog, so the sum of the
        # remaining sizes is only a fallback.
        self.catalog_record_offset = 0
        # False when the fixed offset cannot be trusted: the value is withheld.
        self.offset_trusted = True

    @property
    def is_fixed(self) -> bool:
        return self.identifier <= 127

    @property
    def is_variable(self) -> bool:
        return 127 < self.identifier <= 255

    @property
    def is_text(self) -> bool:
        return self.coltyp in (10, 12)


class EseTag:
    __slots__ = ("data", "flags", "num", "offset", "page_num", "size")

    def __init__(self, page: EsePage, num: int):
        self.num = num
        self.page_num = page.num
        tag_offset = len(page.buf) - 4 * (num + 1)
        raw_cb = read_u16(page.buf, tag_offset)
        raw_ib = read_u16(page.buf, tag_offset + 2)
        if page.is_small_page:
            mask = 0x1FFF
            self.size = raw_cb & mask
            self.offset = raw_ib & mask
            flags = raw_ib >> 13
        else:
            mask = 0x7FFF
            self.size = raw_cb & mask
            self.offset = raw_ib & mask
            data = page.data[self.offset : self.offset + self.size]
            flags = data[1] >> 5 if len(data) >= 2 else 0
        self.flags = flags
        self.data = page.data[self.offset : self.offset + self.size]


class EseNode:
    __slots__ = ("data", "deleted", "key", "page_flags", "page_num", "record_file_offset", "tag_num")

    def __init__(self, tag: EseTag, page: EsePage):
        buf = tag.data
        offset = 0
        self.page_flags = page.flags
        self.page_num = page.num
        self.tag_num = tag.num
        # Logical page N is physical page index N+1 (pages 1-2 are the
        # header/shadow); tag.offset is relative to the post-header
        # page data region.
        self.record_file_offset = (page.num + 1) * len(page.buf) + page.data_start + tag.offset
        key_prefix = b""
        if len(buf) >= 2 and tag.flags & TAG_FLAG_COMPRESSED:
            key_prefix_size = read_u16(buf, 0) & 0x1FFF
            prefix = page.key_prefix or b""
            key_prefix = prefix[:key_prefix_size].ljust(key_prefix_size, b"\x00")
            offset += 2
        key_suffix = b""
        if len(buf) >= offset + 2:
            key_suffix_size = read_u16(buf, offset) & 0x1FFF
            offset += 2
            key_suffix = bytes(buf[offset : offset + key_suffix_size])
            offset += key_suffix_size
        self.key = key_prefix + key_suffix
        self.data = buf[offset:]
        self.deleted = bool(tag.flags & TAG_FLAG_DELETED)

    @property
    def child_page(self) -> int:
        return int.from_bytes(self.data[:4], "little") if len(self.data) >= 4 else 0


class EsePage:
    __slots__ = (
        "buf",
        "data",
        "data_start",
        "flags",
        "is_small_page",
        "key_prefix",
        "next_page",
        "node_count",
        "num",
        "tag_count",
    )

    def __init__(self, num: int, buf: bytes, *, is_small_page: bool):
        self.num = num
        self.buf = buf
        self.is_small_page = is_small_page
        self.data_start = 40
        self.next_page = read_u32(buf, 20)
        if not is_small_page:
            self.data_start += 40
        ib_mic_free = read_u16(buf, 32)
        itag_state = read_u16(buf, 34)
        self.flags = read_u32(buf, 36)
        tag_reserved = (itag_state >> 12) or 1
        self.tag_count = itag_state & 0x0FFF
        self.node_count = self.tag_count - tag_reserved
        data_end = len(buf) - 4 * self.tag_count
        if not self.tag_count or data_end < self.data_start:
            raise IndexError("page header and tag array do not fit the page")
        # WHY: evidence: a damaged free-space offset says nothing about the records; the checksum mark covers such a page.
        self.data = buf[self.data_start : min(self.data_start + ib_mic_free, data_end)]
        self.key_prefix = b"" if self.is_root else self._tag_data(0)

    def _tag_data(self, num: int) -> bytes:
        tag_offset = len(self.buf) - 4 * (num + 1)
        raw_cb = read_u16(self.buf, tag_offset)
        raw_ib = read_u16(self.buf, tag_offset + 2)
        mask = 0x1FFF if self.is_small_page else 0x7FFF
        size = raw_cb & mask
        offset = raw_ib & mask
        return bytes(self.data[offset : offset + size])

    @property
    def is_root(self) -> bool:
        return bool(self.flags & PAGE_FLAG_ROOT)

    @property
    def is_leaf(self) -> bool:
        return bool(self.flags & PAGE_FLAG_LEAF)

    def tag(self, num: int) -> EseTag | None:
        if num < 0 or num >= self.tag_count:
            return None
        try:
            tag = EseTag(self, num)
        except (IndexError, struct.error):
            return None
        if tag.size == 0 and num != 0:
            return None
        return tag

    def nodes(self) -> Iterable[EseNode]:
        for index in range(self.node_count):
            tag = self.tag(index + 1)
            if tag is None:
                continue
            try:
                yield EseNode(tag, self)
            except (IndexError, struct.error):
                continue
