"""Bounded native ESE (Extensible Storage Engine) database decoding.

Implements the minimal ESE pipeline needed to decode table rows without
a full JET engine:

- DBFILEHDR page-size detection (signature already probed by ese.py)
- PGHDR/PGHDR2 page headers and the tag array at the end of each page
- B-tree branch/leaf node parsing (key prefix + suffix compression)
- MSysObjects catalog bootstrap with the fixed catalog column schema
- RECHDR record decode: fixed columns with null bitmap, variable
  columns with the offset array, tagged columns via the TAGFLD array

Deliberately not implemented (emitted as explicit limitations):

- ESE transaction-log replay (dirty databases miss tail writes)
- XPRESS9/XPRESS10 column compression (marked per field)
- Page checksum verification

The format layout follows the public Extensible-Storage-Engine sources
and is cross-checked against dissect.esedb in
scripts/srum-reference-diff.py.
"""

from __future__ import annotations

import bisect
import datetime
import struct
import uuid
from collections.abc import Iterable
from typing import Any

from ...core.collection_scope import record_decoder_execution
from .ese_engine import load_ese_decoder, warn_decoder_failure

ESE_MAGIC = 0x89ABCDEF
ESE_CATALOG_PAGE = 4  # pgnoFDPMSO
ESE_PAGE_SIZES = (2048, 4096, 8192, 16384, 32768)
ESE_MAX_PAGES = 1_000_000
# Long-value (LV) reassembly bounds: a corrupt or crafted LV btree must not loop
# (page next-pointers forming a cycle) or grow past the size its header declares.
ESE_MAX_LONG_VALUE_BYTES = 64 * 1024 * 1024
ESE_MAX_LONG_VALUE_CHUNKS = 65_536
ESE_MAX_BTREE_DEPTH = 16
# Structural corruption inside one record (offsets past its bounds, odd
# multi-value offset arrays, tagged region before the record start). Contained per record:
# the record is reported with RECORD_STRUCTURE_INVALID and its location.
RECORD_DECODE_ERRORS = (IndexError, struct.error, ValueError)
RECORD_STRUCTURE_INVALID = "record-structure-invalid"
# Row marker: a catalog record of the row's table could not be decoded.
TABLE_CATALOG_INCOMPLETE = "table-catalog-incomplete"

# PAGE_FLAG bits
PAGE_FLAG_ROOT = 0x00000001
PAGE_FLAG_LEAF = 0x00000002
PAGE_FLAG_EMPTY = 0x00000008
PAGE_FLAG_SPACE_TREE = 0x00000020
PAGE_FLAG_LONG_VALUE = 0x00000080
PAGE_FLAG_NEW_RECORD_FORMAT = 0x00000800

# TAG_FLAG bits
TAG_FLAG_DELETED = 0x02
TAG_FLAG_COMPRESSED = 0x04

# TAGFLD header bits (large pages)
TAGFLD_LONG_VALUE = 0x01
TAGFLD_COMPRESSED = 0x02
TAGFLD_SEPARATED = 0x04
TAGFLD_MULTI_VALUES = 0x08
TAGFLD_TWO_VALUES = 0x10
TAGFLD_NULL = 0x20

# SYSOBJ types
SYSOBJ_TABLE = 1
SYSOBJ_COLUMN = 2
SYSOBJ_INDEX = 3
SYSOBJ_LONG_VALUE = 4
SYSOBJ_CALLBACK = 5

# JET_coltyp -> (name, fixed size)
COLUMN_TYPES = {
    0: ("Nil", 0),
    1: ("Bit", 1),
    2: ("UnsignedByte", 1),
    3: ("Short", 2),
    4: ("Long", 4),
    5: ("Currency", 8),
    6: ("IEEESingle", 4),
    7: ("IEEEDouble", 8),
    8: ("DateTime", 8),
    9: ("Binary", None),
    10: ("Text", None),
    11: ("LongBinary", None),
    12: ("LongText", None),
    13: ("SLV", None),
    14: ("UnsignedLong", 4),
    15: ("LongLong", 8),
    16: ("GUID", 16),
    17: ("UnsignedShort", 2),
}

CODEPAGE_MAP = {1200: "utf-16-le", 1252: "cp1252", 20127: "ascii"}

# Fixed catalog (MSysObjects) column schema: (column_id, name, coltyp[, codepage])
CATALOG_COLUMNS = (
    (1, "ObjidTable", 4),
    (2, "Type", 3),
    (3, "Id", 4),
    (4, "ColtypOrPgnoFDP", 4),
    (5, "SpaceUsage", 4),
    (6, "Flags", 4),
    (7, "PagesOrLocale", 4),
    (8, "RootFlag", 1),
    (9, "RecordOffset", 3),
    (10, "LCMapFlags", 4),
    (11, "KeyMost", 17),
    (12, "LVChunkMax", 4),
    (128, "Name", 10, 1252),
    (129, "Stats", 9),
    (130, "TemplateTable", 10, 1252),
    (131, "DefaultValue", 9),
    (132, "KeyFldIDs", 9),
    (133, "VarSegMac", 9),
    (134, "ConditionalColumns", 9),
    (135, "TupleLimits", 9),
    (136, "Version", 9),
    (137, "SortID", 9),
    (256, "CallbackData", 11),
    (257, "CallbackDependencies", 11),
    (258, "SeparateLV", 11),
    (259, "SpaceHints", 11),
    (260, "SpaceDeferredLVHints", 11),
    (261, "LocaleName", 11),
)


def read_u16(buf: bytes | memoryview, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 2], "little")


def read_u32(buf: bytes | memoryview, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 4], "little")


def read_i32(buf: bytes | memoryview, offset: int) -> int:
    return int.from_bytes(buf[offset : offset + 4], "little", signed=True)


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
    def is_tagged(self) -> bool:
        return self.identifier > 255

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
        self.data = buf[self.data_start : self.data_start + ib_mic_free]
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


class EseTagField:
    __slots__ = ("flags", "has_extended_info", "identifier", "is_null", "offset")

    def __init__(self, value: int, *, is_small_page: bool, data: bytes | memoryview, tagged_start: int):
        self.identifier = value & 0xFFFF
        raw_offset = (value >> 16) & 0xFFFF
        if is_small_page:
            self.offset = raw_offset & 0x1FFF
            self.has_extended_info = bool(raw_offset & 0x4000)
            self.is_null = bool(raw_offset & 0x2000)
        else:
            self.offset = raw_offset & 0x7FFF
            self.has_extended_info = True
        flag_index = tagged_start + self.offset
        if self.has_extended_info and flag_index < len(data):
            self.flags = data[flag_index]
        else:
            self.flags = 0
        if not is_small_page:
            self.is_null = bool(self.flags & TAGFLD_NULL)


class EseRecordData:
    """Decode the fixed/variable/tagged regions of a leaf node payload."""

    __slots__ = (
        "check_fixed_bounds",
        "data",
        "fixed_data_end",
        "fixed_null_bitmap",
        "header_ok",
        "is_small_page",
        "last_fixed_id",
        "last_variable_id",
        "lv_getter",
        "new_record_format",
        "tagged_data_start",
        "tagged_fields",
        "unresolved_long_value_keys",
        "variable_data_start",
        "variable_offset_start",
        "variable_offsets",
    )

    def __init__(
        self,
        data: bytes | memoryview,
        *,
        new_record_format: bool,
        is_small_page: bool,
        lv_getter: Any = None,
        check_fixed_bounds: bool = False,
    ):
        self.data = data
        self.new_record_format = new_record_format
        self.is_small_page = is_small_page
        self.lv_getter = lv_getter
        # Table rows: a fixed column must end inside the record's fixed data.
        # Catalog records keep the legacy read (their columns are known).
        self.check_fixed_bounds = check_fixed_bounds
        self.header_ok = len(data) >= 4
        self.last_fixed_id = 0
        self.last_variable_id = 0
        self.variable_offset_start = 0
        self.variable_data_start = 0
        self.variable_offsets: list[int] = []
        self.fixed_null_bitmap = b""
        self.fixed_data_end = 0
        self.tagged_data_start = 0
        self.tagged_fields: list[EseTagField] = []
        # Separated long-value references whose pages could not be read, by
        # column identifier: the key is never reported as the column value.
        self.unresolved_long_value_keys: dict[int, list[str]] = {}
        if not self.header_ok:
            return
        self.last_fixed_id = data[0]
        self.last_variable_id = data[1]
        self.variable_offset_start = read_u16(data, 2)
        bitmap_size = (self.last_fixed_id + 7) // 8
        bitmap_start = self.variable_offset_start - bitmap_size
        if 0 <= bitmap_start <= len(data):
            self.fixed_null_bitmap = bytes(data[bitmap_start : self.variable_offset_start])
        # Fixed values end where the null bitmap starts.
        self.fixed_data_end = bitmap_start if 4 <= bitmap_start <= len(data) else len(data)
        num_variable = self.last_variable_id - 127
        self.variable_data_start = self.variable_offset_start + num_variable * 2
        if 0 < num_variable <= 128 and self.variable_offset_start + num_variable * 2 <= len(data):
            self.variable_offsets = list(
                struct.unpack(
                    f"<{num_variable}H",
                    data[self.variable_offset_start : self.variable_data_start],
                )
            )
        self.tagged_data_start = self.variable_data_start
        if self.variable_offsets:
            self.tagged_data_start += self.variable_offsets[-1] & 0x7FFF
        if self.new_record_format and self.tagged_data_start < 0:
            # A corrupt header (last variable id < 127) puts the tagged region
            # before the record start: the tag array and its values would be
            # read from the record's end.
            raise IndexError(f"tagged-region-start-negative:{self.tagged_data_start}")
        if self.new_record_format and len(self.data) >= self.tagged_data_start + 4:
            first_value = read_u32(self.data, self.tagged_data_start)
            tagged_count = ((first_value >> 16) & 0x7FFF if not is_small_page else (first_value >> 16) & 0x1FFF) // 4
            tagged_count = min(tagged_count, 512)
            for index in range(tagged_count):
                value = read_u32(self.data, self.tagged_data_start + index * 4)
                self.tagged_fields.append(
                    EseTagField(value, is_small_page=is_small_page, data=self.data, tagged_start=self.tagged_data_start)
                )

    def _fixed(self, column: EseColumn) -> bytes | None:
        if column.identifier <= self.last_fixed_id:
            bit_index = column.identifier - 1
            bitmap_offset, bitmap_shift = divmod(bit_index, 8)
            if bitmap_offset < len(self.fixed_null_bitmap) and (
                self.fixed_null_bitmap[bitmap_offset] & (1 << bitmap_shift)
            ):
                return None
            offset = 4 + column.fixed_offset
            end = offset + column.size
            if end <= len(self.data):
                return bytes(self.data[offset:end])
            return None
        return column.default

    def _variable(self, column: EseColumn) -> bytes | None:
        if column.identifier <= self.last_variable_id and self.variable_offsets:
            index = column.identifier - 128
            if index >= len(self.variable_offsets):
                return column.default
            value_start = 0 if index == 0 else self.variable_offsets[index - 1] & 0x7FFF
            value_end = self.variable_offsets[index]
            if value_end & 0x8000:
                return None
            start = self.variable_data_start + value_start
            end = self.variable_data_start + value_end
            if 0 <= start <= end <= len(self.data):
                return bytes(self.data[start:end])
            return None
        return column.default

    def _tagged(self, column: EseColumn) -> tuple[EseTagField | None, bytes | None, list[str]]:
        markers: list[str] = []
        index = next(
            (i for i, item in enumerate(self.tagged_fields) if item.identifier == column.identifier),
            None,
        )
        if index is None:
            return None, column.default, markers
        field = self.tagged_fields[index]
        data_start = field.offset + (1 if field.has_extended_info else 0)
        data_end = (
            self.tagged_fields[index + 1].offset
            if index + 1 < len(self.tagged_fields)
            else len(self.data)
        )
        if field.is_null:
            return field, None, markers
        start = self.tagged_data_start + data_start
        end = min(self.tagged_data_start + data_end, len(self.data))
        if not (0 <= start <= end):
            return field, None, markers + ["tagged-bounds-invalid"]
        value = bytes(self.data[start:end])
        if field.flags & (TAGFLD_MULTI_VALUES | TAGFLD_TWO_VALUES):
            elements, mv_markers = self._parse_multivalue(value, field, column)
            return field, elements, markers + mv_markers
        if field.flags & TAGFLD_SEPARATED:
            resolved = self.lv_getter(value) if self.lv_getter is not None else None
            if resolved is None:
                markers.append("lv-key-unresolved")
                self.unresolved_long_value_keys.setdefault(column.identifier, []).append(value.hex())
                return field, None, markers
            value = resolved
        elif field.flags & TAGFLD_COMPRESSED:
            decompressed = decompress_ese_value(value)
            if decompressed is None:
                markers.append("compressed-value-not-decompressed")
            else:
                value = decompressed
        return field, value, markers

    def _parse_multivalue(
        self, value: bytes, field: EseTagField, column: EseColumn
    ) -> tuple[list[bytes | None], list[str]]:
        markers: list[str] = []
        separated_instance = 0x8000
        if field.flags & TAGFLD_TWO_VALUES:
            if not value:
                return [], markers
            first_size = value[0]
            elements: list[bytes | None] = [value[1 : 1 + first_size], value[1 + first_size :]]
        elif field.flags & TAGFLD_MULTI_VALUES and len(value) >= 2:
            first_offset = struct.unpack("<H", value[:2])[0] & 0x7FFF
            num_values = min(first_offset // 2, 4096)
            if num_values == 0 or first_offset > len(value):
                return [value], markers
            offsets = list(struct.unpack(f"<{num_values}H", value[:first_offset])) + [len(value)]
            elements = []
            for index in range(num_values):
                offset = offsets[index]
                element = bytes(value[offset & 0x7FFF : offsets[index + 1] & 0x7FFF])
                if offset & separated_instance:
                    resolved = self.lv_getter(element) if self.lv_getter is not None else None
                    if resolved is None:
                        # Unreadable instance: value unknown, key kept apart.
                        markers.append("lv-key-unresolved")
                        self.unresolved_long_value_keys.setdefault(column.identifier, []).append(element.hex())
                    elements.append(resolved)
                    continue
                elements.append(element)
        else:
            elements = [value]
        if field.flags & TAGFLD_COMPRESSED and elements and elements[0] is not None:
            decompressed = decompress_ese_value(elements[0])
            if decompressed is None:
                markers.append("compressed-value-not-decompressed")
            else:
                elements[0] = decompressed
        return elements, markers

    def value(self, column: EseColumn) -> tuple[Any, list[str]]:
        if not self.header_ok:
            return None, ["record-header-missing"]
        markers: list[str] = []
        if column.is_fixed:
            if (
                self.check_fixed_bounds
                and column.identifier <= self.last_fixed_id
                and 4 + column.fixed_offset + column.size > self.fixed_data_end
            ):
                # The column would reach past this record's fixed data (into
                # the null bitmap or variable data): its offset or size is wrong.
                return None, ["fixed-value-beyond-fixed-data"]
            raw = self._fixed(column)
        elif column.is_variable:
            raw = self._variable(column)
        else:
            field, raw, markers = self._tagged(column)
        if raw is None:
            return None, markers
        if isinstance(raw, list):
            return [None if element is None else parse_column_value(column, element) for element in raw], markers
        return parse_column_value(column, raw), markers


def _sevenbit_decompress(buf: bytes, *, wide: bool) -> bytes:
    """ESE 7-bit ASCII/UNICODE decompression (native port)."""
    out = bytearray()
    value = 0
    shift = 0
    for byte in buf:
        value |= byte << shift
        out.append(value & 0x7F)
        if wide:
            out.append(0)
        value >>= 7
        shift += 1
        if shift == 7:
            out.append(value & 0x7F)
            if wide:
                out.append(0)
            value >>= 7
            shift = 0
    return bytes(out)


def decompress_ese_value(buf: bytes, *, max_output: int | None = None) -> bytes | None:
    """Decompress an ESE compressed field; None when the scheme is unsupported.

    Mirrors dissect.esedb.compression.decompress: 7-bit ASCII/UNICODE are
    decoded natively; XPRESS uses dissect.util when importable (dev-only
    dependency); XPRESS9/XPRESS10 are unsupported upstream too.

    ``max_output`` (default ``ESE_MAX_LONG_VALUE_BYTES``) caps the result for
    every scheme, also when dissect.util supplies XPRESS: an XPRESS output above
    the cap is rejected (None), the 7-bit schemes are truncated to it.
    """
    if not buf:
        return None
    limit = ESE_MAX_LONG_VALUE_BYTES if max_output is None else max(0, min(max_output, ESE_MAX_LONG_VALUE_BYTES))
    identifier = buf[0] >> 3
    if identifier == 1:
        return _sevenbit_decompress(buf[1:], wide=False)[:limit]
    if identifier == 2:
        return _sevenbit_decompress(buf[1:], wide=True)[:limit]
    if identifier == 3:
        try:
            from dissect.util.compression import lzxpress
        except ImportError:
            return None
        try:
            out = lzxpress.decompress(buf[3:])
        except Exception:
            return None
        if len(out) > limit:
            return None
        return bytes(out)
    if identifier in (5, 6):
        return None
    return buf


def parse_column_value(column: EseColumn, raw: bytes) -> Any:
    coltyp = column.coltyp
    if coltyp == 1:
        return raw[0] == 0xFF if raw else None
    if coltyp in (2,):
        return raw[0] if raw else None
    if coltyp == 3:
        return int.from_bytes(raw[:2], "little", signed=True) if len(raw) >= 2 else None
    if coltyp == 4:
        return int.from_bytes(raw[:4], "little", signed=True) if len(raw) >= 4 else None
    if coltyp in (5, 15):
        return int.from_bytes(raw[:8], "little", signed=True) if len(raw) >= 8 else None
    if coltyp == 6:
        return struct.unpack("<f", raw[:4])[0] if len(raw) >= 4 else None
    if coltyp == 7:
        return struct.unpack("<d", raw[:8])[0] if len(raw) >= 8 else None
    if coltyp == 8:
        if len(raw) < 8:
            return None
        days = struct.unpack("<d", raw[:8])[0]
        try:
            return (datetime.datetime(1899, 12, 30) + datetime.timedelta(days=days)).isoformat()
        except (OverflowError, ValueError):
            return None
    if coltyp in (9, 11, 13):
        return bytes(raw)
    if coltyp in (10, 12):
        encoding = CODEPAGE_MAP.get(column.codepage, "cp1252")
        buf = bytes(raw)
        if encoding == "utf-16-le" and len(buf) % 2:
            buf += b"\x00"
        return buf.decode(encoding, errors="backslashreplace").rstrip("\x00")
    if coltyp == 14:
        return int.from_bytes(raw[:4], "little") if len(raw) >= 4 else None
    if coltyp == 16:
        return str(uuid.UUID(bytes_le=bytes(raw[:16]))) if len(raw) >= 16 else None
    if coltyp == 17:
        return int.from_bytes(raw[:2], "little") if len(raw) >= 2 else None
    return bytes(raw)


class EseTable:
    __slots__ = ("catalog_incomplete", "column_id_map", "columns", "lv_root_page", "name", "objid", "root_page")

    def __init__(self, name: str, root_page: int, *, objid: int = 0):
        self.name = name
        self.root_page = root_page
        self.objid = objid
        self.columns: list[EseColumn] = []
        self.column_id_map: dict[int, EseColumn] = {}
        self.lv_root_page = 0
        # Why this table's catalog definition may be incomplete or wrong (a
        # catalog record next to it was lost, out of key order or orphaned, a
        # duplicate column id, an unknown fixed offset). Rows then carry
        # TABLE_CATALOG_INCOMPLETE.
        self.catalog_incomplete: list[str] = []

    def add_column(self, column: EseColumn) -> None:
        self.columns.append(column)
        self.column_id_map[column.identifier] = column

    def resolve_fixed_offsets(self) -> None:
        """Set each fixed column's offset and whether it can be trusted.

        With catalog RecordOffsets (what ESE writes for every fixed column)
        the offsets are checked before use: fixed identifier 1 sits at 4 and
        each next identifier right after the previous column (only a deleted,
        purged column leaves an identifier gap, and only a gap may leave a
        hole). From the first offset that breaks this chain to the end of its
        run of consecutive identifiers values are withheld, and both columns
        of any overlap are withheld. Without stored offsets the offset is the
        sum of the preceding fixed sizes, known only while identifiers run
        1..n; a gap withholds every fixed column after it.
        """
        fixed = sorted((c for c in self.columns if c.is_fixed), key=lambda c: c.identifier)
        if not fixed:
            return
        if all(c.catalog_record_offset for c in fixed):
            untrusted: list[EseColumn] = []
            previous: EseColumn | None = None
            run_broken = False
            for column in fixed:
                column.fixed_offset = column.catalog_record_offset - 4
                if previous is None or column.identifier != previous.identifier + 1:
                    run_broken = column.identifier == 1 and column.fixed_offset != 0
                else:
                    run_broken = run_broken or column.fixed_offset != previous.fixed_offset + previous.size
                if run_broken:
                    untrusted.append(column)
                previous = column
            if untrusted:
                self.catalog_incomplete.append(f"fixed-record-offset-mismatch:{untrusted[0].identifier}")
            holder: EseColumn | None = None
            for column in sorted(fixed, key=lambda c: (c.fixed_offset, c.identifier)):
                if holder is not None and column.fixed_offset < holder.fixed_offset + holder.size:
                    self.catalog_incomplete.append(f"fixed-record-offset-overlap:{holder.identifier}:{column.identifier}")
                    untrusted.extend((holder, column))
                if holder is None or column.fixed_offset + column.size > holder.fixed_offset + holder.size:
                    holder = column
            for column in untrusted:
                column.offset_trusted = False
            return
        if any(c.catalog_record_offset for c in fixed):
            self.catalog_incomplete.append("fixed-record-offset-missing")
        offset = 0
        gap = False
        for expected, column in enumerate(fixed, start=1):
            if not gap and column.identifier != expected:
                gap = True
                self.catalog_incomplete.append(f"fixed-column-identifier-gap:{expected}")
            column.fixed_offset = offset
            column.offset_trusted = not gap
            offset += column.size


def _off_every_longest_increasing_run(keys: list[tuple[int, int, int]]) -> set[int]:
    """Positions not on every longest strictly increasing subsequence.

    A clean catalog is strictly increasing (nothing returned). One wrong key
    falls off every longest run; where two records could each be the wrong
    one, neither lies on every run and both are returned.
    """
    count = len(keys)
    ending = [0] * count
    tails: list[tuple[int, int, int]] = []
    for position, key in enumerate(keys):
        slot = bisect.bisect_left(tails, key)
        tails[slot : slot + 1] = [key]
        ending[position] = slot + 1
    starting = [0] * count
    tails = []
    for position in range(count - 1, -1, -1):
        key = tuple(-part for part in keys[position])
        slot = bisect.bisect_left(tails, key)
        tails[slot : slot + 1] = [key]  # type: ignore[list-item]
        starting[position] = slot + 1
    longest = max(ending, default=0)
    on_some = [ending[p] + starting[p] - 1 == longest for p in range(count)]
    per_length: dict[int, int] = {}
    for position in range(count):
        if on_some[position]:
            per_length[ending[position]] = per_length.get(ending[position], 0) + 1
    return {p for p in range(count) if not on_some[p] or per_length[ending[p]] > 1}


class EseRow(dict):
    """Decoded row (column name -> value) plus the columns whose value could
    not be read: ``unreadable_values[name]`` keeps the long-value reference
    key(s) and the unreadable page locations apart from the value."""

    def __init__(self) -> None:
        super().__init__()
        self.unreadable_values: dict[str, dict[str, object]] = {}


class EseDatabase:
    """Bounded ESE reader: catalog bootstrap + leaf-page row iteration."""

    def __init__(self, blob: bytes):
        self.blob = blob
        self._native = load_ese_decoder() if isinstance(blob, bytes) else None
        self.page_size = 0
        self.format_major = 0
        self.format_minor = 0
        self.tables: list[EseTable] = []
        self.limitations: list[str] = []
        self.errors: list[str] = []
        # Every page reference the walk could not read, in walk order:
        # (page number, reason). Callers slice it around a table walk to
        # attribute losses; page() never caches a failed page.
        self.page_failures: list[tuple[int, str]] = []
        # Every record whose structure could not be decoded, in walk order;
        # the record is reported (marker + location), never silently dropped.
        self.record_failures: list[dict[str, object]] = []
        # Decodable catalog records not applied (out of primary-key order, or
        # naming no table): {reason, page_number, tag_number, ...}.
        self.catalog_anomalies: list[dict[str, object]] = []
        self._page_cache: dict[int, EsePage] = {}
        self._parse_header()
        if self.page_size:
            self._parse_catalog()

    def _parse_header(self) -> None:
        if len(self.blob) < 240 or read_u32(self.blob, 4) != ESE_MAGIC:
            self.errors.append("invalid-ese-header")
            return
        page_size = read_u32(self.blob, 0xEC)
        self.page_size = page_size if page_size in ESE_PAGE_SIZES else 4096
        self.format_major = read_u32(self.blob, 232)
        self.format_minor = read_u32(self.blob, 644) if len(self.blob) >= 648 else 0
        dbstate = read_u32(self.blob, 52)
        if dbstate != 2:
            self.limitations.append(
                f"database dirty-state={dbstate}: transaction-log replay not performed, tail rows may be missing"
            )
        if self.format_major < 9:
            self.errors.append(f"unsupported-format-major={self.format_major}")
            self.page_size = 0

    @property
    def is_small_page(self) -> bool:
        return self.page_size <= 8192

    @property
    def page_count(self) -> int:
        # Pages 1 and 2 are the header and shadow-header pages; logical
        # page numbering starts at physical page index 2.
        return len(self.blob) // self.page_size - 2 if self.page_size else 0

    @property
    def pages_read_count(self) -> int:
        return len(self._page_cache)

    def page_file_offset(self, num: int) -> int:
        return (num + 1) * self.page_size

    def page(self, num: int) -> EsePage | None:
        if num in self._page_cache:
            return self._page_cache[num]
        if num < 1:
            self.page_failures.append((num, "invalid-page-number"))
            return None
        if num > ESE_MAX_PAGES:
            self.page_failures.append((num, "beyond-page-limit"))
            return None
        if num > self.page_count:
            self.page_failures.append((num, "beyond-file-end"))
            return None
        start = self.page_file_offset(num)
        buf = self.blob[start : start + self.page_size]
        if len(buf) != self.page_size or len(buf) < 44:
            self.page_failures.append((num, "short-page"))
            return None
        try:
            page = EsePage(num, buf, is_small_page=self.is_small_page)
        except (IndexError, struct.error):
            self.page_failures.append((num, "page-structure-invalid"))
            return None
        self._page_cache[num] = page
        return page

    def page_failure_locations(self, start: int = 0) -> list[dict[str, object]]:
        """Distinct unreadable pages recorded since ``start``, each with the
        byte range it would occupy and the actual file size."""
        seen: dict[int, str] = {}
        for num, reason in self.page_failures[start:]:
            seen.setdefault(num, reason)
        locations = []
        for num, reason in seen.items():
            offset = self.page_file_offset(num) if num >= 1 else 0
            locations.append(
                {
                    "page_number": num,
                    "reason": reason,
                    "declared_file_offset": offset,
                    "declared_end_offset": offset + self.page_size,
                    "file_size": len(self.blob),
                }
            )
        return locations

    def iter_leaf_nodes(
        self,
        page: EsePage | None,
        *,
        depth: int = 0,
        visited: set[int] | None = None,
    ) -> Iterable[EseNode]:
        if page is None or depth > 8:
            return
        visited = visited if visited is not None else set()
        if page.num in visited:
            return
        visited.add(page.num)
        last_leaf_page = 0
        for node in page.nodes():
            if page.is_leaf:
                yield node
            else:
                child = self.page(node.child_page)
                yield from self.iter_leaf_nodes(child, depth=depth + 1, visited=visited)
                if child is not None and child.is_leaf:
                    last_leaf_page = child.num
        if page.is_root and last_leaf_page:
            # dissect.esedb heuristic: the last leaf's next_page may hold
            # sibling leaves outside the branch walk on dirty databases.
            leaf = self.page(last_leaf_page)
            next_page = leaf.next_page if leaf is not None else 0
            if next_page and next_page not in visited:
                yield from self.iter_leaf_nodes(self.page(next_page), depth=depth + 1, visited=visited)

    def _decode_catalog_record(self, node: EseNode, columns: list[EseColumn]) -> dict[int, Any]:
        record = EseRecordData(
            node.data,
            new_record_format=bool(node.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT),
            is_small_page=self.is_small_page,
        )
        out: dict[int, Any] = {}
        for column in columns:
            value, _markers = record.value(column)
            out[column.identifier] = value
        return out

    def _parse_catalog(self) -> None:
        catalog_columns = [
            EseColumn(entry[0], entry[1], entry[2], codepage=entry[3] if len(entry) > 3 else 0)
            for entry in CATALOG_COLUMNS
        ]
        fixed_offset = 0
        for column in catalog_columns:
            if column.is_fixed:
                column.fixed_offset = fixed_offset
                fixed_offset += column.size
        root = self.page(ESE_CATALOG_PAGE)
        if root is None:
            self.errors.append("catalog-root-page-unreadable")
            return
        # Pass 1: decode every catalog record; a failure keeps its slot so its
        # neighbours name the table(s) it may have belonged to.
        entries: list[tuple[EseNode, dict[int, Any] | None, str]] = []
        for node in self.iter_leaf_nodes(root):
            try:
                entries.append((node, self._decode_catalog_record(node, catalog_columns), ""))
            except RECORD_DECODE_ERRORS as exc:
                failure = self._record_failure(node, "MSysObjects", exc, scope="catalog")
                self.errors.append(
                    f"catalog-record-undecodable:page={failure['page_number']}:tag={failure['tag_number']}"
                    f":{failure['reason']}:offset={failure['record_file_offset']}"
                )
                entries.append((node, None, "catalog-record-undecodable"))

        def objid_of(row: dict[int, Any]) -> int:
            # A table record's ObjidTable equals its own Id.
            if row.get(2) == SYSOBJ_TABLE:
                return int(row.get(1) or row.get(3) or 0)
            return int(row.get(1) or 0)

        def key_of(row: dict[int, Any]) -> tuple[int, int, int]:
            # MSysObjects primary index "Id": +ObjidTable +Type +Id (unique).
            return objid_of(row), int(row.get(2) or 0), int(row.get(3) or 0)

        def reject(index: int, reason: str) -> None:
            node, row, _ = entries[index]
            entries[index] = (node, row, reason)
            self.catalog_anomalies.append(
                {
                    "reason": reason,
                    "page_number": node.page_num,
                    "tag_number": node.tag_num,
                    "record_file_offset": node.record_file_offset,
                    "claimed_objid": objid_of(row) if row is not None else None,
                }
            )
            self.errors.append(
                f"{reason}:page={node.page_num}:tag={node.tag_num}:offset={node.record_file_offset}"
            )

        # Pass 2: a catalog type outside sysobjTable..sysobjSLVOwnerMap (1..7)
        # is a corrupt record. Records are stored in primary-key order, so a
        # decodable record off that order carries a wrong key byte (ObjidTable,
        # Type or Id): only records on every longest strictly increasing run
        # of keys are applied; the rest (also where two candidates tie) are
        # rejected.
        for index, (_node, row, _reason) in enumerate(entries):
            if row is not None and not 1 <= int(row.get(2) or 0) <= 7:
                reject(index, "catalog-record-unknown-type")
        usable = [index for index, (_node, row, reason) in enumerate(entries) if row is not None and not reason]
        keys = [key_of(entries[index][1]) for index in usable]  # type: ignore[arg-type]
        for position in sorted(_off_every_longest_increasing_run(keys)):
            reject(usable[position], "catalog-record-out-of-key-order")

        # Pass 3: tables, then columns / long-value trees attached by
        # ObjidTable (never by catalog position, which a lost record shifts).
        tables_by_objid: dict[int, EseTable] = {}
        for _node, row, reason in entries:
            if row is not None and not reason and row.get(2) == SYSOBJ_TABLE:
                objid = objid_of(row)
                table = EseTable(str(row.get(128) or ""), int(row.get(4) or 0), objid=objid)
                self.tables.append(table)
                if objid in tables_by_objid:
                    # Its columns cannot be told apart from the first table's.
                    self.errors.append(f"catalog-duplicate-table-objid:{objid}:{table.name}")
                    table.catalog_incomplete.append(f"catalog-duplicate-table-objid:{objid}")
                    continue
                tables_by_objid[objid] = table
        for index, (_node, row, reason) in enumerate(entries):
            if row is None or reason or row.get(2) not in (SYSOBJ_COLUMN, SYSOBJ_LONG_VALUE):
                continue
            table = tables_by_objid.get(objid_of(row))
            if table is None:
                # Its table record was lost, or its ObjidTable is wrong.
                reject(index, "catalog-columns-without-table")
                continue
            if row.get(2) == SYSOBJ_LONG_VALUE:
                table.lv_root_page = int(row.get(4) or 0)
                continue
            column = EseColumn(
                int(row.get(3) or 0),
                str(row.get(128) or ""),
                int(row.get(4) or 0),
                size=int(row.get(5) or 0),
                codepage=int(row.get(7) or 0),
            )
            if column.identifier in table.column_id_map:
                table.catalog_incomplete.append(f"catalog-duplicate-column-id:{column.identifier}")
                continue
            record_offset = row.get(9)
            if column.is_fixed and isinstance(record_offset, int) and record_offset >= 4:
                column.catalog_record_offset = record_offset
            default_raw = row.get(131)
            if isinstance(default_raw, bytes) and default_raw:
                column.default = default_raw
            table.add_column(column)

        # A record not applied (undecodable, out of order, orphaned) may have
        # belonged to the tables around it, or to the one it names.
        for index, (node, row, reason) in enumerate(entries):
            if not reason:
                continue
            objids = set()
            if row is not None:
                objids.add(objid_of(row))
            for step in (-1, 1):
                cursor = index + step
                while 0 <= cursor < len(entries) and (entries[cursor][1] is None or entries[cursor][2]):
                    cursor += step
                if 0 <= cursor < len(entries):
                    objids.add(objid_of(entries[cursor][1]))  # type: ignore[arg-type]
            mark = f"{reason}:page={node.page_num}:tag={node.tag_num}:offset={node.record_file_offset}"
            for objid in sorted(objids):
                table = tables_by_objid.get(objid)
                if table is not None:
                    table.catalog_incomplete.append(mark)
        for table in self.tables:
            table.resolve_fixed_offsets()
        if not self.tables:
            self.errors.append("catalog-decoded-no-tables")

    def _find_node(self, page: EsePage, key: bytes) -> EseNode | None:
        """Binary-search a page's nodes for ``key`` (dissect.esedb semantics)."""
        nodes = list(page.nodes())
        if not nodes:
            return None
        first, last = 0, len(nodes) - 1
        while first < last:
            mid = (first + last) // 2
            node = nodes[mid]
            if key < node.key:
                last = mid
            elif key == node.key:
                if not page.is_leaf:
                    node = nodes[min(mid + 1, len(nodes) - 1)]
                return node
            else:
                first = mid + 1
        return nodes[first]

    def _next_node(self, page: EsePage, node: EseNode) -> tuple[EsePage, EseNode] | None:
        """Return the (page, node) after ``node``, crossing leaf pages."""
        next_tag = node.tag_num + 1
        if next_tag <= page.node_count:
            tag = page.tag(next_tag)
            if tag is not None:
                try:
                    return page, EseNode(tag, page)
                except (IndexError, struct.error):
                    return None
            return None
        if not page.next_page:
            return None
        next_page = self.page(page.next_page)
        if next_page is None:
            return None
        tag = next_page.tag(1)
        if tag is None:
            return None
        try:
            return next_page, EseNode(tag, next_page)
        except (IndexError, struct.error):
            return None

    def get_long_value(self, table: EseTable, key: bytes) -> bytes | None:
        """Resolve a Separated tagged field against the table's LV btree.

        The field bytes are the LV key; the lookup key is the byte-reversed
        form. The header node (key == rkey) carries the total size; chunk
        nodes share the rkey prefix and end with a big-endian cumulative
        offset. Chunks whose stored length differs from their span are
        compressed.
        """
        if not key or not table.lv_root_page:
            return None
        rkey = key[::-1]
        page = self.page(table.lv_root_page)
        descended: set[int] = set()
        while page is not None and not page.is_leaf:
            if page.num in descended or len(descended) >= ESE_MAX_BTREE_DEPTH:
                return None
            descended.add(page.num)
            node = self._find_node(page, rkey)
            if node is None:
                return None
            page = self.page(node.child_page)
        if page is None:
            return None
        node = self._find_node(page, rkey)
        if node is None or node.key != rkey or len(node.data) < 8:
            return None
        _flags, size = struct.unpack("<2I", node.data[:8])
        size = int(size)
        if size > ESE_MAX_LONG_VALUE_BYTES:
            return None
        chunks: list[bytes] = []
        offsets: list[int] = []
        visited: set[tuple[int, int]] = {(page.num, node.tag_num)}
        stored = 0
        cursor = self._next_node(page, node)
        while cursor is not None and len(chunks) < ESE_MAX_LONG_VALUE_CHUNKS:
            cur_page, cur_node = cursor
            position_key = (cur_page.num, cur_node.tag_num)
            # A next-page pointer back into an already-read page (cycle) ends the walk.
            if position_key in visited or not cur_node.key.startswith(rkey):
                break
            visited.add(position_key)
            if len(cur_node.key) >= 4:
                offset = struct.unpack(">I", cur_node.key[-4:])[0]
                # Chunks are keyed by ascending offset inside [0, size).
                if offset >= size or (offsets and offset <= offsets[-1]):
                    break
                offsets.append(offset)
            data = bytes(cur_node.data)
            stored += len(data)
            if stored > size:
                break
            chunks.append(data)
            cursor = self._next_node(cur_page, cur_node)
        offsets.append(size)
        out: list[bytes] = []
        position = 0
        for chunk, next_offset in zip(chunks, offsets[1:], strict=False):
            span = next_offset - position
            if span <= 0:
                break
            if len(chunk) != span:
                decompressed = decompress_ese_value(chunk, max_output=span)
                if decompressed is None:
                    return None
                chunk = decompressed
            out.append(chunk[:span])
            position = next_offset
        return b"".join(out)[:size]

    def _record_failure(
        self, node: EseNode, table_name: str, exc: Exception, *, scope: str = "table"
    ) -> dict[str, object]:
        failure: dict[str, object] = {
            "table": table_name,
            "scope": scope,
            "page_number": node.page_num,
            "tag_number": node.tag_num,
            "record_file_offset": node.record_file_offset,
            "reason": f"{RECORD_STRUCTURE_INVALID}:{'struct.error' if isinstance(exc, struct.error) else type(exc).__name__}",
            "detail": str(exc)[:200],
        }
        self.record_failures.append(failure)
        return failure

    def record_failure_locations(self, start: int = 0) -> list[dict[str, object]]:
        """Records whose structure could not be decoded since ``start``."""
        return [dict(failure) for failure in self.record_failures[start:]]

    def iter_table_rows(self, table: EseTable) -> Iterable[tuple[EseNode, EseRow, list[str]]]:
        root = self.page(table.root_page)
        lv_getter = (lambda key, t=table: self.get_long_value(t, key)) if table.lv_root_page else None
        table_markers = [TABLE_CATALOG_INCOMPLETE] if table.catalog_incomplete else []
        decoder = None
        used_python = used_rust = False
        if self._native is not None:
            try:
                decoder = self._native.RecordDecoder([(column.name, column) for column in table.columns])
            except BaseException as exc:
                warn_decoder_failure(exc)
                record_decoder_execution("ese", "python", f"RecordDecoder: {type(exc).__name__}")
                self._native = None
        for node in self.iter_leaf_nodes(root):
            row = EseRow()
            markers: list[str] = list(table_markers)
            new_format = bool(node.page_flags & PAGE_FLAG_NEW_RECORD_FORMAT)
            columns = table.columns
            if decoder is not None:
                # Rust consumes only columns that need no loss markers or LV reads.
                # Resume in catalog order so duplicate names and failure positions
                # stay identical even when the remainder is a corrupt field.
                try:
                    consumed = decoder.decode_into(row, node.data, new_format, self.is_small_page)
                except BaseException as exc:
                    warn_decoder_failure(exc)
                    record_decoder_execution("ese", "python", f"decode_into: {type(exc).__name__}")
                    self._native = decoder = None
                    row = EseRow()  # Discard any fields written before the kernel failed.
                    consumed = None
                if consumed and not used_rust:
                    record_decoder_execution("ese", "rust")
                    used_rust = True
                if consumed == len(columns):
                    yield node, row, markers
                    continue
                if consumed:
                    columns = columns[consumed:]
            if not used_python:
                record_decoder_execution("ese", "python")
                used_python = True
            try:
                record = EseRecordData(
                    node.data,
                    new_record_format=new_format,
                    is_small_page=self.is_small_page,
                    lv_getter=lv_getter,
                    check_fixed_bounds=True,
                )
                for column in columns:
                    if column.is_fixed and not column.offset_trusted:
                        # The fixed offset is unknown (a fixed column before
                        # this one may be missing from the catalog): the value
                        # is withheld rather than read from a neighbour's bytes.
                        markers.append(f"{column.name}:fixed-offset-untrusted")
                        row.unreadable_values[column.name] = {
                            "status": "catalog-incomplete-fixed-offset-untrusted",
                            "catalog_failures": list(table.catalog_incomplete),
                        }
                        continue
                    failure_start = len(self.page_failures)
                    value, column_markers = record.value(column)
                    if column_markers:
                        markers.extend(f"{column.name}:{m}" for m in column_markers)
                        if "fixed-value-beyond-fixed-data" in column_markers:
                            row.unreadable_values[column.name] = {
                                "status": "fixed-value-beyond-fixed-data",
                                "declared_record_offset": 4 + column.fixed_offset,
                                "size": column.size,
                                "fixed_data_end": record.fixed_data_end,
                            }
                    if value is not None and not (
                        isinstance(value, list) and value and all(item is None for item in value)
                    ):
                        row[column.name] = value
                    keys = record.unresolved_long_value_keys.get(column.identifier)
                    if keys:
                        row.unreadable_values[column.name] = {
                            "status": "long-value-unreadable",
                            "long_value_reference_keys_hex": list(keys),
                            "long_value_root_page": table.lv_root_page,
                            "unreadable_pages": self.page_failure_locations(failure_start),
                        }
            except RECORD_DECODE_ERRORS as exc:
                # One corrupt record must not end the table walk: the record
                # is still yielded at its location, with no (partial) values
                # and a marker naming why, and counted in record_failures.
                failure = self._record_failure(node, table.name, exc)
                row = EseRow()
                markers = [*table_markers, str(failure["reason"])]
            yield node, row, markers


def decode_ese_database(blob: bytes, *, max_rows_per_table: int = 250_000) -> dict[str, object]:
    """Decode an ESE database blob into a structured profile + row map.

    Returns a dict with table metadata, per-table decoded rows (bounded),
    and explicit limitation markers. Rows are keyed by column name.
    """
    db = EseDatabase(blob)
    result: dict[str, object] = {
        "page_size": db.page_size,
        "page_count": db.page_count,
        "format_major": db.format_major,
        "format_minor": db.format_minor,
        "limitations": list(db.limitations),
        "errors": list(db.errors),
        "tables": [],
    }
    for table in db.tables:
        table_entry: dict[str, object] = {
            "name": table.name,
            "root_page": table.root_page,
            "columns": [
                {
                    "identifier": c.identifier,
                    "name": c.name,
                    "coltyp": c.coltyp,
                    "coltyp_name": COLUMN_TYPES.get(c.coltyp, ("Unknown", None))[0],
                    "class": "fixed" if c.is_fixed else "variable" if c.is_variable else "tagged",
                }
                for c in table.columns
            ],
            "lv_root_page": table.lv_root_page,
            "catalog_incomplete": list(table.catalog_incomplete),
            "rows": [],
            "row_count": 0,
            "truncated": False,
            "marker_counts": {},
        }
        marker_counts: dict[str, int] = {}
        count = 0
        failure_start = len(db.page_failures)
        record_failure_start = len(db.record_failures)
        for _node, row, markers in db.iter_table_rows(table):
            count += 1
            for marker in markers:
                marker_counts[marker] = marker_counts.get(marker, 0) + 1
            if len(table_entry["rows"]) < max_rows_per_table:
                serializable = {
                    key: (value.hex() if isinstance(value, (bytes, bytearray)) else value)
                    for key, value in row.items()
                }
                table_entry["rows"].append(serializable)
        table_entry["row_count"] = count
        table_entry["truncated"] = count > max_rows_per_table
        table_entry["marker_counts"] = marker_counts
        table_entry["unreadable_pages"] = db.page_failure_locations(failure_start)
        table_entry["undecodable_records"] = db.record_failure_locations(record_failure_start)
        result["tables"].append(table_entry)
    result["unreadable_pages"] = db.page_failure_locations()
    result["undecodable_records"] = db.record_failure_locations()
    return result
