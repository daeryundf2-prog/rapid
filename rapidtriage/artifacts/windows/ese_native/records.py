"""ESE record regions: fixed, variable, and tagged columns."""

from __future__ import annotations

import struct
from typing import Any

from .constants import (
    TAGFLD_COMPRESSED,
    TAGFLD_MULTI_VALUES,
    TAGFLD_NULL,
    TAGFLD_SEPARATED,
    TAGFLD_TWO_VALUES,
)
from .pages import EseColumn, read_u16, read_u32
from .values import decompress_ese_value, parse_column_value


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
        "undecompressed_values",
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
        # WHY: compressed bytes that could not be decompressed, by column identifier, are not the evidence value either.
        self.undecompressed_values: dict[int, bytes] = {}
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
        if not self.new_record_format and self.variable_offset_start <= self.tagged_data_start < len(self.data):
            # WHY: the older tagged column format is not decoded: neither "absent" nor the default is what the record says.
            return None, None, ["old-record-format-tagged-columns-not-decoded"]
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
                self.undecompressed_values[column.identifier] = value
            return field, decompressed, markers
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
                self.undecompressed_values[column.identifier] = bytes(elements[0])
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
