"""Typed BinXML values: names, GUIDs, SIDs, times and counted strings."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping, Sequence

from ..._shared import counter_items, decode_utf16le_string, read_u16


def binxml_value_field_map(value_fields: Sequence[Mapping[str, object]]) -> dict[str, list[str]]:
    field_map: dict[str, list[str]] = {}
    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        path = str(item.get("element_path") or "").strip()
        text = str(item.get("text") or "").strip()
        if not path or not text:
            continue
        values = field_map.setdefault(path, [])
        if text not in values:
            values.append(text)
    return field_map


def binxml_value_type_counts(value_fields: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    counts: Counter[str] = Counter()
    for item in value_fields:
        if not isinstance(item, Mapping):
            continue
        value_type = str(item.get("value_type") or "unknown")
        counts[value_type] += 1
    return counter_items(counts)


def read_binxml_name(blob: bytes, offset: int) -> tuple[str, int]:
    if offset + 4 > len(blob):
        return "", offset
    char_count = read_u16(blob, offset + 2)
    start = offset + 4
    end = start + char_count * 2
    terminator_end = end + 2
    if terminator_end > len(blob):
        return "", offset
    name = decode_utf16le_string(blob[start:end])
    return name, terminator_end


def read_binxml_counted_utf16(blob: bytes, offset: int, *, include_terminator: bool = False) -> tuple[str, int]:
    if offset + 2 > len(blob):
        return "", offset
    char_count = read_u16(blob, offset)
    start = offset + 2
    end = start + char_count * 2
    terminator_end = end + 2 if include_terminator else end
    if terminator_end > len(blob):
        return "", len(blob)
    return decode_utf16le_string(blob[start:end]), terminator_end


def binxml_value_type_name(value_type: int) -> str:
    name = _BINXML_VALUE_TYPE_NAMES.get(value_type)
    if name is not None:
        return name
    if value_type & 0x80 and value_type & 0x7F in _BINXML_VALUE_TYPE_NAMES:
        return f"{_BINXML_VALUE_TYPE_NAMES[value_type & 0x7F]}Array"
    return f"UnknownType0x{value_type:02x}"


_BINXML_VALUE_TYPE_NAMES = {
        0x00: "NullType",
        0x01: "StringType",
        0x02: "AnsiStringType",
        0x03: "Int8Type",
        0x04: "UInt8Type",
        0x05: "Int16Type",
        0x06: "UInt16Type",
        0x07: "Int32Type",
        0x08: "UInt32Type",
        0x09: "Int64Type",
        0x0A: "UInt64Type",
        0x0B: "Real32Type",
        0x0C: "Real64Type",
        0x0D: "BoolType",
        0x0E: "BinaryType",
        0x0F: "GuidType",
        0x11: "FileTimeType",
        0x12: "SysTimeType",
        0x13: "SidType",
        0x14: "HexInt32Type",
        0x15: "HexInt64Type",
        0x10: "SizeTType",
        0x21: "BinXmlType",
    }


def format_guid_le(value: bytes) -> str:
    if len(value) < 16:
        return value.hex()
    return (
        f"{int.from_bytes(value[0:4], 'little'):08x}-"
        f"{int.from_bytes(value[4:6], 'little'):04x}-"
        f"{int.from_bytes(value[6:8], 'little'):04x}-"
        f"{value[8:10].hex()}-{value[10:16].hex()}"
    )


def sid_to_string(value: bytes) -> str:
    if len(value) < 8:
        return value.hex()
    revision = value[0]
    sub_authority_count = value[1]
    expected_length = 8 + sub_authority_count * 4
    if len(value) < expected_length:
        return value.hex()
    authority = int.from_bytes(value[2:8], "big", signed=False)
    sub_authorities = [
        str(int.from_bytes(value[8 + index * 4 : 12 + index * 4], "little", signed=False))
        for index in range(sub_authority_count)
    ]
    return "-".join([f"S-{revision}", str(authority), *sub_authorities])


def systime_to_iso(value: bytes) -> str:
    if len(value) < 16:
        return ""
    year = int.from_bytes(value[0:2], "little")
    month = int.from_bytes(value[2:4], "little")
    day = int.from_bytes(value[6:8], "little")
    hour = int.from_bytes(value[8:10], "little")
    minute = int.from_bytes(value[10:12], "little")
    second = int.from_bytes(value[12:14], "little")
    millisecond = int.from_bytes(value[14:16], "little")
    try:
        return dt.datetime(
            year,
            month,
            day,
            hour,
            minute,
            second,
            millisecond * 1000,
            tzinfo=dt.timezone.utc,
        ).isoformat()
    except ValueError:
        return ""
