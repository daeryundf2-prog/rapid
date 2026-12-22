"""MS-PROPSTORE property storage decoding for Shell Link ExtraData blocks."""

from __future__ import annotations

import re
import struct

from ..._shared import filetime_to_iso
from .constants import (
    MAX_LNK_PROPERTY_STORE_GUID_CANDIDATES,
    MAX_LNK_PROPERTY_STORE_STRING_CANDIDATES,
)
from .values import (
    decode_lnk_ansi,
    decode_text,
    extract_windows_paths,
    format_guid_le,
    read_u16,
    read_u32,
    read_u64,
)


def parse_lnk_property_store_data_block(block_data: bytes) -> dict[str, object]:
    payload = block_data[8:]
    guid_candidates = []
    for offset in range(max(0, len(payload) - 15)):
        chunk = payload[offset : offset + 16]
        if chunk == b"\x00" * 16 or len(guid_candidates) >= MAX_LNK_PROPERTY_STORE_GUID_CANDIDATES:
            continue
        guid_text = format_guid_le(chunk)
        if guid_text and guid_text not in [item["guid"] for item in guid_candidates]:
            guid_candidates.append({"relative_offset": offset + 8, "guid": guid_text})
    properties, storage_count = decode_serialized_property_storage(payload)
    return {
        "parse_status": "parsed-candidate" if len(block_data) >= 12 else "truncated-candidate",
        "declared_block_size": read_u32(block_data, 0) if len(block_data) >= 4 else len(block_data),
        "payload_size": len(payload),
        "storage_count": storage_count,
        "properties": properties,
        "property_count": len(properties),
        "embedded_paths": extract_windows_paths(payload),
        "string_candidates": extract_property_store_string_candidates(payload),
        "guid_candidates": guid_candidates,
        "validation_status": "decoded-serialized-property-storage" if properties else "candidate-requires-property-store-schema-validation",
        "reportability": "review-only",
    }


PROPERTY_STORE_NAMED_FORMAT = "d5cdd505-2e9c-101b-9397-08002b2cf9ae"
PROPERTY_STORE_MAX_VALUES = 256


def decode_serialized_property_storage(payload: bytes) -> tuple[list[dict[str, object]], int]:
    """MS-PROPSTORE serialized property storage (``1SPS``) with typed values."""
    properties: list[dict[str, object]] = []
    storages = 0
    offset = 0
    while offset + 24 <= len(payload) and len(properties) < PROPERTY_STORE_MAX_VALUES:
        storage_size = read_u32(payload, offset)
        if storage_size == 0:
            break
        if storage_size < 24 or offset + storage_size > len(payload) or payload[offset + 4 : offset + 8] != b"1SPS":
            break
        storages += 1
        format_id = format_guid_le(payload[offset + 8 : offset + 24])
        cursor = offset + 24
        end = offset + storage_size
        named = format_id.lower() == PROPERTY_STORE_NAMED_FORMAT
        while cursor + 4 <= end and len(properties) < PROPERTY_STORE_MAX_VALUES:
            value_size = read_u32(payload, cursor)
            if value_size == 0 or cursor + value_size > end:
                break
            value_blob = payload[cursor : cursor + value_size]
            if named:
                name_size = read_u32(value_blob, 4)
                name = value_blob[9 : 9 + name_size].decode("utf-16le", errors="replace").rstrip("\x00")
                typed = value_blob[9 + name_size :]
                key = f"{format_id}/{name}"
                property_id: object = name
            else:
                property_id = read_u32(value_blob, 4)
                typed = value_blob[9:]
                key = f"{format_id}/{property_id}"
            value_type, value = decode_typed_property_value(typed)
            properties.append(
                {
                    "format_id": format_id,
                    "property_id": property_id,
                    "key": key,
                    "name": PROPERTY_KEY_NAMES.get(key.lower(), ""),
                    "value_type": value_type,
                    "value": value,
                }
            )
            cursor += value_size
        offset += storage_size
    return properties, storages


def decode_typed_property_value(typed: bytes) -> tuple[str, object]:
    if len(typed) < 4:
        return "truncated", ""
    vt = read_u16(typed, 0)
    body = typed[4:]
    if vt == 0x1F:  # VT_LPWSTR
        chars = read_u32(body, 0)
        return "VT_LPWSTR", body[4 : 4 + chars * 2].decode("utf-16le", errors="replace").rstrip("\x00")
    if vt == 0x1E:  # VT_LPSTR
        size = read_u32(body, 0)
        return "VT_LPSTR", decode_lnk_ansi(body[4 : 4 + size])
    if vt == 0x08:  # VT_BSTR
        size = read_u32(body, 0)
        return "VT_BSTR", body[4 : 4 + size].decode("utf-16le", errors="replace").rstrip("\x00")
    if vt == 0x40:  # VT_FILETIME
        return "VT_FILETIME", filetime_to_iso(read_u64(body, 0))
    if vt == 0x48:  # VT_CLSID
        return "VT_CLSID", format_guid_le(body[:16])
    if vt in (0x13, 0x17):
        return "VT_UI4", read_u32(body, 0)
    if vt in (0x03, 0x16):
        return "VT_I4", struct.unpack_from("<i", body, 0)[0] if len(body) >= 4 else 0
    if vt == 0x15:
        return "VT_UI8", read_u64(body, 0)
    if vt == 0x14:
        return "VT_I8", struct.unpack_from("<q", body, 0)[0] if len(body) >= 8 else 0
    if vt == 0x12:
        return "VT_UI2", read_u16(body, 0)
    if vt == 0x0B:
        return "VT_BOOL", read_u16(body, 0) != 0
    return f"VT_0x{vt:04X}", body[:32].hex()


PROPERTY_KEY_NAMES = {
    "b725f130-47ef-101a-a5f1-02608c9eebac/10": "System.ItemNameDisplay",
    "b725f130-47ef-101a-a5f1-02608c9eebac/12": "System.Size",
    "b725f130-47ef-101a-a5f1-02608c9eebac/14": "System.DateModified",
    "b725f130-47ef-101a-a5f1-02608c9eebac/15": "System.DateCreated",
    "b725f130-47ef-101a-a5f1-02608c9eebac/16": "System.DateAccessed",
    "b725f130-47ef-101a-a5f1-02608c9eebac/4": "System.ItemTypeText",
    "28636aa6-953d-11d2-b5d6-00c04fd918d0/30": "System.ParsingPath",
    "e3e0584c-b788-4a5a-bb20-7f5a44c9acdd/6": "System.ItemFolderPathDisplay",
    "9f4c2855-9f79-4b39-a8d0-e1d42de1d5f3/5": "System.AppUserModel.ID",
    "446d16b1-8dad-4870-a748-402ea43d788c/100": "System.ThumbnailCacheId",
    "f29f85e0-4ff9-1068-ab91-08002b27b3d9/2": "System.Title",
    "f29f85e0-4ff9-1068-ab91-08002b27b3d9/4": "System.Author",
}


def extract_property_store_string_candidates(data: bytes) -> list[str]:
    candidates: list[str] = []
    seen: set[str] = set()
    patterns = (
        re.compile(rb"[\x20-\x7e]{4,160}"),
        re.compile(rb"(?:[\x20-\x7e]\x00){4,160}"),
    )
    for pattern, encoding in ((patterns[0], "cp1252"), (patterns[1], "utf-16le")):
        for match in pattern.finditer(data):
            if len(candidates) >= MAX_LNK_PROPERTY_STORE_STRING_CANDIDATES:
                return candidates
            text = decode_text(match.group(0), encoding)
            if text and text not in seen:
                seen.add(text)
                candidates.append(text)
    return candidates
