"""nk/vk cell parsing and the bounded hive-bin cell scan."""

from __future__ import annotations

import re

from ..._shared import decode_utf16le_string, read_u16, read_u32, read_u64
from .constants import (
    HIVE_BIN_BASE_OFFSET,
    HIVE_BIN_HEADER_SIZE,
    MAX_HIVE_CELL_RECORDS,
    MAX_HIVE_CELL_SCAN_BYTES,
    MAX_HIVE_CELL_SIZE,
    REG_QWORD,
    REGF_KEY_COMP_NAME,
    REGISTRY_HBIN_SIGNATURE,
)
from .values import filetime_to_iso_ticks, read_i32


def iter_registry_cell_candidates(
    blob: bytes,
    *,
    record_limit: int = MAX_HIVE_CELL_RECORDS,
) -> list[dict[str, object]]:
    scan_blob = blob[:MAX_HIVE_CELL_SCAN_BYTES]
    candidates: list[dict[str, object]] = []
    seen_offsets: set[int] = set()
    for hbin in iter_registry_hbin_descriptors(scan_blob):
        hbin_offset = int(hbin.get("hbin_offset") or 0)
        hbin_size = int(hbin.get("hbin_size") or 0)
        cursor = hbin_offset + HIVE_BIN_HEADER_SIZE
        hbin_end = min(len(scan_blob), hbin_offset + hbin_size)
        while cursor + 8 <= hbin_end and len(candidates) < record_limit:
            cell_size_raw = read_i32(scan_blob, cursor)
            cell_size = abs(cell_size_raw)
            if cell_size < 8 or cell_size > MAX_HIVE_CELL_SIZE:
                break
            cell_end = cursor + cell_size
            if cell_end > hbin_end:
                break
            signature = scan_blob[cursor + 4 : cursor + 6]
            candidate = parse_registry_cell_candidate(
                scan_blob,
                cursor,
                cursor + 4,
                cell_size,
                cell_size_raw,
                signature,
                scan_method="hbin-walk",
                hbin_offset=hbin_offset,
            )
            if candidate is not None:
                seen_offsets.add(cursor)
                candidate["cell_index"] = len(candidates)
                candidates.append(candidate)
            cursor += align_registry_cell_size(cell_size)

    for signature in (b"nk", b"vk"):
        cursor = 0
        while len(candidates) < record_limit:
            signature_offset = scan_blob.find(signature, cursor)
            if signature_offset < 0:
                break
            cursor = signature_offset + 1
            cell_offset = signature_offset - 4
            if cell_offset < 0 or cell_offset in seen_offsets:
                continue
            cell_size_raw = read_i32(scan_blob, cell_offset)
            cell_size = abs(cell_size_raw)
            if cell_size < 8 or cell_size > MAX_HIVE_CELL_SIZE:
                continue
            if cell_offset + cell_size > len(scan_blob):
                continue
            candidate = parse_registry_cell_candidate(
                scan_blob,
                cell_offset,
                signature_offset,
                cell_size,
                cell_size_raw,
                signature,
                scan_method="signature-scan",
                hbin_offset=registry_hbin_offset_for_cell(cell_offset),
            )
            if candidate is None:
                continue
            seen_offsets.add(cell_offset)
            candidate["cell_index"] = len(candidates)
            candidates.append(candidate)
    return sorted(candidates, key=lambda item: int(item.get("cell_offset") or 0))


def iter_registry_hbin_descriptors(blob: bytes) -> list[dict[str, object]]:
    descriptors: list[dict[str, object]] = []
    offset = HIVE_BIN_BASE_OFFSET
    while offset + HIVE_BIN_HEADER_SIZE <= len(blob):
        if blob[offset : offset + 4] != REGISTRY_HBIN_SIGNATURE:
            offset += 4096
            continue
        hbin_relative_offset = read_u32(blob, offset + 4)
        hbin_size = read_u32(blob, offset + 8)
        if hbin_size < HIVE_BIN_HEADER_SIZE or hbin_size % 4096 != 0:
            offset += 4096
            continue
        descriptors.append(
            {
                "hbin_offset": offset,
                "hbin_relative_offset": hbin_relative_offset,
                "hbin_size": hbin_size,
                "hbin_end_offset": min(len(blob), offset + hbin_size),
            }
        )
        offset += hbin_size
    return descriptors


def parse_registry_cell_candidate(
    blob: bytes,
    cell_offset: int,
    signature_offset: int,
    cell_size: int,
    cell_size_raw: int,
    signature: bytes,
    *,
    scan_method: str,
    hbin_offset: int,
) -> dict[str, object] | None:
    if signature == b"nk":
        candidate = parse_registry_nk_cell(blob, cell_offset, signature_offset, cell_size, cell_size_raw)
    elif signature == b"vk":
        candidate = parse_registry_vk_cell(blob, cell_offset, signature_offset, cell_size, cell_size_raw)
    else:
        return None
    if candidate is None:
        return None
    candidate["cell_scan_method"] = scan_method
    candidate["hbin_offset"] = hbin_offset
    candidate["cell_relative_offset"] = registry_file_to_relative_offset(cell_offset)
    return candidate


def align_registry_cell_size(cell_size: int) -> int:
    return cell_size + ((8 - (cell_size % 8)) % 8)


def parse_registry_nk_cell(
    blob: bytes,
    cell_offset: int,
    signature_offset: int,
    cell_size: int,
    cell_size_raw: int,
) -> dict[str, object] | None:
    flags = read_u16(blob, signature_offset + 2)
    last_written_at = filetime_to_iso_ticks(read_u64(blob, signature_offset + 4))
    parent_cell_relative_offset = read_u32(blob, signature_offset + 0x10)
    stable_subkey_count = read_u32(blob, signature_offset + 0x14)
    volatile_subkey_count = read_u32(blob, signature_offset + 0x18)
    stable_subkey_list_offset = read_u32(blob, signature_offset + 0x1C)
    volatile_subkey_list_offset = read_u32(blob, signature_offset + 0x20)
    value_count = read_u32(blob, signature_offset + 0x24)
    value_list_offset = read_u32(blob, signature_offset + 0x28)
    name_length = read_u16(blob, signature_offset + 0x48)
    name_start = signature_offset + 0x4C
    name_end = min(name_start + name_length, cell_offset + cell_size)
    name, encoding = decode_registry_cell_name(blob[name_start:name_end], compressed=bool(flags & REGF_KEY_COMP_NAME))
    if not is_plausible_registry_cell_name(name) and not last_written_at:
        return None
    return {
        "cell_kind": "key-node",
        "cell_signature": "nk",
        "cell_offset": cell_offset,
        "cell_size": cell_size,
        "allocation_status": registry_cell_allocation_status(cell_size_raw),
        "flags": flags,
        "name": name,
        "name_encoding": encoding,
        "last_written_at": last_written_at,
        "parent_cell_offset": registry_relative_to_file_offset(parent_cell_relative_offset),
        "parent_cell_relative_offset": parent_cell_relative_offset,
        "subkey_count": stable_subkey_count + volatile_subkey_count,
        "stable_subkey_count": stable_subkey_count,
        "volatile_subkey_count": volatile_subkey_count,
        "stable_subkey_list_offset": registry_relative_to_file_offset(stable_subkey_list_offset),
        "volatile_subkey_list_offset": registry_relative_to_file_offset(volatile_subkey_list_offset),
        "value_count": value_count,
        "value_list_offset": registry_relative_to_file_offset(value_list_offset),
        "value_list_relative_offset": value_list_offset,
    }


def parse_registry_vk_cell(
    blob: bytes,
    cell_offset: int,
    signature_offset: int,
    cell_size: int,
    cell_size_raw: int,
    *,
    allow_default: bool = False,
) -> dict[str, object] | None:
    """Fields of a vk cell; ``allow_default`` also takes the unnamed default value of a predefined type."""
    name_length = read_u16(blob, signature_offset + 2)
    data_size = read_u32(blob, signature_offset + 4)
    data_offset = read_u32(blob, signature_offset + 8)
    value_type = read_u32(blob, signature_offset + 12)
    flags = read_u16(blob, signature_offset + 16)
    name_start = signature_offset + 20
    name_end = min(name_start + name_length, cell_offset + cell_size)
    name, encoding = decode_registry_cell_name(blob[name_start:name_end], compressed=bool(flags & 0x0001))
    default_value = allow_default and not name_length and 1 <= value_type <= REG_QWORD
    if not default_value and not is_plausible_registry_cell_name(name):
        return None
    value_data_inline = bool(data_size & 0x80000000)
    return {
        "cell_kind": "value",
        "cell_signature": "vk",
        "cell_offset": cell_offset,
        "cell_size": cell_size,
        "allocation_status": registry_cell_allocation_status(cell_size_raw),
        "flags": flags,
        "name": name,
        "name_encoding": encoding,
        "value_type": registry_value_type_name(value_type),
        "value_data_size": data_size & 0x7FFFFFFF,
        "value_data_offset": registry_relative_to_file_offset(data_offset) if not value_data_inline else data_offset,
        "value_data_relative_offset": data_offset,
        "value_data_inline": value_data_inline,
        "value_data_raw_size": data_size,
    }


def registry_relative_to_file_offset(relative_offset: int) -> int:
    if relative_offset in {0, 0xFFFFFFFF}:
        return 0
    return HIVE_BIN_BASE_OFFSET + relative_offset


def registry_file_to_relative_offset(file_offset: int) -> int:
    return file_offset - HIVE_BIN_BASE_OFFSET if file_offset >= HIVE_BIN_BASE_OFFSET else 0


def registry_hbin_offset_for_cell(cell_offset: int) -> int:
    if cell_offset < HIVE_BIN_BASE_OFFSET:
        return 0
    return HIVE_BIN_BASE_OFFSET + ((cell_offset - HIVE_BIN_BASE_OFFSET) // 4096) * 4096


def decode_registry_cell_name(raw_name: bytes, *, compressed: bool) -> tuple[str, str]:
    if not raw_name:
        return "", ""
    if compressed:
        return raw_name.decode("latin-1", errors="ignore").strip("\x00\r\n\t "), "latin-1"
    decoded = decode_utf16le_string(raw_name)
    if decoded:
        return decoded, "utf-16le"
    return raw_name.decode("latin-1", errors="ignore").strip("\x00\r\n\t "), "latin-1-fallback"


def is_plausible_registry_cell_name(name: str) -> bool:
    if not name or len(name) > 260:
        return False
    return bool(re.search(r"[A-Za-z0-9_.$%{}() \u0100-\U0010FFFF-]", name)) and not any(ord(char) < 32 for char in name)


def registry_cell_allocation_status(cell_size_raw: int) -> str:
    return "allocated" if cell_size_raw < 0 else "free-or-deleted-candidate"


def registry_value_type_name(value_type: int) -> str:
    value_types = {
        0: "REG_NONE",
        1: "REG_SZ",
        2: "REG_EXPAND_SZ",
        3: "REG_BINARY",
        4: "REG_DWORD",
        5: "REG_DWORD_BIG_ENDIAN",
        6: "REG_LINK",
        7: "REG_MULTI_SZ",
        8: "REG_RESOURCE_LIST",
        9: "REG_FULL_RESOURCE_DESCRIPTOR",
        10: "REG_RESOURCE_REQUIREMENTS_LIST",
        11: "REG_QWORD",
    }
    return value_types.get(value_type, f"REG_TYPE_{value_type}")
