"""B-tree page, cell, record and freeblock decoding."""

from __future__ import annotations

import codecs
import hashlib
import struct

from .constants import (
    SQLITE_BTREE_PAGE_TYPES,
    SQLITE_MAX_CELL_PREVIEW,
    SQLITE_MAX_FREEBLOCK_CANDIDATES,
    SQLITE_MAX_FREEBLOCK_PREVIEW,
    SQLITE_MAX_RECORD_VALUE_PREVIEW_BYTES,
    SqliteVarint,
)


def sqlite_local_payload_size(payload_length: int, usable_size: int) -> int:
    """Payload bytes a table-leaf cell keeps on its own page (file format 1.6); the rest is on overflow pages."""
    # WHY: the format forbids a usable size below 480 bytes; its formula has no meaning for such a damaged header.
    if usable_size < 480 or payload_length <= usable_size - 35:
        return payload_length
    minimum = (usable_size - 12) * 32 // 255 - 23
    local = minimum + (payload_length - minimum) % (usable_size - 4)
    return local if local <= usable_size - 35 else minimum


def sqlite_page_profile(
    *, page_number: int, page: bytes, page_size: int, reserved_bytes: int = 0, text_encoding: str = "utf-8"
) -> dict[str, object]:
    header_offset = 100 if page_number == 1 else 0
    if len(page) <= header_offset:
        return {
            "profile_version": "sqlite-page-profile-v1",
            "page_number": page_number,
            "page_size": page_size,
            "header_offset": header_offset,
            "status": "short-page",
        }
    page_type = page[header_offset]
    cell_count = None
    first_freeblock_offset = None
    cell_content_area_offset = None
    fragmented_free_bytes = None
    if len(page) >= header_offset + 8:
        first_freeblock_offset = int.from_bytes(page[header_offset + 1 : header_offset + 3], "big")
        cell_count = int.from_bytes(page[header_offset + 3 : header_offset + 5], "big")
        cell_content_area_offset = int.from_bytes(page[header_offset + 5 : header_offset + 7], "big")
        fragmented_free_bytes = page[header_offset + 7]
    freeblock_profile = sqlite_freeblock_profile(
        page=page,
        page_size=page_size,
        first_freeblock_offset=first_freeblock_offset or 0,
        header_offset=header_offset,
    )
    page_anomalies = []
    if isinstance(fragmented_free_bytes, int) and fragmented_free_bytes > 60:
        page_anomalies.append("fragmented-free-bytes-exceeds-sqlite-limit")
    cell_profile = sqlite_leaf_table_cell_profile(
        page=page,
        usable_size=page_size - reserved_bytes,
        header_offset=header_offset,
        cell_count=cell_count or 0,
        text_encoding=text_encoding,
    ) if page_type == 0x0D else None
    deleted_record_candidate_profile = sqlite_deleted_record_candidate_profile(
        page=page,
        page_size=page_size,
        freeblock_profile=freeblock_profile,
        header_offset=header_offset,
        cell_count=cell_count or 0,
        reserved_bytes=reserved_bytes,
        text_encoding=text_encoding,
    ) if page_type == 0x0D else None
    return {
        "profile_version": "sqlite-page-profile-v1",
        "page_number": page_number,
        "page_size": page_size,
        "header_offset": header_offset,
        "status": "classified" if page_type in SQLITE_BTREE_PAGE_TYPES else "unknown-page-type",
        "page_type_byte": f"0x{page_type:02x}",
        "page_type": SQLITE_BTREE_PAGE_TYPES.get(page_type, "unknown"),
        "cell_count": cell_count,
        "first_freeblock_offset": first_freeblock_offset,
        "cell_content_area_offset": cell_content_area_offset,
        "fragmented_free_bytes": fragmented_free_bytes,
        "freeblock_profile": freeblock_profile,
        "cell_profile": cell_profile,
        "deleted_record_candidate_profile": deleted_record_candidate_profile,
        "anomalies": page_anomalies,
    }


def sqlite_deleted_record_candidate_profile(
    *,
    page: bytes,
    page_size: int,
    freeblock_profile: dict[str, object],
    header_offset: int,
    cell_count: int,
    reserved_bytes: int = 0,
    text_encoding: str = "utf-8",
) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-deleted-record-candidate-profile-v1",
        "candidate_count": 0,
        "candidates": [],
        "anomalies": [],
        "method": "Scan leaf-table freeblock bodies for complete SQLite table-leaf cell payloads; results are candidates, not report-defensible recovered rows.",
    }
    blocks = freeblock_profile.get("blocks") if isinstance(freeblock_profile, dict) else None
    if not isinstance(blocks, list):
        return profile
    pointer_array_start = header_offset + 8
    pointer_array_end = pointer_array_start + (cell_count * 2)
    candidates = []
    anomalies = []
    for block in blocks:
        if not isinstance(block, dict) or block.get("anomalies"):
            continue
        block_offset = int(block.get("offset") or 0)
        block_size = int(block.get("size_bytes") or 0)
        if block_size <= 4:
            continue
        body_offset = block_offset + 4
        body_end = min(block_offset + block_size, page_size, len(page))
        cursor = body_offset
        while cursor < body_end and len(candidates) < SQLITE_MAX_FREEBLOCK_CANDIDATES:
            if pointer_array_start <= cursor < pointer_array_end:
                cursor = pointer_array_end
                continue
            candidate = sqlite_deleted_record_candidate_at(page=page, usable_size=page_size - reserved_bytes, cell_offset=cursor, block_offset=block_offset, block_end=body_end, candidate_index=len(candidates), text_encoding=text_encoding)
            if candidate is None:
                cursor += 1
                continue
            candidates.append(candidate)
            cursor = int(candidate["cell_end_offset"])
        if len(candidates) >= SQLITE_MAX_FREEBLOCK_CANDIDATES:
            anomalies.append("deleted-record-candidate-preview-limit-reached")
            break
    return {**profile, "candidate_count": len(candidates), "candidates": candidates, "anomalies": anomalies}


def sqlite_deleted_record_candidate_at(
    *,
    page: bytes,
    usable_size: int,
    cell_offset: int,
    block_offset: int,
    block_end: int,
    candidate_index: int,
    text_encoding: str = "utf-8",
) -> dict[str, object] | None:
    page_limit = min(usable_size, len(page), block_end)
    try:
        payload_length = read_sqlite_varint(page, cell_offset, page_limit)
        rowid = read_sqlite_varint(page, payload_length.next_offset, page_limit)
    except ValueError:
        return None
    payload_offset = rowid.next_offset
    payload_end = payload_offset + payload_length.value
    if payload_length.value <= 0 or payload_end > page_limit:
        return None
    # WHY: in the SQLite format a payload with overflow pages has a page number inside its local bytes, so it is not a complete record here.
    if sqlite_local_payload_size(payload_length.value, usable_size) != payload_length.value:
        return None
    payload = page[payload_offset:payload_end]
    record_profile = sqlite_record_preview(payload, text_encoding)
    # WHY: in the SQLite format a record is exactly its header and values; a longer payload would hide the rows behind it.
    if record_profile.get("status") != "parsed" or record_profile.get("consumed_payload_bytes") != payload_length.value:
        return None
    serial_types = record_profile.get("serial_types")
    if not isinstance(serial_types, list) or not serial_types:
        return None
    if any(isinstance(entry, dict) and entry.get("type") == "reserved" for entry in serial_types):
        return None
    return {
        "candidate_index": candidate_index,
        "status": "candidate",
        "source": "leaf-table-freeblock-body",
        "freeblock_offset": block_offset,
        "cell_offset": cell_offset,
        "cell_end_offset": payload_end,
        "payload_length": payload_length.value,
        "rowid": sqlite_signed_rowid(rowid.value),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "record_profile": record_profile,
        "anomalies": [],
    }


def sqlite_leaf_table_cell_profile(
    *,
    page: bytes,
    usable_size: int,
    header_offset: int,
    cell_count: int,
    max_cells: int = SQLITE_MAX_CELL_PREVIEW,
    text_encoding: str = "utf-8",
) -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-leaf-table-cell-profile-v1",
        "cell_count": cell_count,
        "preview_cell_count": 0,
        "cells": [],
        "anomalies": [],
    }
    if cell_count <= 0:
        return profile
    pointer_array_offset = header_offset + 8
    pointer_array_end = pointer_array_offset + (cell_count * 2)
    if pointer_array_end > min(usable_size, len(page)):
        return {**profile, "anomalies": ["cell-pointer-array-out-of-range"]}
    cells = []
    anomalies = []
    for cell_index in range(min(cell_count, max_cells)):
        pointer_offset = pointer_array_offset + cell_index * 2
        cell_offset = int.from_bytes(page[pointer_offset : pointer_offset + 2], "big")
        cell = sqlite_leaf_table_cell_preview(
            page=page, usable_size=usable_size, cell_index=cell_index, cell_offset=cell_offset, text_encoding=text_encoding
        )
        cells.append(cell)
    if cell_count > max_cells:
        anomalies.append("cell-preview-limit-reached")
    return {**profile, "preview_cell_count": len(cells), "cells": cells, "anomalies": anomalies}


def sqlite_leaf_table_cell_preview(
    *, page: bytes, usable_size: int, cell_index: int, cell_offset: int, text_encoding: str = "utf-8"
) -> dict[str, object]:
    cell: dict[str, object] = {
        "cell_index": cell_index,
        "cell_offset": cell_offset,
        "status": "unavailable",
        "anomalies": [],
    }
    page_limit = min(usable_size, len(page))
    if cell_offset <= 0 or cell_offset >= page_limit:
        return {**cell, "status": "invalid-cell-offset", "anomalies": ["cell-offset-out-of-range"]}
    try:
        payload_length = read_sqlite_varint(page, cell_offset, page_limit)
        rowid = read_sqlite_varint(page, payload_length.next_offset, page_limit)
    except ValueError as exc:
        return {**cell, "status": "invalid-varint", "anomalies": [str(exc)]}
    payload_offset = rowid.next_offset
    local_size = sqlite_local_payload_size(payload_length.value, usable_size)
    payload_end = payload_offset + local_size
    has_overflow = local_size < payload_length.value
    anomalies = []
    overflow_page = None
    if payload_end + (4 if has_overflow else 0) > page_limit:
        anomalies.append("payload-truncated-at-page-boundary")
    elif has_overflow:
        anomalies.append("payload-continues-on-overflow-pages")
        overflow_page = int.from_bytes(page[payload_end : payload_end + 4], "big")
    payload = page[payload_offset : min(payload_end, page_limit)]
    record_profile = sqlite_record_preview(payload, text_encoding)
    return {
        **cell,
        "status": "parsed" if record_profile.get("status") == "parsed" else "parsed-with-record-anomalies",
        "payload_length": payload_length.value,
        "payload_varint_size": payload_length.size_bytes,
        "rowid": sqlite_signed_rowid(rowid.value),
        "rowid_varint_size": rowid.size_bytes,
        "payload_offset": payload_offset,
        "local_payload_bytes": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "overflow_page": overflow_page,
        "record_profile": record_profile,
        "anomalies": anomalies,
    }


def read_sqlite_varint(data: bytes, offset: int, limit: int | None = None) -> SqliteVarint:
    if limit is None:
        limit = len(data)
    if offset < 0 or offset >= limit:
        raise ValueError("varint-offset-out-of-range")
    value = 0
    for index in range(9):
        current_offset = offset + index
        if current_offset >= limit:
            raise ValueError("varint-truncated")
        byte = data[current_offset]
        if index == 8:
            value = (value << 8) | byte
            return SqliteVarint(value=value, next_offset=current_offset + 1, size_bytes=9)
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return SqliteVarint(value=value, next_offset=current_offset + 1, size_bytes=index + 1)
    raise ValueError("varint-too-long")


def sqlite_signed_rowid(value: int) -> int:
    """A rowid is a 64-bit twos-complement integer (file format 1.6)."""
    return value - (1 << 64) if value >= 1 << 63 else value


def sqlite_record_preview(payload: bytes, text_encoding: str = "utf-8") -> dict[str, object]:
    profile: dict[str, object] = {
        "profile_version": "sqlite-record-preview-v1",
        "status": "unavailable",
        "serial_types": [],
        "values_preview": [],
        "anomalies": [],
    }
    if not payload:
        return {**profile, "status": "empty-payload", "anomalies": ["empty-payload"]}
    try:
        header_size = read_sqlite_varint(payload, 0)
    except ValueError as exc:
        return {**profile, "status": "invalid-header-varint", "anomalies": [str(exc)]}
    if header_size.value > len(payload):
        return {**profile, "status": "truncated-record-header", "header_size": header_size.value, "anomalies": ["record-header-exceeds-payload"]}
    serial_types = []
    offset = header_size.next_offset
    while offset < header_size.value:
        try:
            serial_type = read_sqlite_varint(payload, offset, header_size.value)
        except ValueError as exc:
            return {**profile, "status": "invalid-serial-type-varint", "header_size": header_size.value, "serial_types": serial_types, "anomalies": [str(exc)]}
        serial_types.append(sqlite_serial_type_profile(serial_type.value))
        offset = serial_type.next_offset
    values = []
    body_offset = header_size.value
    anomalies = []
    for serial_type in serial_types:
        value_size = serial_type.get("size_bytes")
        if value_size is None:
            anomalies.append("reserved-or-unsupported-serial-type")
            values.append({"status": "unsupported", "serial_type": serial_type["serial_type"]})
            continue
        value_end = body_offset + int(value_size)
        if value_end > len(payload):
            anomalies.append("record-value-truncated")
            values.append({"status": "truncated", "serial_type": serial_type["serial_type"], "available_bytes": max(0, len(payload) - body_offset)})
            break
        values.append(sqlite_record_value_preview(payload[body_offset:value_end], serial_type, text_encoding))
        body_offset = value_end
    return {
        **profile,
        "status": "parsed" if not anomalies else "parsed-with-anomalies",
        "header_size": header_size.value,
        "header_varint_size": header_size.size_bytes,
        "serial_types": serial_types,
        "values_preview": values,
        "consumed_payload_bytes": body_offset,
        "anomalies": anomalies,
    }


def sqlite_serial_type_profile(serial_type: int) -> dict[str, object]:
    if serial_type == 0:
        return {"serial_type": serial_type, "type": "null", "size_bytes": 0}
    if serial_type == 1:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 1}
    if serial_type == 2:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 2}
    if serial_type == 3:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 3}
    if serial_type == 4:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 4}
    if serial_type == 5:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 6}
    if serial_type == 6:
        return {"serial_type": serial_type, "type": "integer", "size_bytes": 8}
    if serial_type == 7:
        return {"serial_type": serial_type, "type": "float", "size_bytes": 8}
    if serial_type == 8:
        return {"serial_type": serial_type, "type": "integer-constant", "size_bytes": 0, "constant": 0}
    if serial_type == 9:
        return {"serial_type": serial_type, "type": "integer-constant", "size_bytes": 0, "constant": 1}
    if serial_type in {10, 11}:
        return {"serial_type": serial_type, "type": "reserved", "size_bytes": None}
    if serial_type >= 12 and serial_type % 2 == 0:
        return {"serial_type": serial_type, "type": "blob", "size_bytes": (serial_type - 12) // 2}
    return {"serial_type": serial_type, "type": "text", "size_bytes": (serial_type - 13) // 2}


def sqlite_record_value_preview(value: bytes, serial_type: dict[str, object], text_encoding: str = "utf-8") -> dict[str, object]:
    value_type = serial_type.get("type")
    if value_type == "null":
        return {"status": "parsed", "type": value_type, "value": None}
    if value_type == "integer-constant":
        return {"status": "parsed", "type": "integer", "value": serial_type.get("constant")}
    if value_type == "integer":
        return {"status": "parsed", "type": value_type, "value": int.from_bytes(value, "big", signed=True)}
    if value_type == "float" and len(value) == 8:
        return {"status": "parsed", "type": value_type, "value": struct.unpack(">d", value)[0]}
    if value_type == "text":
        preview_bytes = value[:SQLITE_MAX_RECORD_VALUE_PREVIEW_BYTES]
        return {
            "status": "parsed",
            "type": value_type,
            # WHY: the preview limit counts bytes; a character it cuts in two is left out, not shown as U+FFFD.
            "text_preview": codecs.getincrementaldecoder(text_encoding)("replace").decode(preview_bytes, len(value) == len(preview_bytes)),
            "size_bytes": len(value),
            "truncated": len(value) > len(preview_bytes),
            "sha256": hashlib.sha256(value).hexdigest(),
        }
    if value_type == "blob":
        preview_bytes = value[:SQLITE_MAX_RECORD_VALUE_PREVIEW_BYTES]
        return {
            "status": "parsed",
            "type": value_type,
            "size_bytes": len(value),
            "preview_hex": preview_bytes.hex(),
            "truncated": len(value) > len(preview_bytes),
            "sha256": hashlib.sha256(value).hexdigest(),
        }
    return {"status": "unsupported", "type": value_type}


def sqlite_freeblock_profile(
    *,
    page: bytes,
    page_size: int,
    first_freeblock_offset: int,
    header_offset: int,
    max_freeblocks: int = SQLITE_MAX_FREEBLOCK_PREVIEW,
) -> dict[str, object]:
    blocks = []
    anomalies = []
    seen_offsets = set()
    current_offset = first_freeblock_offset
    previous_offset = 0
    while current_offset:
        if len(blocks) >= max_freeblocks:
            anomalies.append("freeblock-preview-limit-reached")
            break
        if current_offset in seen_offsets:
            anomalies.append("freeblock-loop-detected")
            break
        if current_offset < header_offset + 8 or current_offset + 4 > min(page_size, len(page)):
            anomalies.append("freeblock-offset-out-of-range")
            break
        seen_offsets.add(current_offset)
        if current_offset <= previous_offset:
            anomalies.append("freeblock-offset-not-increasing")
            break
        next_offset = int.from_bytes(page[current_offset : current_offset + 2], "big")
        block_size = int.from_bytes(page[current_offset + 2 : current_offset + 4], "big")
        block_end = current_offset + block_size
        block_anomalies = []
        if block_size < 4:
            block_anomalies.append("freeblock-size-too-small")
            anomalies.append("freeblock-size-too-small")
        if block_end > min(page_size, len(page)):
            block_anomalies.append("freeblock-extends-past-page")
            anomalies.append("freeblock-extends-past-page")
        blocks.append(
            {
                "offset": current_offset,
                "next_offset": next_offset,
                "size_bytes": block_size,
                "content_sha256": hashlib.sha256(page[current_offset:block_end]).hexdigest() if block_size >= 4 and block_end <= len(page) else None,
                "anomalies": block_anomalies,
            }
        )
        if block_anomalies:
            break
        previous_offset = current_offset
        current_offset = next_offset
    return {
        "profile_version": "sqlite-freeblock-profile-v1",
        "first_freeblock_offset": first_freeblock_offset,
        "freeblock_count": len(blocks),
        "total_freeblock_bytes": sum(int(block["size_bytes"]) for block in blocks if isinstance(block.get("size_bytes"), int)),
        "blocks": blocks,
        "anomalies": anomalies,
    }
