"""Synthetic VSS catalog / store metadata files (libvshadow format documentation 0.0.17).

Byte layouts mirror ``rapidtriage.core.vss_store`` so a fixture is an independent
statement of the format, not a copy of the parser's own code paths.
"""

from __future__ import annotations

import datetime as dt
import uuid

from rapidtriage.core.filetime import datetime_to_filetime

VSS_GUID_TEXT = "3808876b-c176-4e48-b7ae-04046e6cc752"
VSS_GUID_BYTES = uuid.UUID(VSS_GUID_TEXT).bytes_le
BLOCK_BYTES = 0x4000
RECORD_BYTES = 128
CATALOG_FILE_NAME = f"{{{VSS_GUID_TEXT}}}"

STORE_A = "11111111-2222-3333-4444-555555555555"
STORE_B = "66666666-7777-8888-9999-aaaaaaaaaaaa"
CREATED_A = dt.datetime(2024, 3, 1, 9, 30, 15, tzinfo=dt.timezone.utc)
CREATED_B = dt.datetime(2024, 5, 20, 22, 5, 0, tzinfo=dt.timezone.utc)


def store_file_name(store_identifier: str) -> str:
    return f"{{{store_identifier}}}{{{VSS_GUID_TEXT}}}"


def guid_bytes(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def u32(value: int) -> bytes:
    return value.to_bytes(4, "little")


def u64(value: int) -> bytes:
    return value.to_bytes(8, "little")


def catalog_block_header(*, relative_offset: int, offset: int, next_offset: int) -> bytes:
    header = VSS_GUID_BYTES + u32(1) + u32(2) + u64(relative_offset) + u64(offset) + u64(next_offset)
    return header.ljust(RECORD_BYTES, b"\x00")


def catalog_entry_type_2(
    store_identifier: str, *, volume_size: int, created: dt.datetime | None, flags: int = 0x40, sequence: int = 1
) -> bytes:
    entry = bytearray(RECORD_BYTES)
    entry[0:8] = u64(2)
    entry[8:16] = u64(volume_size)
    entry[16:32] = guid_bytes(store_identifier)
    entry[32:40] = u64(sequence)
    entry[40:48] = u64(flags)
    entry[48:56] = u64(datetime_to_filetime(created) if created is not None else 0)
    return bytes(entry)


def catalog_entry_type_3(
    store_identifier: str,
    *,
    block_list_offset: int = 0x100000,
    header_offset: int = 0x200000,
    range_list_offset: int = 0x300000,
    bitmap_offset: int = 0x400000,
    file_reference: int = 0x1234,
    allocated_size: int = 320 * 1024 * 1024,
    previous_bitmap_offset: int = 0,
) -> bytes:
    entry = bytearray(RECORD_BYTES)
    entry[0:8] = u64(3)
    entry[8:16] = u64(block_list_offset)
    entry[16:32] = guid_bytes(store_identifier)
    entry[32:40] = u64(header_offset)
    entry[40:48] = u64(range_list_offset)
    entry[48:56] = u64(bitmap_offset)
    entry[56:64] = u64(file_reference)
    entry[64:72] = u64(allocated_size)
    entry[72:80] = u64(previous_bitmap_offset)
    return bytes(entry)


def catalog_entry_unused() -> bytes:
    entry = bytearray(RECORD_BYTES)
    entry[0:8] = u64(1)
    return bytes(entry)


def catalog_block(entries: list[bytes], *, index: int = 0, next_offset: int = 0) -> bytes:
    block = bytearray(BLOCK_BYTES)
    block[0:RECORD_BYTES] = catalog_block_header(
        relative_offset=index * BLOCK_BYTES, offset=index * BLOCK_BYTES, next_offset=next_offset
    )
    offset = RECORD_BYTES
    for entry in entries:
        block[offset : offset + RECORD_BYTES] = entry
        offset += RECORD_BYTES
    return bytes(block)


def catalog_file(
    stores: list[tuple[str, dt.datetime | None]], *, volume_size: int = 64 * 1024 * 1024 * 1024, with_type_3: bool = True
) -> bytes:
    """One catalog block listing ``stores``; type 0x02 entries first, then type 0x03."""
    entries = [catalog_entry_type_2(store, volume_size=volume_size, created=created) for store, created in stores]
    if with_type_3:
        entries.extend(catalog_entry_type_3(store) for store, _ in stores)
    entries.append(catalog_entry_unused())
    return catalog_block(entries)


def catalog_file_blocks(blocks: list[list[bytes]]) -> bytes:
    """Several catalog blocks back to back (the catalog metadata file layout)."""
    out = bytearray()
    for index, entries in enumerate(blocks):
        next_offset = (index + 1) * BLOCK_BYTES if index + 1 < len(blocks) else 0
        out += catalog_block(entries, index=index, next_offset=next_offset)
    return bytes(out)


def store_block_header(record_type: int, *, information_size: int = 0) -> bytes:
    header = VSS_GUID_BYTES + u32(1) + u32(record_type) + u64(0) + u64(0) + u64(0) + u64(information_size)
    return header.ljust(RECORD_BYTES, b"\x00")


def store_information(
    *,
    copy_identifier: str,
    copy_set_identifier: str,
    snapshot_context: int = 0x0000001D,
    attribute_flags: int = 0x00420005,
    operating_machine: str = "DESKTOP-증거",
    service_machine: str = "DESKTOP-증거",
) -> bytes:
    body = bytearray(64)
    body[0:16] = guid_bytes("00000000-0000-0000-0000-000000000000")
    body[16:32] = guid_bytes(copy_identifier)
    body[32:48] = guid_bytes(copy_set_identifier)
    body[48:52] = u32(snapshot_context)
    body[52:56] = u32(0)
    body[56:60] = u32(attribute_flags)
    body[60:64] = u32(0)
    for text in (operating_machine, service_machine):
        encoded = text.encode("utf-16-le")
        body += len(encoded).to_bytes(2, "little") + encoded
    return bytes(body)


def store_file(
    *,
    copy_identifier: str,
    copy_set_identifier: str,
    header_block_index: int = 0,
    blocks: int = 2,
    **information: object,
) -> bytes:
    """A store metadata file whose block ``header_block_index`` is a type 0x04 store header."""
    out = bytearray(BLOCK_BYTES * max(blocks, header_block_index + 1))
    for index in range(len(out) // BLOCK_BYTES):
        start = index * BLOCK_BYTES
        if index == header_block_index:
            payload = store_information(
                copy_identifier=copy_identifier, copy_set_identifier=copy_set_identifier, **information
            )  # type: ignore[arg-type]
            out[start : start + RECORD_BYTES] = store_block_header(4, information_size=len(payload))
            out[start + RECORD_BYTES : start + RECORD_BYTES + len(payload)] = payload
        else:
            out[start : start + RECORD_BYTES] = store_block_header(3)
    return bytes(out)


def vss_volume_header(
    *,
    catalog_offset: int = 0x20000,
    maximum_size: int = 10 * 1024 * 1024 * 1024,
    volume_identifier: str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    storage_volume_identifier: str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    version: int = 1,
) -> bytes:
    header = bytearray(RECORD_BYTES)
    header[0:16] = VSS_GUID_BYTES
    header[16:20] = u32(version)
    header[20:24] = u32(1)
    header[24:32] = u64(0x1E00)
    header[32:40] = u64(0x1E00)
    header[48:56] = u64(catalog_offset)
    header[56:64] = u64(maximum_size)
    header[64:80] = guid_bytes(volume_identifier)
    header[80:96] = guid_bytes(storage_volume_identifier)
    return bytes(header)


def boot_file_with_vss_header(**header: object) -> bytes:
    """An 8 KiB ``$Boot`` carrying the VSS volume header at offset 0x1E00."""
    out = bytearray(8192)
    out[3:11] = b"NTFS    "
    block = vss_volume_header(**header)  # type: ignore[arg-type]
    out[0x1E00 : 0x1E00 + len(block)] = block
    return bytes(out)
