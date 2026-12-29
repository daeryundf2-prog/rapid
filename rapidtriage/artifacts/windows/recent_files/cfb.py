"""OLE compound file (MS-CFB) stream reader for automatic Jump Lists."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence

from .constants import MAX_DESTLIST_STREAM_BYTES, MAX_OLE_STREAM_BYTES
from .values import decode_text, read_u16, read_u32, read_u64, sha256_bytes

CFB_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
CFB_FREESECT = 0xFFFFFFFF
CFB_ENDOFCHAIN = 0xFFFFFFFE


def parse_ole_compound_streams(data: bytes) -> list[dict[str, object]]:
    if len(data) < 512 or not data.startswith(CFB_SIGNATURE):
        return []
    sector_size = 1 << read_u16(data, 0x1E)
    mini_sector_size = 1 << read_u16(data, 0x20)
    if sector_size not in (512, 4096) or mini_sector_size != 64:
        return []
    directory_start = read_u32(data, 0x30)
    mini_cutoff_size = read_u32(data, 0x38) or 4096
    mini_fat_start = read_u32(data, 0x3C)
    difat_entries = [
        read_u32(data, 0x4C + index * 4)
        for index in range(109)
        if read_u32(data, 0x4C + index * 4) not in (CFB_FREESECT, CFB_ENDOFCHAIN)
    ]
    # Extended DIFAT chain (files with more than 109 FAT sectors).
    difat_sector = read_u32(data, 0x44)
    visited_difat: set[int] = set()
    while difat_sector not in (CFB_FREESECT, CFB_ENDOFCHAIN) and difat_sector not in visited_difat:
        visited_difat.add(difat_sector)
        sector = cfb_sector(data, sector_size, difat_sector)
        if not sector:
            break
        for offset in range(0, sector_size - 4, 4):
            value = read_u32(sector, offset)
            if value not in (CFB_FREESECT, CFB_ENDOFCHAIN):
                difat_entries.append(value)
        difat_sector = read_u32(sector, sector_size - 4)
    fat = build_cfb_fat(data, sector_size, difat_entries)
    if not fat:
        return []
    directory_data = read_cfb_chain(data, fat, directory_start, sector_size, MAX_OLE_STREAM_BYTES)
    entries = parse_cfb_directory_entries(directory_data)
    if not entries:
        return []
    root = next((entry for entry in entries if entry["type"] == 5), entries[0])
    mini_fat_data = read_cfb_chain(data, fat, mini_fat_start, sector_size, MAX_OLE_STREAM_BYTES)
    mini_fat = [read_u32(mini_fat_data, offset) for offset in range(0, len(mini_fat_data), 4)]
    # WHY: Without a declared mini stream (specification: MS-CFB 2.2, 2.6.2) a short stream can only be in regular sectors.
    has_mini_stream = read_u32(data, 0x40) != 0 or any(
        start not in (CFB_FREESECT, CFB_ENDOFCHAIN) for start in (mini_fat_start, int(root["start_sector"]))
    )
    # WHY: Record format: the size of the root entry ends the mini stream; what follows in its last sector belongs to no stream.
    mini_stream = read_cfb_chain(data, fat, int(root["start_sector"]), sector_size, _stream_size(root, sector_size))

    streams: list[dict[str, object]] = []
    for entry_index, path_parts in walk_cfb_directory(entries, int(root.get("child_id", CFB_ENDOFCHAIN)), ()):
        entry = entries[entry_index]
        if entry["type"] != 2:
            continue
        size = _stream_size(entry, sector_size)
        # WHY: Format rule of MS-CFB 2.6.3: below the cutoff the start sector counts mini sectors; the regular sector
        # of that number belongs to another stream.
        in_mini_stream = has_mini_stream and size < mini_cutoff_size
        if in_mini_stream:
            stream_data = read_cfb_mini_chain(mini_stream, mini_fat, int(entry["start_sector"]), mini_sector_size, size)
        else:
            stream_cap = MAX_DESTLIST_STREAM_BYTES if str(entry["name"]).lower() == "destlist" else MAX_OLE_STREAM_BYTES
            stream_data = read_cfb_chain(data, fat, int(entry["start_sector"]), sector_size, min(size, stream_cap))[:size]
        if in_mini_stream or len(stream_data) == size:
            digest_hex, hashed_bytes = sha256_bytes(stream_data), len(stream_data)
        else:
            # Parsing keeps at most MAX_OLE_STREAM_BYTES; the stream hash covers
            # every byte of the sector chain, not the parsed prefix.
            digest_hex, hashed_bytes = hash_cfb_chain(data, fat, int(entry["start_sector"]), sector_size, size)
        complete = hashed_bytes == size
        streams.append(
            {
                "index": entry_index,
                "name": str(entry["name"]),
                "path": "/".join(path_parts),
                "size": size,
                "start_sector": int(entry["start_sector"]),
                "data": stream_data,
                "parsed_bytes": len(stream_data),
                "hashed_bytes": hashed_bytes,
                # A short/broken chain leaves the full-stream hash unconfirmed;
                # the readable bytes keep their own, explicitly scoped hash.
                "sha256": digest_hex if complete else "",
                "sha256_scope": "full-stream" if complete else "readable-prefix-only",
                **({} if complete else {"readable_prefix_sha256": digest_hex}),
            }
        )
    return streams


def _stream_size(entry: Mapping[str, object], sector_size: int) -> int:
    size = int(entry["size"])  # type: ignore[call-overload]
    # WHY: Format rule of MS-CFB 2.6.1: older version 3 writers left the high 32 bits of the size uninitialized.
    return size & 0xFFFFFFFF if sector_size == 512 else size


def hash_cfb_chain(data: bytes, fat: Sequence[int], start_sector: int, sector_size: int, size: int) -> tuple[str, int]:
    """SHA-256 of a regular-sector stream's first ``size`` bytes and the byte count actually hashed."""
    digest = hashlib.sha256()
    hashed = 0
    seen: set[int] = set()
    sector_id = start_sector
    while (
        hashed < size
        and sector_id not in (CFB_FREESECT, CFB_ENDOFCHAIN)
        and sector_id < len(fat)
        and sector_id not in seen
    ):
        seen.add(sector_id)
        chunk = cfb_sector(data, sector_size, sector_id)
        if not chunk:
            break
        chunk = chunk[: size - hashed]
        digest.update(chunk)
        hashed += len(chunk)
        sector_id = fat[sector_id]
    return digest.hexdigest(), hashed


def build_cfb_fat(data: bytes, sector_size: int, fat_sector_ids: Sequence[int]) -> list[int]:
    fat: list[int] = []
    for sector_id in fat_sector_ids:
        sector = cfb_sector(data, sector_size, sector_id)
        if not sector:
            continue
        fat.extend(read_u32(sector, offset) for offset in range(0, len(sector), 4))
    return fat


def read_cfb_chain(data: bytes, fat: Sequence[int], start_sector: int, sector_size: int, limit: int) -> bytes:
    if start_sector in (CFB_FREESECT, CFB_ENDOFCHAIN) or start_sector >= len(fat):
        return b""
    chunks: list[bytes] = []
    seen: set[int] = set()
    sector_id = start_sector
    remaining = limit
    while sector_id not in (CFB_FREESECT, CFB_ENDOFCHAIN) and sector_id < len(fat) and sector_id not in seen and remaining > 0:
        seen.add(sector_id)
        chunk = cfb_sector(data, sector_size, sector_id)
        if not chunk:
            break
        chunks.append(chunk[:remaining])
        remaining -= len(chunk)
        sector_id = fat[sector_id]
    return b"".join(chunks)


def read_cfb_mini_chain(
    mini_stream: bytes,
    mini_fat: Sequence[int],
    start_sector: int,
    mini_sector_size: int,
    size: int,
) -> bytes:
    if start_sector in (CFB_FREESECT, CFB_ENDOFCHAIN) or start_sector >= len(mini_fat):
        return b""
    chunks: list[bytes] = []
    collected = 0
    seen: set[int] = set()
    sector_id = start_sector
    while sector_id not in (CFB_FREESECT, CFB_ENDOFCHAIN) and sector_id < len(mini_fat) and sector_id not in seen:
        seen.add(sector_id)
        start = sector_id * mini_sector_size
        chunk = mini_stream[start : start + mini_sector_size]
        chunks.append(chunk)
        collected += len(chunk)
        sector_id = mini_fat[sector_id]
        if collected >= size or len(chunk) < mini_sector_size:
            break
    return b"".join(chunks)[:size]


def is_empty_compound_file(data: bytes) -> bool:
    """Whether a whole compound file holds nothing: its directory has the root and no other entry.

    WHY: evidence: Windows makes the jump list of a program so and can leave it so (1,536 bytes, two of 22 on Windows 10)."""
    if len(data) < 512 or not data.startswith(CFB_SIGNATURE) or read_u16(data, 0x1E) not in (9, 12):
        return False
    directory = cfb_sector(data, 1 << read_u16(data, 0x1E), read_u32(data, 0x30))
    return [entry["type"] for entry in parse_cfb_directory_entries(directory) if entry["type"]] == [5] and not any(directory[128 + 66 :: 128])


def parse_cfb_directory_entries(directory_data: bytes) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    for offset in range(0, len(directory_data), 128):
        entry = directory_data[offset : offset + 128]
        if len(entry) < 128:
            break
        name_len = read_u16(entry, 64)
        object_type = entry[66]
        if object_type not in (1, 2, 5) or name_len < 2:
            # Keep unused slots so list indices stay equal to directory
            # entry IDs (sibling/child links are IDs, not list positions).
            entries.append(
                {"name": "", "type": 0, "left_id": CFB_FREESECT, "right_id": CFB_FREESECT,
                 "child_id": CFB_FREESECT, "start_sector": CFB_ENDOFCHAIN, "size": 0}
            )
            continue
        raw_name = entry[: min(64, name_len - 2)]
        entries.append(
            {
                "name": decode_text(raw_name, "utf-16le"),
                "type": object_type,
                "left_id": read_u32(entry, 68),
                "right_id": read_u32(entry, 72),
                "child_id": read_u32(entry, 76),
                "start_sector": read_u32(entry, 116),
                "size": read_u64(entry, 120),
            }
        )
    return entries


def walk_cfb_directory(
    entries: Sequence[dict[str, object]],
    entry_id: int,
    parent_path: tuple[str, ...],
    seen: set[int] | None = None,
) -> Iterable[tuple[int, tuple[str, ...]]]:
    if seen is None:
        seen = set()
    if entry_id in (CFB_FREESECT, CFB_ENDOFCHAIN) or entry_id >= len(entries) or entry_id in seen:
        return
    seen.add(entry_id)
    entry = entries[entry_id]
    yield from walk_cfb_directory(entries, int(entry["left_id"]), parent_path, seen)
    name = str(entry["name"])
    current_path = (*parent_path, name)
    yield entry_id, current_path
    if entry["type"] == 1:
        yield from walk_cfb_directory(entries, int(entry["child_id"]), current_path, seen)
    yield from walk_cfb_directory(entries, int(entry["right_id"]), parent_path, seen)


def cfb_sector(data: bytes, sector_size: int, sector_id: int) -> bytes:
    # MS-CFB 2.2: the header occupies sector -1, so sector N starts at (N + 1) * sector size
    # (offset 512 for 512-byte v3 sectors, 4096 for 4096-byte v4 sectors).
    start = (sector_id + 1) * sector_size
    if sector_id < 0 or start >= len(data):
        return b""
    # A short final sector is returned as-is: Jump Lists are commonly written
    # (and acquired) without padding the last sector to the sector size.
    return data[start : start + sector_size]
