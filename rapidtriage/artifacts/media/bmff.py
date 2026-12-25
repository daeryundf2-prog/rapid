"""ISO base media boxes: HEIF brands and the MP4 movie header."""

from __future__ import annotations

import contextlib
import datetime as dt
import mmap
import os
import struct
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from .constants import (
    AVIF_BRANDS,
    HEIC_BRANDS,
    HEIF_GENERIC_BRANDS,
    MP4_BOX_INVENTORY_LIMIT,
    MP4_EPOCH,
    MP4_MOOV_MAX_BYTES,
    MP4_TOP_LEVEL_BOX_LIMIT,
)

UNIX_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def fourcc_text(raw: bytes) -> str:
    return raw.decode("latin-1")


def parse_ftyp_box(blob: bytes) -> dict[str, object] | None:
    """Parse an ``ftyp`` box at offset 0 honoring its declared size."""
    if len(blob) < 16 or blob[4:8] != b"ftyp":
        return None
    size = int.from_bytes(blob[0:4], "big")
    header = 8
    if size == 1:
        size = int.from_bytes(blob[8:16], "big")
        header = 16
    elif size == 0:
        size = len(blob)
    if size < header + 8:
        return {"status": "truncated-or-invalid", "box_size": size, "major_brand": "", "minor_version": None, "compatible_brands": []}
    end = min(size, len(blob))
    major = fourcc_text(blob[header : header + 4])
    minor = int.from_bytes(blob[header + 4 : header + 8], "big")
    compatible = [fourcc_text(blob[offset : offset + 4]) for offset in range(header + 8, end - 3, 4)]
    return {
        "status": "parsed" if size <= len(blob) else "truncated-in-scan-window",
        "box_size": size,
        "major_brand": major,
        "minor_version": minor,
        "compatible_brands": compatible,
    }


def heif_brand_format(ftyp: Mapping[str, object] | None) -> str:
    if not ftyp:
        return ""
    major = str(ftyp.get("major_brand") or "")
    compatible = [str(item) for item in ftyp.get("compatible_brands") or []]
    if major in AVIF_BRANDS:
        return "avif"
    if major in HEIC_BRANDS:
        return "heic"
    if major in HEIF_GENERIC_BRANDS:
        if any(brand in HEIC_BRANDS for brand in compatible):
            return "heic"
        if any(brand in AVIF_BRANDS for brand in compatible):
            return "avif"
        return "heif"
    if any(brand in HEIC_BRANDS for brand in compatible):
        return "heic"
    if any(brand in AVIF_BRANDS for brand in compatible):
        return "avif"
    return ""


@contextlib.contextmanager
def mapped_file(path: Path) -> Iterator[bytes]:
    """Read-only memory map of ``path`` (``b""`` for empty/unreadable files)."""
    handle = None
    mapped = None
    try:
        try:
            handle = path.open("rb")
            if os.fstat(handle.fileno()).st_size > 0:
                mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        except (OSError, ValueError):
            mapped = None
        yield mapped if mapped is not None else b""  # type: ignore[misc]
    finally:
        if mapped is not None:
            mapped.close()
        if handle is not None:
            handle.close()


def iter_bmff_boxes(buf: bytes, start: int, end: int, *, limit: int) -> list[dict[str, object]]:
    """Walk sibling ISO-BMFF boxes in ``buf[start:end]`` honoring 64-bit and 0 sizes."""
    boxes: list[dict[str, object]] = []
    offset = start
    end = min(end, len(buf))
    while offset + 8 <= end and len(boxes) < limit:
        size = int.from_bytes(buf[offset : offset + 4], "big")
        box_type = fourcc_text(bytes(buf[offset + 4 : offset + 8]))
        header_size = 8
        if size == 1:
            if offset + 16 > end:
                boxes.append({"offset": offset, "type": box_type, "size": size, "header_size": 16, "parse_status": "truncated-or-invalid"})
                break
            size = int.from_bytes(buf[offset + 8 : offset + 16], "big")
            header_size = 16
        elif size == 0:
            size = end - offset
        if size < header_size or offset + size > end or not all(32 <= ord(ch) <= 126 for ch in box_type):
            boxes.append({"offset": offset, "type": box_type, "size": size, "header_size": header_size, "parse_status": "truncated-or-invalid"})
            break
        boxes.append(
            {
                "offset": offset,
                "type": box_type,
                "size": size,
                "header_size": header_size,
                "payload_offset": offset + header_size,
                "payload_size": size - header_size,
                "parse_status": "bounded",
            }
        )
        offset += size
    return boxes


def heif_exif_range(buf: bytes, boxes: Sequence[Mapping[str, object]]) -> tuple[int, int] | None:
    """``(start, end)`` of the TIFF block of the ``Exif`` item that the ``meta`` box lists (ISO 23008-12, annex A.2.1).

    None when the box names no such item in this file or its place cannot be read."""
    meta = next((box for box in boxes if box.get("type") == "meta" and box.get("parse_status") == "bounded"), None)
    if meta is None:
        return None
    inner = {
        str(box["type"]): (int(box["payload_offset"]), int(box["offset"]) + int(box["size"]))  # type: ignore[call-overload]
        for box in iter_bmff_boxes(buf, int(meta["payload_offset"]) + 4, int(meta["offset"]) + int(meta["size"]), limit=256)  # type: ignore[call-overload]
        if box.get("parse_status") == "bounded"
    }
    if "iinf" not in inner or "iloc" not in inner:
        return None
    start, end = inner["iinf"]
    wanted = set()
    for entry in iter_bmff_boxes(buf, start + (6 if buf[start : start + 1] == b"\x00" else 8), end, limit=65_536):
        if entry.get("type") != "infe" or entry.get("parse_status") != "bounded":
            continue
        at = int(entry["payload_offset"])  # type: ignore[call-overload]
        version = int.from_bytes(buf[at : at + 1], "big")
        wide = 4 if version >= 3 else 2
        if version >= 2 and buf[at + 6 + wide : at + 10 + wide] == b"Exif":
            wanted.add(int.from_bytes(buf[at + 4 : at + 4 + wide], "big"))
    position, end = inner["iloc"]

    def number(size: int) -> int:
        nonlocal position
        position += size
        return int.from_bytes(buf[position - size : position], "big")

    version = number(4) >> 24
    sizes = number(2)
    offset_size, length_size, base_size = sizes >> 12, sizes >> 8 & 15, sizes >> 4 & 15
    index_size = sizes & 15 if version else 0
    for _ in range(number(4 if version == 2 else 2)):
        if position >= end:
            break
        item = number(4 if version == 2 else 2)
        method = number(2) & 15 if version else 0
        number(2)
        base = number(base_size)
        extents = []
        extent_count = number(2)
        if extent_count > 1 and not index_size + offset_size + length_size:
            return None  # WHY: extents without fields take no bytes, so a damaged count alone would be walked for hours.
        for _extent in range(extent_count):
            if position >= end:
                break
            number(index_size)
            extents.append((base + number(offset_size), number(length_size)))
        # WHY: format: an Exif block in several pieces, or built from other items, is not one range of the file.
        if item not in wanted or len(extents) != 1 or method > 1 or (method and "idat" not in inner):
            continue
        first, length = extents[0]
        first += inner["idat"][0] if method else 0
        last = first + length if length else len(buf)
        tiff = first + 4 + int.from_bytes(buf[first : first + 4], "big")
        if last <= len(buf) and tiff < last and buf[tiff : tiff + 4] in (b"II*\x00", b"MM\x00*"):
            return tiff, last
    return None


def mp4_time_epoch(seconds: int) -> dt.datetime:
    """The start of the clock of a movie time: 1904 by the format, 1970 for a value that would lie before 1970.

    Some writers store Unix time, and no MP4 file is older than 1970 (ExifTool reads such a value the same way).
    """
    return UNIX_EPOCH if seconds < (UNIX_EPOCH - MP4_EPOCH).total_seconds() else MP4_EPOCH


def mp4_time_iso(seconds: int) -> str:
    if seconds <= 0:
        return ""
    try:
        value = mp4_time_epoch(seconds) + dt.timedelta(seconds=seconds)
    except OverflowError:
        return ""
    if value > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1):
        return ""
    return value.isoformat().replace("+00:00", "Z")


def mp4_time_basis(seconds: int) -> str:
    """The epoch a movie time was read by; an unset time (0) is of the format."""
    return "mp4-1904-epoch-utc-by-spec" if not seconds or mp4_time_epoch(seconds) == MP4_EPOCH else "unix-1970-epoch-assumed-from-value"


def parse_mvhd_payload(payload: bytes, *, box_offset: int, box_size: int) -> dict[str, object]:
    if len(payload) < 4:
        return {"status": "truncated-or-invalid", "box_offset": box_offset, "box_size": box_size}
    version = payload[0]
    if version == 0 and len(payload) >= 20:
        creation, modification, timescale, duration = struct.unpack(">IIII", payload[4:20])
    elif version == 1 and len(payload) >= 32:
        creation, modification = struct.unpack(">QQ", payload[4:20])
        timescale = int.from_bytes(payload[20:24], "big")
        duration = int.from_bytes(payload[24:32], "big")
    else:
        return {"status": "unsupported-version", "version": version, "box_offset": box_offset}
    # WHY: ISO 14496-12, 8.2.2.3: a duration of all 1s in every byte means that it cannot be determined.
    unknown = duration == (0xFFFFFFFFFFFFFFFF if version else 0xFFFFFFFF)
    seconds = round(duration / timescale, 6) if timescale and not unknown else None
    # WHY: format: a movie without a creation timestamp still has the epoch of its modification timestamp.
    time_basis = mp4_time_basis(creation or modification)
    modification_basis = mp4_time_basis(modification)
    return {
        "status": "parsed" if timescale else "timescale-zero",
        "box_offset": box_offset,
        "box_size": box_size,
        "version": version,
        "creation_time_raw": creation,
        "modification_time_raw": modification,
        "creation_time": mp4_time_iso(creation),
        "modification_time": mp4_time_iso(modification),
        "time_basis": time_basis,
        **({"modification_time_basis": modification_basis} if modification and modification_basis != time_basis else {}),
        "timescale": timescale,
        "duration_units": duration,
        "estimated_duration_seconds": seconds,
        "validation_status": "triage-container-metadata",
    }


def mp4_file_profile(path: Path, *, media_kind: str) -> dict[str, object]:
    suffix = path.suffix.lower()
    with mapped_file(path) as buf:
        size = len(buf)
        boxes = iter_bmff_boxes(buf, 0, size, limit=MP4_TOP_LEVEL_BOX_LIMIT)
        ftyp = parse_ftyp_box(bytes(buf[:4096])) or {}
        mvhd: dict[str, object] = {"status": "not-found"}
        moov = next((box for box in boxes if box.get("type") == "moov" and box.get("parse_status") == "bounded"), None)
        if moov is not None:
            moov_start = int(moov["payload_offset"])
            moov_end = moov_start + min(int(moov["payload_size"]), MP4_MOOV_MAX_BYTES)
            children = iter_bmff_boxes(buf, moov_start, moov_end, limit=4096)
            child = next((box for box in children if box.get("type") == "mvhd" and box.get("parse_status") == "bounded"), None)
            if child is not None:
                payload = bytes(buf[int(child["payload_offset"]) : int(child["payload_offset"]) + min(int(child["payload_size"]), 256)])
                mvhd = parse_mvhd_payload(payload, box_offset=int(child["offset"]), box_size=int(child["size"]))
            elif any(box.get("parse_status") != "bounded" for box in children):
                mvhd = {"status": "moov-children-truncated"}
    truncated = bool(boxes) and boxes[-1].get("parse_status") != "bounded"
    return {
        "profile_version": "media-container-profile-v2",
        "media_kind": media_kind,
        "container_hint": "mp4-family" if suffix in {".mp4", ".m4v", ".mov", ".m4a", ".3gp"} else suffix.lstrip("."),
        "parse_status": "ftyp-header-parsed" if ftyp else "bmff-boxes-parsed",
        "major_brand": ftyp.get("major_brand", ""),
        "minor_version": ftyp.get("minor_version"),
        "compatible_brands": list(ftyp.get("compatible_brands") or []),
        "ftyp_box_size": ftyp.get("box_size"),
        "box_inventory": boxes[:MP4_BOX_INVENTORY_LIMIT],
        "box_count": len(boxes),
        "box_inventory_truncated": len(boxes) > MP4_BOX_INVENTORY_LIMIT,
        "box_walk_status": "truncated-or-invalid-box" if truncated else "complete",
        "box_walk_limit_reached": len(boxes) >= MP4_TOP_LEVEL_BOX_LIMIT,
        "mvhd_profile": mvhd,
        "file_size": size,
    }


def is_bmff_header(blob: bytes) -> bool:
    return len(blob) >= 8 and blob[4:8] in {b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"}
