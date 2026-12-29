"""Image signatures, end-of-image offsets and trailer classification."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ...core.doc_text import is_blank
from ...core.no_content import EMPTY_FILE_STATUS, is_empty_file
from .._shared import find_bytes
from .bmff import heif_brand_format, iter_bmff_boxes, mapped_file, parse_ftyp_box
from .constants import FORMAT_FAMILIES, HEIF_EXIF_SCAN_BYTES
from .embedded_dates import (
    PHOTOSHOP_APP13_HEADER,
    XMP_APP1_HEADER,
    iptc_date_fields,
    jpeg_date_fields,
)
from .psd import psd_structure
from .tiff import parse_tiff_exif


def sniff_image_format(header: bytes) -> str:
    """Content (magic) based image format; ``""`` when not a known image."""
    if header.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if header.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if header.startswith(b"RIFF") and header[8:12] == b"WEBP":
        return "webp"
    if header.startswith((b"II*\x00", b"MM\x00*")):
        return "tiff"
    if header.startswith(b"BM") and len(header) >= 26 and header[6:10] == b"\x00\x00\x00\x00":
        return "bmp"
    if header[4:8] == b"ftyp":
        return heif_brand_format(parse_ftyp_box(header))
    if header.startswith(b"8BPS") and header[4:6] in (b"\x00\x01", b"\x00\x02"):
        return "psd"
    return ""


def format_family(name: str) -> str:
    return FORMAT_FAMILIES.get(name, name)


def jpeg_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    pos = 2
    exif_range: tuple[int, int] | None = None
    segments: list[str] = []
    xmp: bytes | None = None
    photoshop: list[bytes] = []
    end_offset: int | None = None
    status = "eoi-missing"
    while pos + 4 <= size:
        if buf[pos] != 0xFF:
            status = "marker-sync-lost"
            break
        marker = buf[pos + 1]
        if marker == 0xFF:
            pos += 1
            continue
        if marker == 0xD9:
            end_offset = pos + 2
            status = "parsed"
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        length = int.from_bytes(buf[pos + 2 : pos + 4], "big")
        if length < 2 or pos + 2 + length > size:
            status = "segment-truncated"
            break
        if marker == 0xE1 and exif_range is None and buf[pos + 4 : pos + 10] == b"Exif\x00\x00":
            exif_range = (pos + 10, pos + 2 + length)
        elif marker == 0xE1 and xmp is None and buf[pos + 4 : pos + 4 + len(XMP_APP1_HEADER)] == XMP_APP1_HEADER:
            xmp = bytes(buf[pos + 4 + len(XMP_APP1_HEADER) : pos + 2 + length])
        elif marker == 0xED and buf[pos + 4 : pos + 4 + len(PHOTOSHOP_APP13_HEADER)] == PHOTOSHOP_APP13_HEADER:
            photoshop.append(bytes(buf[pos + 4 + len(PHOTOSHOP_APP13_HEADER) : pos + 2 + length]))
        if len(segments) < 64:
            segments.append(f"FF{marker:02X}")
        if marker == 0xDA:
            # Entropy-coded data never contains FF D9 (FF is byte-stuffed), so
            # the first FF D9 after the first SOS is the primary image's EOI.
            index = find_bytes(buf, b"\xff\xd9", pos + 2 + length)
            if index >= 0:
                end_offset = index + 2
                status = "parsed"
            break
        pos += 2 + length
    return {
        "status": status,
        "image_end_offset": end_offset,
        "exif_range": exif_range,
        "segments": segments,
        "embedded_dates": jpeg_date_fields(xmp, photoshop),
    }


def png_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    pos = 8
    exif_range: tuple[int, int] | None = None
    end_offset: int | None = None
    status = "iend-missing"
    chunk_count = 0
    while pos + 12 <= size:
        length = int.from_bytes(buf[pos : pos + 4], "big")
        chunk_type = buf[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > size:
            status = "chunk-truncated"
            break
        chunk_count += 1
        if chunk_type == b"eXIf" and exif_range is None:
            exif_range = (pos + 8, pos + 8 + length)
        if chunk_type == b"IEND":
            end_offset = chunk_end
            status = "parsed"
            break
        pos = chunk_end
    return {"status": status, "image_end_offset": end_offset, "exif_range": exif_range, "chunk_count": chunk_count}


def webp_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    riff_size = int.from_bytes(buf[4:8], "little") if size >= 8 else 0
    declared_end = riff_size + 8 + (riff_size & 1)
    end = min(size, declared_end)
    pos = 12
    exif_range: tuple[int, int] | None = None
    while pos + 8 <= end:
        chunk_type = buf[pos : pos + 4]
        length = int.from_bytes(buf[pos + 4 : pos + 8], "little")
        data_end = pos + 8 + length
        if data_end > end:
            break
        if chunk_type == b"EXIF" and exif_range is None:
            start = pos + 8
            if buf[start : start + 6] == b"Exif\x00\x00":
                start += 6
            exif_range = (start, data_end)
        pos = data_end + (length & 1)
    status = "parsed" if declared_end <= size else "riff-truncated"
    return {"status": status, "image_end_offset": min(size, declared_end), "exif_range": exif_range}


def gif_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    if size < 13:
        return {"status": "header-truncated", "image_end_offset": None, "exif_range": None}
    pos = 13
    flags = buf[10]
    if flags & 0x80:
        pos += 3 * (2 ** ((flags & 0x07) + 1))

    def skip_sub_blocks(offset: int) -> int:
        while offset < size:
            block = buf[offset]
            offset += 1
            if block == 0:
                return offset
            offset += block
        return -1

    frame_count = 0
    while pos < size:
        introducer = buf[pos]
        if introducer == 0x3B:
            return {"status": "parsed", "image_end_offset": pos + 1, "exif_range": None, "frame_count": frame_count}
        if introducer == 0x21 and pos + 2 <= size:
            pos = skip_sub_blocks(pos + 2)
        elif introducer == 0x2C and pos + 10 <= size:
            local_flags = buf[pos + 9]
            pos += 10
            if local_flags & 0x80:
                pos += 3 * (2 ** ((local_flags & 0x07) + 1))
            pos = skip_sub_blocks(pos + 1)
            frame_count += 1
        else:
            return {"status": "block-sync-lost", "image_end_offset": None, "exif_range": None, "frame_count": frame_count}
        if pos < 0:
            break
    return {"status": "trailer-missing", "image_end_offset": None, "exif_range": None, "frame_count": frame_count}


def heif_structure(buf: bytes) -> dict[str, object]:
    size = len(buf)
    boxes = iter_bmff_boxes(buf, 0, size, limit=4096)
    end_offset = None
    status = "parsed"
    if boxes and boxes[-1].get("parse_status") != "bounded":
        status = "box-truncated"
    elif boxes:
        last = boxes[-1]
        end_offset = int(last["offset"]) + int(last["size"])
    exif_range: tuple[int, int] | None = None
    # Exif item payloads start with a 4-byte TIFF-header offset followed by
    # "Exif\0\0" and a TIFF header; locate it by signature inside the meta/mdat.
    limit = min(size, HEIF_EXIF_SCAN_BYTES)
    index = find_bytes(buf, b"Exif\x00\x00", 0, limit)
    while index >= 0:
        tiff_start = index + 6
        if buf[tiff_start : tiff_start + 4] in (b"II*\x00", b"MM\x00*"):
            exif_range = (tiff_start, size)
            break
        index = find_bytes(buf, b"Exif\x00\x00", index + 1, limit)
    result: dict[str, object] = {
        "status": status,
        "image_end_offset": end_offset,
        "exif_range": exif_range,
        "exif_locator_strategy": "heif-signature-scan",
    }
    result.update(heif_ispe_dimensions(buf, boxes))
    return result


def heif_ispe_dimensions(buf: bytes, boxes: Sequence[Mapping[str, object]]) -> dict[str, object]:
    """Image size from ``meta/iprp/ipco/ispe`` (ImageSpatialExtentsProperty), no decoder needed.

    A HEIC carries one ``ispe`` per item (tiles, thumbnails, the grid/primary image); the
    largest extent is the full image. Returns ``{}`` when no ``ispe`` is present.
    """
    meta = next((box for box in boxes if box.get("type") == "meta" and box.get("parse_status") == "bounded"), None)
    if meta is None:
        return {}
    start = int(meta["payload_offset"]) + 4  # FullBox version/flags
    end = int(meta["offset"]) + int(meta["size"])
    extents: list[tuple[int, int]] = []
    for iprp in iter_bmff_boxes(buf, start, end, limit=256):
        if iprp.get("type") != "iprp" or iprp.get("parse_status") != "bounded":
            continue
        iprp_end = int(iprp["offset"]) + int(iprp["size"])
        for ipco in iter_bmff_boxes(buf, int(iprp["payload_offset"]), iprp_end, limit=256):
            if ipco.get("type") != "ipco" or ipco.get("parse_status") != "bounded":
                continue
            ipco_end = int(ipco["offset"]) + int(ipco["size"])
            for prop in iter_bmff_boxes(buf, int(ipco["payload_offset"]), ipco_end, limit=4096):
                if prop.get("type") != "ispe" or int(prop.get("payload_size") or 0) < 12:
                    continue
                payload = int(prop["payload_offset"]) + 4
                width = int.from_bytes(buf[payload : payload + 4], "big")
                height = int.from_bytes(buf[payload + 4 : payload + 8], "big")
                if width and height:
                    extents.append((width, height))
    if not extents:
        return {}
    width, height = max(extents, key=lambda item: item[0] * item[1])
    return {"ispe_width": width, "ispe_height": height, "ispe_count": len(extents)}


def classify_trailer(buf: bytes, start: int) -> str:
    size = len(buf)
    if start >= size:
        return ""
    if buf[size - 4 : size] == b"SEFT":
        return "samsung-seft"
    head = buf[start : start + 16]
    if head.startswith(b"\xff\xd8\xff"):
        return "appended-jpeg"
    if head.startswith(b"PK\x03\x04"):
        return "zip-local-file-header"
    first = buf[start : min(size, start + 4096)]
    last = buf[max(start, size - 4096) : size]
    if not first.strip(b"\x00") and not last.strip(b"\x00"):
        return "zero-padding"
    return "unknown"


KNOWN_BENIGN_TRAILERS = {"samsung-seft", "appended-jpeg", "zero-padding"}
TRAILER_NOTES = {
    "samsung-seft": "삼성 카메라 SEFT 메타데이터 트레일러(EOI 뒤 부가 데이터)입니다. 이미지 손상이 아닙니다.",
    "appended-jpeg": "EOI 뒤에 JPEG 스트림이 덧붙어 있습니다(MPF 보조 이미지·심도 맵 등). 별도 검토 대상입니다.",
    "zero-padding": "EOI 뒤가 0으로 채워져 있습니다(복구·복사 과정의 패딩 가능성).",
    "zip-local-file-header": "EOI 뒤에 ZIP 헤더가 있습니다. 숨김 데이터 여부를 검토하세요.",
    "unknown": "EOI 뒤에 알 수 없는 데이터가 있습니다. 검토가 필요합니다.",
}


def scan_image_structure(path: Path) -> dict[str, object]:
    """Magic-based format, end-of-image offset, trailer and EXIF block location."""
    result: dict[str, object] = {
        "content_format": "",
        "structure_status": "not-scanned",
        "image_end_offset": None,
        "trailing_data_bytes": 0,
        "trailer_signature": "",
        "exif_locator": "",
        "exif": None,
    }
    with mapped_file(path) as buf:
        size = len(buf)
        result["file_size"] = size
        if not size:
            result["structure_status"] = EMPTY_FILE_STATUS if is_empty_file(path) else "empty-or-unreadable"
            return result
        header = bytes(buf[:512])
        content_format = sniff_image_format(header)
        result["content_format"] = content_format
        if header[4:8] == b"ftyp":
            ftyp = parse_ftyp_box(header)
            if ftyp:
                result["ftyp_major_brand"] = ftyp.get("major_brand")
                result["ftyp_compatible_brands"] = ftyp.get("compatible_brands")
        structure: dict[str, object]
        locator = ""
        if content_format == "jpeg":
            structure, locator = jpeg_structure(buf), "jpeg-app1-exif"
        elif content_format == "png":
            structure, locator = png_structure(buf), "png-exif-chunk"
        elif content_format == "webp":
            structure, locator = webp_structure(buf), "webp-exif-chunk"
        elif content_format == "gif":
            structure = gif_structure(buf)
        elif content_format in {"heic", "heif", "avif"}:
            structure, locator = heif_structure(buf), "heif-signature-scan"
        elif content_format == "tiff":
            structure, locator = {"status": "parsed", "image_end_offset": None, "exif_range": (0, size)}, "tiff-header"
        elif content_format == "psd":
            structure, locator = psd_structure(buf), "psd-resource-0x0422"
            iptc = structure.pop("iptc", None)
            if isinstance(iptc, bytes):
                structure["embedded_dates"] = iptc_date_fields(iptc)
        elif content_format == "bmp":
            declared = int.from_bytes(header[2:6], "little")
            structure = {
                "status": "parsed" if 26 <= declared <= size else "size-field-mismatch",
                "image_end_offset": declared if 26 <= declared <= size else None,
                "exif_range": None,
            }
        else:
            result["structure_status"] = "zero-filled" if is_blank(header) else "content-not-image"
            return result
        result["structure_status"] = structure.get("status")
        for key in ("segments", "chunk_count", "frame_count", "ispe_width", "ispe_height", "ispe_count", "psd", "embedded_dates"):
            if key in structure:
                result[key] = structure[key]
        end_offset = structure.get("image_end_offset")
        if isinstance(end_offset, int):
            result["image_end_offset"] = end_offset
            trailing = max(0, size - end_offset)
            result["trailing_data_bytes"] = trailing
            if trailing:
                signature = classify_trailer(buf, end_offset)
                result["trailer_signature"] = signature
                result["trailer_note"] = TRAILER_NOTES.get(signature, TRAILER_NOTES["unknown"])
        exif_range = structure.get("exif_range")
        if isinstance(exif_range, tuple):
            result["exif_locator"] = locator
            result["exif"] = parse_tiff_exif(buf, exif_range[0], exif_range[1])
    return result
