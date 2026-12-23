"""Windows Explorer thumbnail/icon cache (``thumbcache_*.db``, ``iconcache_*.db``) entry parser.

Field layout follows the libyal ``libwtcdb`` specification "Windows Explorer
Thumbnail Cache database file format" (revision 0.0.7, May 2024):

* file header, 24 bytes: ``CMMM`` signature, format version and cache type.
  Versions 20/21 then store first-entry offset, available offset and entry
  count. Versions 30/31/32 store a reserved word and the two offsets.
* cache entry, variable size: ``CMMM`` signature, cache entry size, entry hash
  (8 bytes), [format version 20 only] file extension (8 bytes UTF-16),
  identifier string size, padding size, data size, unknown, data checksum
  (CRC-64), header checksum (CRC-64), identifier string (UTF-16LE, no
  end-of-string character), padding, data.

Entry header size therefore differs per format version: 56 bytes for version 20
(Vista, extra file-extension field), 48 bytes for version 21 (Windows 7) and 56
bytes for version 30 and later (Windows 8.0/8.1/10/11, extra 12 unknown bytes).

The cache does not store the source file path: the entry hash / identifier
string (a ``ThumbnailCacheId``) is the only key back to a file name, through
``thumbcache_idx.db`` (``IMMM``) or the ``System.ThumbnailCacheId`` property in
Windows.edb. Extracted picture data stays in memory: previews are inline
base64 PNG built by the shared media thumbnail helper, nothing is written to
disk.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from pathlib import Path

from .._shared import read_prefix
from ..media import (
    DECODABLE_IMAGE_FORMATS,
    decode_image_bytes,
    header_pixel_size,
    pillow_image,
    pixel_limit_reason,
    safe_thumbnail_preview,
    sniff_image_format,
)

PARSER_VERSION = "windows-thumbcache-v1"
CACHE_SIGNATURE = b"CMMM"
FILE_HEADER_SIZE = 24
# Entry header size per format version (see module docstring).
ENTRY_HEADER_SIZES = {20: 56, 21: 48, 30: 56, 31: 56, 32: 56}
FORMAT_VERSION_LABELS = {
    20: "Windows Vista",
    21: "Windows 7",
    30: "Windows 8.0",
    31: "Windows 8.1",
    32: "Windows 10/11",
}
# Cache types per format version (spec section "Cache types").
CACHE_TYPE_NAMES: dict[int, tuple[str, ...]] = {
    20: ("thumbcache_32.db", "thumbcache_96.db", "thumbcache_256.db", "thumbcache_1024.db", "thumbcache_sr.db"),
    21: ("thumbcache_32.db", "thumbcache_96.db", "thumbcache_256.db", "thumbcache_1024.db", "thumbcache_sr.db"),
    30: (
        "thumbcache_16.db",
        "thumbcache_32.db",
        "thumbcache_48.db",
        "thumbcache_96.db",
        "thumbcache_256.db",
        "thumbcache_1024.db",
        "thumbcache_sr.db",
        "thumbcache_wide.db",
        "thumbcache_exif.db",
    ),
    31: (
        "thumbcache_16.db",
        "thumbcache_32.db",
        "thumbcache_48.db",
        "thumbcache_96.db",
        "thumbcache_256.db",
        "thumbcache_1024.db",
        "thumbcache_1600.db",
        "thumbcache_sr.db",
        "thumbcache_wide.db",
        "thumbcache_exif.db",
        "thumbcache_wide_alternate.db",
    ),
    32: (
        "thumbcache_16.db",
        "thumbcache_32.db",
        "thumbcache_48.db",
        "thumbcache_96.db",
        "thumbcache_256.db",
        "thumbcache_768.db",
        "thumbcache_1280.db",
        "thumbcache_1920.db",
        "thumbcache_2560.db",
        "thumbcache_sr.db",
        "thumbcache_wide.db",
        "thumbcache_exif.db",
        "thumbcache_wide_alternate.db",
        "thumbcache_custom_stream.db",
    ),
}
THUMBCACHE_SCAN_LIMIT = 24 * 1024 * 1024
THUMBCACHE_ENTRY_LIMIT = 5_000
THUMBCACHE_MAX_ENTRY_BYTES = 32 * 1024 * 1024
THUMBCACHE_MAX_IDENTIFIER_BYTES = 4096
THUMBCACHE_MAX_PREVIEW_DATA_BYTES = 8 * 1024 * 1024
DAMAGED_ENTRY_STATUSES = frozenset(
    {
        "signature-mismatch",
        "entry-size-out-of-range",
        "identifier-out-of-range",
        "data-truncated",
        "image-decode-failed",
    }
)
# WHY: format of the cache: these statuses break the entry chain; the walk goes on at the next entry signature, if there is one.
STOP_SCAN_STATUSES = frozenset({"signature-mismatch", "entry-size-out-of-range", "beyond-scan-window"})
# BMP data is stored without the 14-byte BITMAPFILEHEADER in some cache types;
# the raw data then starts with the 40-byte BITMAPINFOHEADER size field.
BITMAPINFOHEADER_SIZE = 40


def thumbcache_size_class(name: str) -> str:
    """Cache size grade from the file name (``thumbcache_256.db`` -> ``256``)."""
    stem = name.rsplit(".", 1)[0].lower()
    for prefix in ("thumbcache_", "iconcache_"):
        if stem.startswith(prefix):
            return stem[len(prefix) :]
    return ""


def parse_thumbcache_file(
    path: Path,
    *,
    scan_limit: int = THUMBCACHE_SCAN_LIMIT,
    entry_limit: int = THUMBCACHE_ENTRY_LIMIT,
) -> dict[str, object]:
    """Header fields plus decoded cache entries for one thumbnail/icon cache file."""
    try:
        file_size = path.stat().st_size
    except OSError:
        file_size = 0
    blob = read_prefix(path, scan_limit)
    header = parse_thumbcache_header(blob)
    header["file_size"] = file_size
    header["scan_bytes"] = len(blob)
    header["scan_truncated"] = file_size > len(blob)
    header["size_class"] = thumbcache_size_class(path.name)
    header["parser"] = PARSER_VERSION
    if path.name.lower().startswith("iconcache_"):
        header["cache_type_name"] = str(header["cache_type_name"]).replace("thumbcache_", "iconcache_", 1)
    if header["header_status"] != "parsed":
        return {
            **header,
            "entry_limit": entry_limit,
            "entries": [],
            "entry_count": 0,
            "entries_truncated": False,
            "decoded_image_count": 0,
        }
    start = int(header["entry_scan_offset"])  # type: ignore[arg-type]
    available = int(header["first_available_entry_offset"])  # type: ignore[arg-type]
    if available < int(header["first_entry_offset"]):  # type: ignore[arg-type]
        available = file_size
    # Bound the entire parser, including payload decoding, to the allocated bytes.
    allocated = blob[:available]
    entries_in_unread_tail = start < available and available > len(blob)
    entries = list(
        iter_thumbcache_entries(
            allocated,
            format_version=int(header["format_version"]),  # type: ignore[arg-type]
            start_offset=start,
            entry_limit=entry_limit,
            scan_truncated=entries_in_unread_tail and bool(header["scan_truncated"]),
        )
    )
    truncated = len(entries) > entry_limit
    entries = entries[:entry_limit]
    return {
        **header,
        "entry_limit": entry_limit,
        "entries": entries,
        "entry_count": len(entries),
        "entries_truncated": truncated or entries_in_unread_tail,
        "decoded_image_count": sum(1 for entry in entries if entry.get("decode_status") == "decoded"),
    }


def parse_thumbcache_header(blob: bytes) -> dict[str, object]:
    unreadable = ""
    if len(blob) < FILE_HEADER_SIZE:
        unreadable = "too-small-for-header"
    elif blob[:4] != CACHE_SIGNATURE:
        unreadable = "signature-mismatch"
    if unreadable:
        return {
            "header_status": unreadable,
            "format_version": 0,
            "format_version_label": "",
            "cache_type": None,
            "cache_type_name": "",
            "first_entry_offset": 0,
            "first_available_entry_offset": 0,
            "reported_entry_count": 0,
            "entry_scan_offset": 0,
        }
    version, cache_type = struct.unpack_from("<2I", blob, 4)
    if version in (30, 31, 32):
        first_entry, first_available = struct.unpack_from("<2I", blob, 16)
        entry_count = None
    elif version in (20, 21):
        first_entry, first_available, entry_count = struct.unpack_from("<3I", blob, 12)
    else:
        first_entry = first_available = entry_count = None
    status = "parsed" if version in ENTRY_HEADER_SIZES else "unsupported-format-version"
    if first_available is not None and first_available < FILE_HEADER_SIZE:
        status = "invalid-entry-range"
    type_names = CACHE_TYPE_NAMES.get(version, ())
    return {
        "header_status": status,
        "format_version": int(version),
        "format_version_label": FORMAT_VERSION_LABELS.get(version, ""),
        "cache_type": int(cache_type),
        "cache_type_name": type_names[cache_type] if cache_type < len(type_names) else "",
        "first_entry_offset": first_entry,
        "first_available_entry_offset": first_available,
        "reported_entry_count": entry_count,
        # WHY: the format stores the entries as one array behind the file header; the index of a used
        # Windows 10 cache points at entries below the "first entry" offset, so it does not start the array.
        "entry_scan_offset": FILE_HEADER_SIZE,
    }


def iter_thumbcache_entries(
    blob: bytes,
    *,
    format_version: int,
    start_offset: int,
    entry_limit: int,
    scan_truncated: bool = False,
) -> Iterator[dict[str, object]]:
    header_size = ENTRY_HEADER_SIZES[format_version]
    offset = start_offset
    index = 0
    while offset + header_size <= len(blob) and index <= entry_limit:
        entry = parse_thumbcache_entry(
            blob,
            offset,
            format_version=format_version,
            entry_index=index,
            scan_truncated=scan_truncated,
        )
        yield entry
        index += 1
        if entry.get("decode_status") not in STOP_SCAN_STATUSES:
            offset += int(entry["entry_size"])
        elif entry["decode_status"] == "beyond-scan-window":
            return
        else:
            offset = next_plausible_entry(blob, offset + 4, header_size)


def next_plausible_entry(blob: bytes, offset: int, header_size: int) -> int:
    """Offset of the next ``CMMM`` whose entry size stays inside ``blob``; the end of ``blob`` when there is none."""
    while (offset := blob.find(CACHE_SIGNATURE, offset)) >= 0:
        if offset + header_size <= len(blob):
            size = struct.unpack_from("<I", blob, offset + 4)[0]
            if header_size <= size <= len(blob) - offset:
                return offset
        offset += 4
    return len(blob)


def parse_thumbcache_entry(
    blob: bytes,
    offset: int,
    *,
    format_version: int,
    entry_index: int,
    scan_truncated: bool = False,
) -> dict[str, object]:
    header_size = ENTRY_HEADER_SIZES[format_version]
    entry: dict[str, object] = {
        "entry_index": entry_index,
        "entry_offset": offset,
        "format_version": format_version,
        "signature": blob[offset : offset + 4].decode("ascii", errors="replace"),
    }
    if blob[offset : offset + 4] != CACHE_SIGNATURE:
        return {
            **entry,
            "entry_size": 0,
            "decode_status": "signature-mismatch",
            "decode_reason": "캐시 항목 시그니처(CMMM)가 아닙니다. 다음 시그니처부터 이어서 읽습니다.",
        }
    entry_size = struct.unpack_from("<I", blob, offset + 4)[0]
    entry["entry_size"] = int(entry_size)
    entry_hash = struct.unpack_from("<Q", blob, offset + 8)[0]
    entry["entry_hash"] = f"{entry_hash:016x}"
    entry["entry_hash_uint64"] = int(entry_hash)
    cursor = offset + 16
    if format_version == 20:
        extension_blob = blob[cursor : cursor + 8]
        entry["file_extension"] = extension_blob.decode("utf-16-le", errors="replace").split("\x00", 1)[0]
        cursor += 8
    identifier_size, padding_size, data_size = struct.unpack_from("<3I", blob, cursor)
    checksum_cursor = offset + header_size - 16
    data_checksum, header_checksum = struct.unpack_from("<2Q", blob, checksum_cursor)
    entry.update(
        {
            "identifier_string_size": int(identifier_size),
            "padding_size": int(padding_size),
            "data_size": int(data_size),
            "data_checksum": f"{data_checksum:016x}",
            "header_checksum": f"{header_checksum:016x}",
        }
    )
    if entry_size < header_size or entry_size > THUMBCACHE_MAX_ENTRY_BYTES:
        entry["decode_status"] = "entry-size-out-of-range"
        entry["decode_reason"] = (
            f"항목 크기 {entry_size}바이트가 헤더 크기({header_size})보다 작거나 상한을 넘습니다(손상 가능성)."
        )
        return entry
    if offset + entry_size > len(blob):
        if scan_truncated:
            entry["decode_status"] = "beyond-scan-window"
            entry["decode_reason"] = f"항목이 읽기 상한({len(blob)}바이트) 뒤까지 이어집니다. 더 큰 상한으로 다시 읽어야 합니다."
        else:
            entry["decode_status"] = "entry-size-out-of-range"
            entry["decode_reason"] = f"항목 크기 {entry_size}바이트가 파일에 남은 할당 범위를 넘습니다(절단된 캐시 또는 손상)."
        return entry
    identifier_offset = offset + header_size
    if identifier_size > THUMBCACHE_MAX_IDENTIFIER_BYTES or identifier_offset + identifier_size > offset + entry_size:
        entry["identifier_string"] = ""
        entry["decode_status"] = "identifier-out-of-range"
        entry["decode_reason"] = f"식별자 문자열 길이 {identifier_size}바이트가 항목 범위를 벗어납니다."
        return entry
    identifier = blob[identifier_offset : identifier_offset + identifier_size].decode("utf-16-le", errors="replace")
    entry["identifier_string"] = identifier
    entry["thumbnail_cache_id"] = identifier.strip().lower() if is_cache_id_string(identifier) else ""
    data_offset = identifier_offset + identifier_size + padding_size
    entry["data_offset"] = int(data_offset)
    if data_size == 0:
        entry["decode_status"] = "no-data"
        entry["decode_reason"] = "데이터 크기가 0입니다(빈 항목 또는 해제된 항목)."
        return entry
    if data_offset + data_size > min(len(blob), offset + entry_size):
        entry["decode_status"] = "data-truncated"
        entry["decode_reason"] = (
            f"데이터 {data_size}바이트가 항목·파일 범위를 벗어납니다(절단된 캐시 또는 손상)."
        )
        return entry
    data = blob[data_offset : data_offset + data_size]
    entry["data_sha256"] = hashlib.sha256(data).hexdigest()
    entry["data_header_hex"] = data[:16].hex()
    data_format = thumbcache_data_format(data)
    entry["data_format"] = data_format
    if not data_format:
        entry["decode_status"] = "data-format-unrecognized"
        entry["decode_reason"] = "데이터 시작 바이트가 알려진 이미지 시그니처(PNG·JPEG·BMP)와 맞지 않습니다."
        return entry
    entry.update(decode_entry_image(data, data_format))
    return entry


def decode_entry_image(data: bytes, data_format: str) -> dict[str, object]:
    """Decode status and in-memory preview fields of one entry's image data."""
    if len(data) > THUMBCACHE_MAX_PREVIEW_DATA_BYTES:
        return {
            "decode_status": "data-exceeds-preview-limit",
            "decode_reason": f"데이터가 미리보기 상한({THUMBCACHE_MAX_PREVIEW_DATA_BYTES}바이트)을 넘습니다.",
        }
    if data_format not in DECODABLE_IMAGE_FORMATS:
        return {
            "decode_status": "decoder-unsupported-format",
            "decode_reason": f"{data_format} 데이터는 번들 디코더가 픽셀로 복원하지 못하는 형식입니다.",
        }
    size = header_pixel_size(data)
    if size is None:
        if pillow_image() is None:
            return {
                "decode_status": "decoder-unavailable",
                "decode_reason": "이미지 헤더 크기를 확인하는 Pillow 모듈을 사용할 수 없습니다.",
            }
        return {
            "decode_status": "image-decode-failed",
            "decode_reason": "디코더가 이미지 헤더에서 크기를 확인하지 못했습니다.",
        }
    limit_reason = pixel_limit_reason(size)
    if limit_reason:
        width, height = size
        return {
            "decode_status": "decoder-pixel-limit",
            "decode_reason": limit_reason,
            "width": width,
            "height": height,
        }
    image, decoder, decode_error = decode_image_bytes(data, data_format)
    if image is None:
        failure: dict[str, object] = {
            "decode_status": "image-decode-failed",
            "decode_reason": (
                f"{data_format.upper()} 시그니처는 맞지만 디코더가 픽셀을 복원하지 못했습니다(손상·절단 가능성)."
            ),
        }
        if decode_error:
            failure["decode_error"] = decode_error
        return failure
    height, width = image.shape[:2]
    return {
        "decode_status": "decoded",
        "decoder": decoder,
        "width": int(width),
        "height": int(height),
        "thumbnail_preview": safe_thumbnail_preview(image),
    }


def thumbcache_data_format(data: bytes) -> str:
    """Image format of cache entry data, judged by its leading bytes."""
    sniffed = sniff_image_format(data[:32])
    if sniffed:
        return sniffed
    if data[:2] == b"BM":
        return "bmp"
    if len(data) >= 4 and struct.unpack_from("<I", data, 0)[0] == BITMAPINFOHEADER_SIZE:
        # Cache entry data without the BITMAPFILEHEADER: starts at BITMAPINFOHEADER.
        return "bmp-no-file-header"
    return ""


def is_cache_id_string(identifier: str) -> bool:
    """Identifier strings that are a hexadecimal ``ThumbnailCacheId`` (spec note)."""
    text = identifier.strip()
    if not text or len(text) > 16:
        return False
    try:
        int(text, 16)
    except ValueError:
        return False
    return True
