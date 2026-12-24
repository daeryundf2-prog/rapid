"""ESE column value parsing and field decompression."""

from __future__ import annotations

import codecs
import datetime
import struct
import uuid
from typing import Any

from ..xpress_lz77 import XpressLz77Error
from ..xpress_lz77 import decompress as decompress_lz77
from .constants import CODEPAGE_MAP, ESE_MAX_LONG_VALUE_BYTES
from .pages import EseColumn


def _sevenbit_decompress(buf: bytes, *, wide: bool) -> bytes:
    """ESE 7-bit ASCII/UNICODE value: header byte (low 3 bits = used bits of the last byte - 1), then the packed bits."""
    count = ((len(buf) - 2) * 8 + (buf[0] & 7) + 1) // 7 if len(buf) > 1 else 0
    out = bytearray()
    value = 0
    shift = 0
    for byte in buf[1:]:
        value |= byte << shift
        out.append(value & 0x7F)
        if wide:
            out.append(0)
        value >>= 7
        shift += 1
        if shift == 7:
            out.append(value & 0x7F)
            if wide:
                out.append(0)
            value >>= 7
            shift = 0
    return bytes(out[: count * 2 if wide else count])


def decompress_ese_value(buf: bytes, *, max_output: int | None = None) -> bytes | None:
    """Decompress an ESE compressed field; None when it cannot be decompressed.

    The first byte is ``scheme << 3``. 7-bit ASCII/UNICODE (1, 2) and XPRESS (3:
    a u16 output size, then a plain LZ77 stream) are decoded. SCRUB (4),
    XPRESS9 (5), XPRESS10 (6), LZ4 (7) and unknown schemes are not.

    ``max_output`` (default ``ESE_MAX_LONG_VALUE_BYTES``) caps the result: an
    XPRESS output above the cap is rejected (None), the 7-bit schemes are
    truncated to it.
    """
    if not buf:
        return None
    limit = ESE_MAX_LONG_VALUE_BYTES if max_output is None else max(0, min(max_output, ESE_MAX_LONG_VALUE_BYTES))
    identifier = buf[0] >> 3
    if identifier == 1:
        return _sevenbit_decompress(buf, wide=False)[:limit]
    if identifier == 2:
        return _sevenbit_decompress(buf, wide=True)[:limit]
    if identifier == 3:
        size = int.from_bytes(buf[1:3], "little")
        if size > limit:
            return None
        try:
            return decompress_lz77(buf[3:], size)
        except XpressLz77Error:
            return None
    return None


def parse_column_value(column: EseColumn, raw: bytes) -> Any:
    coltyp = column.coltyp
    if coltyp == 1:
        return raw[0] == 0xFF if raw else None
    if coltyp in (2,):
        return raw[0] if raw else None
    if coltyp == 3:
        return int.from_bytes(raw[:2], "little", signed=True) if len(raw) >= 2 else None
    if coltyp == 4:
        return int.from_bytes(raw[:4], "little", signed=True) if len(raw) >= 4 else None
    if coltyp in (5, 15):
        return int.from_bytes(raw[:8], "little", signed=True) if len(raw) >= 8 else None
    if coltyp == 6:
        return struct.unpack("<f", raw[:4])[0] if len(raw) >= 4 else None
    if coltyp == 7:
        return struct.unpack("<d", raw[:8])[0] if len(raw) >= 8 else None
    if coltyp == 8:
        if len(raw) < 8:
            return None
        days = struct.unpack("<d", raw[:8])[0]
        try:
            return (datetime.datetime(1899, 12, 30) + datetime.timedelta(days=days)).isoformat()
        except (OverflowError, ValueError):
            return None
    if coltyp in (9, 11, 13):
        return bytes(raw)
    if coltyp in (10, 12):
        encoding = column_encoding(column.codepage)
        buf = bytes(raw)
        if encoding == "utf-16-le" and len(buf) % 2:
            buf += b"\x00"
        return buf.decode(encoding, errors="backslashreplace").rstrip("\x00")
    if coltyp == 14:
        return int.from_bytes(raw[:4], "little") if len(raw) >= 4 else None
    if coltyp == 16:
        return str(uuid.UUID(bytes_le=bytes(raw[:16]))) if len(raw) >= 16 else None
    if coltyp == 17:
        return int.from_bytes(raw[:2], "little") if len(raw) >= 2 else None
    return bytes(raw)


def column_encoding(codepage: int) -> str:
    """Python codec of a catalog code page (949 on Korean systems); cp1252 when unset or unknown."""
    if codepage in CODEPAGE_MAP:
        return CODEPAGE_MAP[codepage]
    try:
        return codecs.lookup(f"cp{codepage}").name
    except LookupError:
        return "cp1252"
