"""ESE column value parsing and field decompression."""

from __future__ import annotations

import datetime
import struct
import uuid
from typing import Any

from .constants import CODEPAGE_MAP, ESE_MAX_LONG_VALUE_BYTES
from .pages import EseColumn


def _sevenbit_decompress(buf: bytes, *, wide: bool) -> bytes:
    """ESE 7-bit ASCII/UNICODE decompression (native port)."""
    out = bytearray()
    value = 0
    shift = 0
    for byte in buf:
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
    return bytes(out)


def decompress_ese_value(buf: bytes, *, max_output: int | None = None) -> bytes | None:
    """Decompress an ESE compressed field; None when the scheme is unsupported.

    Mirrors dissect.esedb.compression.decompress: 7-bit ASCII/UNICODE are
    decoded natively; XPRESS uses dissect.util when importable (dev-only
    dependency); XPRESS9/XPRESS10 are unsupported upstream too. Every other
    identifier (SCRUB, LZ4, unassigned) is unsupported as well: ESE's
    ErrDecompress fails on it, so the stored bytes are never the value.

    ``max_output`` (default ``ESE_MAX_LONG_VALUE_BYTES``) caps the result for
    every scheme, also when dissect.util supplies XPRESS: an XPRESS output above
    the cap is rejected (None), the 7-bit schemes are truncated to it.
    """
    if not buf:
        return None
    limit = ESE_MAX_LONG_VALUE_BYTES if max_output is None else max(0, min(max_output, ESE_MAX_LONG_VALUE_BYTES))
    identifier = buf[0] >> 3
    if identifier in (1, 2):
        # WHY: the format's header byte holds the bits used in the last byte minus one; the rest is padding.
        characters = max(0, (len(buf) - 2) * 8 + (buf[0] & 7) + 1) // 7
        wide = identifier == 2
        return _sevenbit_decompress(buf[1:], wide=wide)[: min(limit, characters * (2 if wide else 1))]
    if identifier == 3:
        try:
            from dissect.util.compression import lzxpress
        except ImportError:
            return None
        try:
            out = lzxpress.decompress(buf[3:])
        except Exception:
            return None
        if len(out) > limit:
            return None
        return bytes(out)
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
        encoding = CODEPAGE_MAP.get(column.codepage, "cp1252")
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
