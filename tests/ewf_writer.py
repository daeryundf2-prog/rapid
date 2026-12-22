"""Smallest single-segment EWF-E01 writer (EnCase 6 layout), so tests read a real E01 without ewfacquire."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
SECTORS_PER_CHUNK = 64
BYTES_PER_SECTOR = 512
CHUNK_BYTES = SECTORS_PER_CHUNK * BYTES_PER_SECTOR
CHUNKS_PER_TABLE = 16_375
COMPRESSED = 0x8000_0000


def _checked(data: bytes) -> bytes:
    return data + struct.pack("<I", zlib.adler32(data))


def _descriptor(kind: bytes, offset: int, body_size: int, *, last: bool = False) -> bytes:
    size = 76 + body_size
    return _checked(struct.pack("<16sQQ40x", kind, offset if last else offset + size, size))


def _volume(media: bytes, chunks: int) -> bytes:
    sectors = len(media) // BYTES_PER_SECTOR
    head = struct.pack("<B3xIIIQ12xB3x", 1, chunks, SECTORS_PER_CHUNK, BYTES_PER_SECTOR, sectors, 1)
    return _checked(head.ljust(52, b"\x00") + struct.pack("<B3xI", 1, SECTORS_PER_CHUNK) + bytes(988))


def write_e01(path: Path, media: bytes) -> None:
    if not media or len(media) % BYTES_PER_SECTOR:
        raise ValueError("media must be whole sectors")
    chunks = [media[start : start + CHUNK_BYTES] for start in range(0, len(media), CHUNK_BYTES)]
    header = zlib.compress(b"1\r\nmain\r\nc\tn\ta\te\tt\r\nsynthetic\tsynthetic\tsynthetic\tsynthetic\tsynthetic\r\n\r\n")
    with path.open("wb") as out:
        out.write(SIGNATURE + struct.pack("<BHH", 1, 1, 0))

        def section(kind: bytes, body: bytes) -> None:
            out.write(_descriptor(kind, out.tell(), len(body)) + body)

        section(b"header", header)
        section(b"volume", _volume(media, len(chunks)))
        for start in range(0, len(chunks), CHUNKS_PER_TABLE):
            base = out.tell()
            entries, body = [], bytearray()
            for chunk in chunks[start : start + CHUNKS_PER_TABLE]:
                packed = zlib.compress(chunk, 1)
                compressed = len(packed) < len(chunk)
                entries.append((76 + len(body)) | (COMPRESSED if compressed else 0))
                body += packed if compressed else _checked(chunk)
            section(b"sectors", bytes(body))
            offsets = struct.pack(f"<{len(entries)}I", *entries)
            table = _checked(struct.pack("<I4xQ4x", len(entries), base)) + _checked(offsets)
            section(b"table", table)
            section(b"table2", table)
        out.write(_descriptor(b"done", out.tell(), 0, last=True))
