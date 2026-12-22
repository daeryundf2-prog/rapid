"""A small EWF-E01 writer after libyal's "Expert Witness Compression Format" specification, for reader tests."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

SIGNATURE = b"EVF\x09\r\n\xff\x00"
SECTORS_PER_CHUNK = 64
CHUNK = SECTORS_PER_CHUNK * 512
CHUNKS_PER_TABLE = 16_375


def _checked(data: bytes) -> bytes:
    return data + struct.pack("<I", zlib.adler32(data))


def _section(kind: bytes, offset: int, body: bytes, *, last: bool = False) -> bytes:
    size = 76 + len(body)
    following = offset if last else offset + size
    return _checked(struct.pack("<16sQQ40s", kind, following, 0 if last and not body else size, b"")) + body


def ewf_segments(media: bytes, *, chunks_per_segment: int = 1 << 20, damaged_chunk: int | None = None) -> list[bytes]:
    """The segment files of ``media`` (whole sectors): every other chunk deflated, the rest where that is shorter.

    ``damaged_chunk`` changes one stored byte, so the Adler-32 (or the zlib stream) of that chunk does not hold.
    """
    pieces = [media[start : start + CHUNK] for start in range(0, len(media), CHUNK)]
    header = zlib.compress(b"1\nmain\nc\tn\ta\te\tt\tm\tu\tp\r\n1\t1\ttest\tx\t\t2024 5 1 9 30 0\t2024 5 1 9 30 0\t0\r\n\r\n")
    volume = struct.pack(
        "<B3sIIIQIIIB3sIIIB3sII16s963s5s", 1, b"", len(pieces), SECTORS_PER_CHUNK, 512, len(media) // 512,
        0, 0, 0, 1, b"", 0, 0, 0, 1, b"", 64, 0, bytes(16), b"", b"",
    )
    segments = []
    groups = [range(start, min(start + chunks_per_segment, len(pieces))) for start in range(0, len(pieces), chunks_per_segment)]
    for number, group in enumerate(groups, start=1):
        data = SIGNATURE + struct.pack("<BHH", 1, number, 0)
        if number == 1:
            data += _section(b"header", len(data), header)
            data += _section(b"volume", len(data), _checked(volume))
        for start in range(group.start, group.stop, CHUNKS_PER_TABLE):
            base = len(data)
            stored = bytearray()
            entries = []
            for index in range(start, min(start + CHUNKS_PER_TABLE, group.stop)):
                chunk = bytearray(zlib.compress(pieces[index], 1))
                compressed = index % 2 == 0 or len(chunk) < len(pieces[index])
                if not compressed:
                    chunk = bytearray(_checked(pieces[index]))
                if index == damaged_chunk:
                    chunk[len(chunk) // 2] ^= 0x01
                entries.append((76 + len(stored)) | (0x80000000 if compressed else 0))
                stored += chunk
            data += _section(b"sectors", base, bytes(stored))
            table = _checked(struct.pack("<I4sQ4s", len(entries), b"", base, b"")) + _checked(struct.pack(f"<{len(entries)}I", *entries))
            for kind in (b"table", b"table2"):
                data += _section(kind, len(data), table)
        if number < len(groups):
            data += _section(b"next", len(data), b"", last=True)
        else:
            digests = hashlib.md5(media).digest() + hashlib.sha1(media).digest()
            data += _section(b"digest", len(data), _checked(digests + bytes(40)))
            data += _section(b"hash", len(data), _checked(digests[:16] + bytes(16)))
            data += _section(b"done", len(data), b"", last=True)
        segments.append(data)
    return segments


def write_e01(path: Path, media: bytes) -> None:
    if not media or len(media) % 512:
        raise ValueError("media must be whole sectors")
    path.write_bytes(ewf_segments(media)[0])
