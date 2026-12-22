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


def ewf_segments(
    media: bytes, *, chunks_per_segment: int = 1 << 20, damaged_chunk: int | None = None,
    read_errors: list[tuple[int, int]] | None = None,
    sector_size: int = 512,
) -> list[bytes]:
    """The segment files of ``media`` (whole sectors): every other chunk deflated, the rest where that is shorter.

    ``damaged_chunk`` changes one stored byte, so the Adler-32 (or the zlib stream) of that chunk does not hold.
    ``read_errors`` are the (start sector, sector count) pairs of an ``error2`` section.
    """
    pieces = [media[start : start + CHUNK] for start in range(0, len(media), CHUNK)]
    header = zlib.compress(b"1\nmain\nc\tn\ta\te\tt\tm\tu\tp\r\n1\t1\ttest\tx\t\t2024 5 1 9 30 0\t2024 5 1 9 30 0\t0\r\n\r\n")
    volume = struct.pack(
        "<B3sIIIQIIIB3sIIIB3sII16s963s5s", 1, b"", len(pieces), CHUNK // sector_size, sector_size, len(media) // sector_size,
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
            if read_errors:
                errors = _checked(struct.pack("<I512x", len(read_errors)))
                errors += _checked(b"".join(struct.pack("<II", *pair) for pair in read_errors))
                data += _section(b"error2", len(data), errors)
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


def ex01_file(media: bytes, *, damaged_chunk: int | None = None, read_errors: list[tuple[int, int]] | None = None) -> bytes:
    """One ``.Ex01`` segment file of ``media`` after libyal's "Expert Witness Compression Format version 2" specification."""
    pieces = [media[start : start + CHUNK] for start in range(0, len(media), CHUNK)]
    data = bytearray(b"EVF2\r\n\x81\x00" + struct.pack("<BBHI", 2, 1, 1, 1) + bytes(range(16)))
    previous = 0

    def section(kind: int, body: bytes) -> None:
        nonlocal previous
        padding = -len(body) % 16
        body += bytes(padding)
        data.extend(body)
        descriptor = struct.pack("<IIQQII16s12x", kind, 1, previous, len(body), 64, padding, hashlib.md5(body).digest())
        previous = len(data)
        data.extend(_checked(descriptor))

    def text(tags: str, values: str) -> bytes:
        return zlib.compress(f"\ufeff1\nmain\n{tags}\n{values}\n\n".encode("utf-16-le"))

    section(0x01, text("sn\tmd\tlb\tts\ths\tdc\tdt\tpid\trs\tls\tbp\tph", f"\t\t\t{len(media) // 512}\t\t\tf\t\t\t\t512\t1"))
    section(0x02, text("nm\tcn\ten\tex\tnt\tav\tos\ttt\tat\ttb\tcp\tsb\tgr\twb", f"test\t\t\t\t\t\t\t\t\t{len(pieces)}\t1\t{SECTORS_PER_CHUNK}\t\t"))
    start, stored, entries = len(data), bytearray(), []
    for index, piece in enumerate(pieces):
        compressed = index % 2 == 0
        chunk = bytearray(zlib.compress(piece) if compressed else _checked(piece))
        if index == damaged_chunk:
            chunk[len(chunk) // 2] ^= 0x01
        entries.append(struct.pack("<QII", start + len(stored), len(chunk), 1 if compressed else 2))
        stored += chunk + bytes(-len(chunk) % 16)
    section(0x03, bytes(stored))
    section(0x04, _checked(struct.pack("<QI4x", 0, len(entries))) + bytes(12) + _checked(b"".join(entries)) + bytes(12))
    if read_errors:
        rows = b"".join(struct.pack("<QI4x", *pair) for pair in read_errors)
        section(0x05, _checked(struct.pack("<I12x", len(read_errors))) + bytes(12) + _checked(rows) + bytes(12))
    section(0x08, _checked(hashlib.md5(media).digest()) + bytes(12))
    section(0x0F, b"")
    return bytes(data)
