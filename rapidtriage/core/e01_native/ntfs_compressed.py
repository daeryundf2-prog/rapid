"""Streams NTFS stored compressed (LZNT1).

Layout as in libfsntfs' NTFS format documentation ("Compressed data"): the runs of a compressed stream are cut into
compression units. A unit without clusters is a hole, one with all its clusters is stored as it is, and one that ends in
a hole holds LZNT1 chunks ([MS-XCA] 2.5) of 4096 decoded bytes each. The whole unit decides: dissect.ntfs stops at the
end of the file and takes a last unit whose stored bytes are as long as the rest of the file for one that is not
compressed, so neither engine reads compressed files its way. Read-only; stdlib only.
"""

from __future__ import annotations

import bisect
from collections.abc import Sequence
from typing import Any

from .media import NativeImageError

CHUNK_BYTES = 4096
# WHY: format: As MAX_READ of the Rust engine: no volume has such a unit, damaged evidence can state one.
MAX_UNIT_BYTES = 256 << 20
_Gap = tuple[int, int]


def _decode_chunk(chunk: bytes) -> bytes:
    """The up to 4096 bytes of one LZNT1 chunk with its header; none when it is damaged."""
    body = chunk[2:]
    if not chunk[1] & 0x80:
        return body if len(body) <= CHUNK_BYTES else b""
    out = bytearray()
    position, end = 0, len(body)
    while position < end:
        tags = body[position]
        position += 1
        if not tags:
            out += body[position : position + 8]
            position += 8
            continue
        for bit in range(8):
            if position >= end:
                break
            if not tags >> bit & 1:
                out.append(body[position])
                position += 1
                continue
            produced = len(out)
            if position + 2 > end or produced > CHUNK_BYTES:
                return b""
            token = body[position] | body[position + 1] << 8
            position += 2
            # WHY: format: The further into the chunk, the more bits of the token say how far back the copy starts.
            length_bits = 12 - max((produced - 1).bit_length() - 4, 0)
            distance, length = (token >> length_bits) + 1, (token & (1 << length_bits) - 1) + 3
            if distance > produced:
                return b""
            source = out[produced - distance : produced - distance + length]
            out += source if distance >= length else (source * (length // distance + 1))[:length]
    return bytes(out) if len(out) <= CHUNK_BYTES else b""


def _decode_unit(stored: bytes, need: int) -> tuple[bytes, list[_Gap]]:
    """The first ``need`` decoded bytes of a unit, zeros where a chunk cannot be decoded, and those ranges."""
    out = bytearray()
    gaps: list[_Gap] = []
    position = 0
    while len(out) < need:
        header = int.from_bytes(stored[position : position + 2], "little")
        end = position + (header & 0xFFF) + 3
        if header & 0x7000 != 0x3000 or end > len(stored):
            break
        chunk = _decode_chunk(stored[position:end])
        if len(chunk) < min(CHUNK_BYTES, need - len(out)):
            gaps.append((len(out) + len(chunk), len(out) + CHUNK_BYTES))
        out += chunk.ljust(CHUNK_BYTES, b"\x00")
        position = end
    if len(out) < need:
        gaps.append((len(out), need))
    return bytes(out[:need].ljust(need, b"\x00")), gaps


class CompressedStream:
    """A compressed ``$DATA`` stream with zeros behind its valid data length.

    Parts that cannot be decoded, or whose clusters the image does not hold, read as zeros and are counted in
    ``undecoded_bytes``; the rest of the file stays at its place."""

    def __init__(
        self, volume: Any, runs: Sequence[tuple[int | None, int]], *, size: int, valid: int, cluster_size: int, unit_clusters: int
    ) -> None:
        self._volume, self._runs = volume, list(runs)
        self._cluster, self._unit_clusters = cluster_size, unit_clusters
        self._unit = cluster_size * unit_clusters
        if self._unit > MAX_UNIT_BYTES:
            raise NativeImageError(f"압축 단위 크기({self._unit}바이트)가 비정상입니다(손상된 NTFS 메타데이터)")
        # WHY: dissect reads the length as a signed number; damaged evidence can state one below zero, and a read of
        # that size takes the rest of the volume.
        if any(count <= 0 for _lcn, count in self._runs):
            raise NativeImageError("압축 파일의 데이터 런 길이가 0 이하입니다(손상된 데이터 런 목록)")
        self._starts: list[int] = []
        self._clusters = 0
        for _lcn, count in self._runs:
            self._starts.append(self._clusters)
            self._clusters += count
        self.size, self.valid, self._position = size, valid, 0
        self.undecoded_bytes = 0
        self.first_undecoded_offset: int | None = None

    def seek(self, offset: int) -> int:
        self._position = offset
        return offset

    def read(self, length: int) -> bytes:
        end = min(self._position + length, self.size)
        out = bytearray()
        while self._position < min(end, self.valid):
            start = self._position - self._position % self._unit
            data, gaps = self._read_unit(start // self._cluster, min(self._unit, self.valid - start))
            stop = min(end, start + len(data))
            for gap_start, gap_end in gaps:
                self._count_gap(max(start + gap_start, self._position), min(start + gap_end, stop))
            out += data[self._position - start : stop - start]
            self._position = stop
        out += bytes(max(end - self._position, 0))
        self._position = max(end, self._position)
        return bytes(out)

    def _count_gap(self, start: int, end: int) -> None:
        if start < end:
            self.undecoded_bytes += end - start
            if self.first_undecoded_offset is None:
                self.first_undecoded_offset = start

    def _read_unit(self, first: int, need: int) -> tuple[bytes, list[_Gap]]:
        """The first ``need`` bytes of the unit at cluster ``first``, and the ranges of them that are not evidence."""
        if first >= self._clusters:
            raise NativeImageError("압축 파일의 데이터 런이 파일 크기보다 짧습니다")
        stored = bytearray()
        gaps: list[_Gap] = []
        compressed = False
        index, position, last = bisect.bisect_right(self._starts, first) - 1, first, first + self._unit_clusters
        while position < last and index < len(self._runs):
            lcn, count = self._runs[index]
            used = min(self._starts[index] + count, last) - position
            if lcn is None:
                compressed = True
            elif lcn < 0:
                raise NativeImageError("압축 파일의 데이터 런이 볼륨 밖을 가리킵니다(손상된 데이터 런 목록)")
            else:
                size = used * self._cluster
                self._volume.seek((lcn + position - self._starts[index]) * self._cluster)
                piece = self._volume.read(size)
                if len(piece) < size:
                    gaps.append((len(stored) + len(piece), len(stored) + size))
                stored += piece.ljust(size, b"\x00")
            position += used
            index += 1
        if not stored:
            return bytes(need), []
        if compressed:
            # WHY: LZNT1 chunks have no fixed place, so nothing behind bytes the image lacks can be decoded.
            return _decode_unit(bytes(stored[: gaps[0][0]] if gaps else stored), need)
        if len(stored) < need:
            gaps.append((len(stored), need))
        return bytes(stored[:need].ljust(need, b"\x00")), gaps
