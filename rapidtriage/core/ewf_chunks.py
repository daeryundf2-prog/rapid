"""What an EWF segment set says about its own damage: chunk checksums and acquisition read errors.

libewf returns zeros for a chunk whose checksum or compressed stream does not hold and pyewf does not
report it, so the chunk is read again here. Formats: libyal, "Expert Witness Compression Format"
(.E01: ``table``, ``error2``) and "... version 2" (.Ex01: sector table, error table). Read-only; stdlib only.
"""

from __future__ import annotations

import bz2
import hashlib
import itertools
import struct
import zlib
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, NamedTuple

SectorRange = tuple[int, int]

_V1_SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
_V2_SIGNATURE = b"EVF2\r\n\x81\x00"
_V1_DESCRIPTOR = 76
_V2_DESCRIPTOR = 64
_V1_COMPRESSED = 0x8000_0000
_V2_SECTOR_DATA, _V2_SECTOR_TABLE, _V2_ERROR_TABLE = 0x03, 0x04, 0x05
_V2_STORED_HASHES = (0x08, 0x09)
_V2_ENCRYPTED = 0x02
_V2_COMPRESSED, _V2_PATTERN_FILL = 0x01, 0x04
_MAX_TABLE_ENTRIES = 1 << 24
_MAX_ERROR_ENTRIES = 1 << 20
_TABLES_IN_MEMORY = 8
_MAX_STRUCTURE_SECTION = 64 << 20


class EwfDamageError(ValueError):
    """A part of the segment set's own structure that cannot be read."""


class _Table(NamedTuple):
    version: int
    first_chunk: int
    count: int
    segment: int
    base: int
    entry_offsets: tuple[int, ...]
    data_end: int
    compression: int


def _checked(data: bytes) -> bytes:
    """``data`` without its closing Adler-32."""
    if len(data) < 4 or zlib.adler32(data[:-4]) != int.from_bytes(data[-4:], "little"):
        raise EwfDamageError("checksum mismatch")
    return data[:-4]


def merged_ranges(ranges: Iterable[SectorRange]) -> list[SectorRange]:
    """Sorted ``(start, count)`` ranges, those that touch or overlap joined."""
    merged: list[SectorRange] = []
    for start, count in sorted(ranges):
        if count <= 0:
            continue
        if merged and start <= sum(merged[-1]):
            first = merged[-1][0]
            merged[-1] = (first, max(sum(merged[-1]), start + count) - first)
        else:
            merged.append((start, count))
    return merged


class EwfContainer:
    """Chunk tables and acquisition errors of ``segments``; ``problem`` says why a part is unknown."""

    def __init__(self, segments: Sequence[Path], *, max_sections: int | None = None) -> None:
        self._segments = [Path(path) for path in segments]
        self._sections_left = max_sections
        self._tables: list[_Table] = []
        self._chunks = 0
        self._open_file: tuple[int, BinaryIO] | None = None
        self._entries = lru_cache(maxsize=_TABLES_IN_MEMORY)(self._read_entries)
        self.problem = ""
        errors: list[SectorRange] = []
        for index, path in enumerate(self._segments):
            try:
                signature = self._read(index, 0, 8)
                if signature == _V1_SIGNATURE:
                    errors += self._parse_v1(index)
                elif signature == _V2_SIGNATURE:
                    errors += self._parse_v2(index)
                else:
                    raise EwfDamageError("not an EWF segment file")
            except (OSError, EwfDamageError) as exc:
                self.problem = self.problem or f"{path.name}: {exc}"
        self._tables.sort(key=lambda table: table.first_chunk)
        self._starts = [table.first_chunk for table in self._tables]
        self.acquisition_errors = merged_ranges(errors)

    def close(self) -> None:
        if self._open_file is not None:
            self._open_file[1].close()
            self._open_file = None

    def _read(self, segment: int, offset: int, size: int) -> bytes:
        if self._open_file is None or self._open_file[0] != segment:
            self.close()
            self._open_file = (segment, self._segments[segment].open("rb"))
        handle = self._open_file[1]
        handle.seek(offset)
        return handle.read(size)

    def _next_section(self) -> None:
        if self._sections_left is not None:
            if self._sections_left <= 0:
                raise EwfDamageError("the section list is longer than this quick look reads")
            self._sections_left -= 1

    def _parse_v1(self, segment: int) -> list[SectorRange]:
        errors: list[SectorRange] = []
        offset, sectors_end, primary = 13, 0, None
        while True:
            self._next_section()
            descriptor = self._read(segment, offset, _V1_DESCRIPTOR)
            if len(descriptor) < _V1_DESCRIPTOR:
                raise EwfDamageError("the section list ends before its last section")
            kind, following, size = struct.unpack_from("<16sQQ", _checked(descriptor))
            kind = kind.rstrip(b"\0")
            body = offset + _V1_DESCRIPTOR
            if kind in (b"done", b"next"):
                return errors
            if kind == b"sectors":
                sectors_end = offset + size
            elif kind == b"table":
                primary = self._add_v1_table(segment, body, sectors_end or offset + size)
                sectors_end = 0
            elif kind == b"table2" and primary is not None:
                table = self._tables[primary]
                self._tables[primary] = table._replace(entry_offsets=(*table.entry_offsets, body + 24))
            elif kind == b"error2":
                errors += self._error_entries(segment, body, header=520, entry="<II")
            if following <= offset:
                raise EwfDamageError("the section list does not go forward")
            offset = following

    def _add_v1_table(self, segment: int, body: int, data_end: int) -> int | None:
        count, base = struct.unpack_from("<I4xQ", _checked(self._read(segment, body, 24)))
        if count > _MAX_TABLE_ENTRIES:
            raise EwfDamageError("the chunk table states too many entries")
        if self.problem:
            return None  # WHY: EWF version 1 tables carry no chunk number, so none is known behind a lost table.
        self._tables.append(_Table(1, self._chunks, count, segment, base, (body + 24,), data_end, 1))
        self._chunks += count
        return len(self._tables) - 1

    def _parse_v2(self, segment: int) -> list[SectorRange]:
        compression = int.from_bytes(self._read(segment, 10, 2), "little")
        errors: list[SectorRange] = []
        offset = self._segments[segment].stat().st_size - _V2_DESCRIPTOR
        while offset > 0:
            self._next_section()
            descriptor = _checked(self._read(segment, offset, _V2_DESCRIPTOR))
            kind, flags, previous, size = struct.unpack_from("<IIQQ", descriptor)
            body = offset - size
            if kind in (_V2_SECTOR_TABLE, _V2_ERROR_TABLE) and flags & _V2_ENCRYPTED:
                raise EwfDamageError("the container is encrypted")
            if kind == _V2_SECTOR_TABLE:
                first, count = struct.unpack_from("<QI", _checked(self._read(segment, body, 20)))
                if count > _MAX_TABLE_ENTRIES:
                    raise EwfDamageError("the chunk table states too many entries")
                self._tables.append(_Table(2, first, count, segment, 0, (body + 32,), 0, compression))
            elif kind == _V2_ERROR_TABLE:
                errors += self._error_entries(segment, body, header=20, entry="<QII", padding=12)
            if previous >= offset:
                raise EwfDamageError("the section list does not go backward")
            offset = previous
        return errors

    def _error_entries(self, segment: int, body: int, *, header: int, entry: str, padding: int = 0) -> list[SectorRange]:
        count = int.from_bytes(_checked(self._read(segment, body, header))[:4], "little")
        if count > _MAX_ERROR_ENTRIES:
            raise EwfDamageError("the list of acquisition errors states too many entries")
        data = _checked(self._read(segment, body + header + padding, count * struct.calcsize(entry) + 4))
        return [(fields[0], fields[1]) for fields in struct.iter_unpack(entry, data)]

    def _read_entries(self, number: int) -> bytes | None:
        table = self._tables[number]
        width = 16 if table.version == 2 else 4
        for offset in table.entry_offsets:
            try:
                return _checked(self._read(table.segment, offset, table.count * width + 4))
            except EwfDamageError:
                continue
        return None

    def chunk_intact(self, chunk: int, size: int) -> bool | None:
        """Whether the stored bytes of ``chunk`` give ``size`` bytes with a valid checksum; None when unknown."""
        number = bisect_right(self._starts, chunk) - 1
        if number < 0 or chunk >= self._tables[number].first_chunk + self._tables[number].count:
            return None
        table = self._tables[number]
        try:
            entries = self._entries(number)
            if entries is None:
                return None
            index = chunk - table.first_chunk
            if table.version == 2:
                offset, stored_size, flags = struct.unpack_from("<QII", entries, index * 16)
                if flags & _V2_COMPRESSED and flags & _V2_PATTERN_FILL:
                    return True
                compressed = bool(flags & _V2_COMPRESSED)
            else:
                value = int.from_bytes(entries[index * 4 : index * 4 + 4], "little")
                compressed = bool(value & _V1_COMPRESSED)
                offset = table.base + (value & ~_V1_COMPRESSED)
                end = table.data_end
                if index + 1 < table.count:
                    end = table.base + (int.from_bytes(entries[index * 4 + 4 : index * 4 + 8], "little") & ~_V1_COMPRESSED)
                stored_size = end - offset
                if stored_size <= 0:
                    return None  # WHY: EnCase 6.7 format, segment over 2 GiB: the entry does not name the chunk's place.
            stored = self._read(table.segment, offset, min(stored_size, 2 * size + 4096))
        except OSError:
            return None
        return self._holds(stored, size, compressed, table.compression)

    @staticmethod
    def _holds(stored: bytes, size: int, compressed: bool, method: int) -> bool:
        if not compressed:
            # WHY: EWF: writers store the last chunk with the media's last bytes or padded to a whole chunk.
            return any(
                length >= size and zlib.adler32(stored[:length]) == int.from_bytes(stored[length : length + 4], "little")
                for length in {size, len(stored) - 4}
            )
        reader = bz2.BZ2Decompressor() if method == 2 else zlib.decompressobj()
        try:
            data = reader.decompress(stored)
        except (zlib.error, OSError):
            return False
        return reader.eof and len(data) >= size


class ChunkDamageLog:
    """Notes which chunks of a media read came back as zeros because the container is damaged there."""

    def __init__(self, segments: Sequence[Path], *, chunk_size: int, media_size: int, sector_size: int) -> None:
        self._segments = segments
        self._chunk_size, self._media_size, self._sector_size = chunk_size, media_size, sector_size
        self._zeros = bytes(chunk_size)
        self._seen = bytearray(media_size // chunk_size // 8 + 1)
        self._container: EwfContainer | None = None
        self._damaged: set[int] = set()
        self._sectors: tuple[int, list[SectorRange]] = (0, [])
        self.unknown_chunks = 0

    @property
    def container(self) -> EwfContainer:
        if self._container is None:
            self._container = EwfContainer(self._segments)
        return self._container

    def close(self) -> None:
        if self._container is not None:
            self._container.close()

    def note(self, position: int, data: bytes) -> None:
        """Check the chunks of ``data``, read at ``position``, that hold nothing but zeros."""
        if not data:
            return
        size, end = self._chunk_size, position + len(data)
        for chunk in range(position // size, (end - 1) // size + 1):
            if self._seen[chunk >> 3] & 1 << (chunk & 7):
                continue
            first, last = max(position, chunk * size) - position, min(end, (chunk + 1) * size) - position
            if data[first] or data[last - 1] or data[first:last] != self._zeros[: last - first]:
                continue
            self._seen[chunk >> 3] |= 1 << (chunk & 7)
            intact = self.container.chunk_intact(chunk, min(size, self._media_size - chunk * size))
            if intact is None:
                self.unknown_chunks += 1
            elif not intact:
                self._damaged.add(chunk)

    def damaged_sectors(self) -> list[SectorRange]:
        if self._sectors[0] != len(self._damaged):
            per_chunk = self._chunk_size // self._sector_size
            last = self._media_size // self._sector_size
            ranges = merged_ranges((chunk * per_chunk, min(per_chunk, last - chunk * per_chunk)) for chunk in self._damaged)
            self._sectors = len(self._damaged), ranges
        return self._sectors[1]


def overlap(ranges: Iterable[SectorRange], start: int, count: int) -> int:
    """How many of the ``count`` units from ``start`` lie in ``ranges``."""
    return sum(max(0, min(first + length, start + count) - max(first, start)) for first, length in ranges)


def acquisition_error_facts(segments: Sequence[Path], *, max_sections: int | None = None) -> dict[str, object]:
    """Sectors the acquisition could not read (zeros in the image), from the last segment file."""
    container = EwfContainer(segments[-1:], max_sections=max_sections)
    container.close()
    return acquisition_error_rows(container)


def acquisition_error_rows(container: EwfContainer) -> dict[str, object]:
    return {
        "acquisition_error_sector_count": sector_total(container.acquisition_errors),
        "acquisition_error_ranges": sector_range_rows(container.acquisition_errors),
        "acquisition_error_problem": container.problem,
    }


def damaged_chunk_rows(log: ChunkDamageLog) -> dict[str, object]:
    damaged = log.damaged_sectors()
    return {
        "damaged_sector_count": sector_total(damaged),
        "damaged_sector_ranges": sector_range_rows(damaged),
        "unverified_zero_chunk_count": log.unknown_chunks,
    }


def sector_range_rows(ranges: Sequence[SectorRange], *, limit: int = 1000) -> list[dict[str, int]]:
    return [{"start_sector": start, "sector_count": count} for start, count in itertools.islice(ranges, limit)]


def sector_total(ranges: Iterable[SectorRange]) -> int:
    return sum(count for _start, count in ranges)


def structure_digest(segments: Sequence[Path], *, tick: Callable[[], None] = lambda: None) -> dict[str, object]:
    """``{"sha256", "stored_hash", "read_bytes"}`` over everything an EWF set holds beside its sector data.

    That is the headers, the volume, every section descriptor, the chunk tables and the hash the acquisition tool stored. The tables
    hold the place, so also the stored length, of every chunk. WHY: evidence: this is not a hash of the evidence: sector data that
    was changed in place, with a chunk of the same length, leaves it equal. Raises ``OSError`` or :class:`EwfDamageError`."""
    digest, read_bytes, stored = hashlib.sha256(), 0, False
    for path in segments:
        with Path(path).open("rb") as handle:
            signature = handle.read(8)
            if signature not in (_V1_SIGNATURE, _V2_SIGNATURE):
                raise EwfDamageError("not an EWF segment file")
            for kind, start, size in (_sections_v1 if signature == _V1_SIGNATURE else _sections_v2)(handle):
                tick()
                if size > _MAX_STRUCTURE_SECTION:
                    raise EwfDamageError("a section beside the sector data is too large to read")
                handle.seek(start)
                data = handle.read(size)
                if len(data) != size:
                    raise EwfDamageError("a section ends outside its segment file")
                digest.update(len(data).to_bytes(8, "little") + data)
                read_bytes += len(data)
                stored = stored or kind in (b"hash", b"digest", *_V2_STORED_HASHES)
    return {"sha256": digest.hexdigest(), "stored_hash": stored, "read_bytes": read_bytes}


def _sections_v1(handle: BinaryIO) -> Iterator[tuple[object, int, int]]:
    """``(kind, offset, size)`` of the file header, of every section descriptor and of every section but the sector data."""
    length = handle.seek(0, 2)
    yield "file header", 0, 13
    offset = 13
    while True:
        handle.seek(offset)
        descriptor = handle.read(_V1_DESCRIPTOR)
        if len(descriptor) < _V1_DESCRIPTOR:
            raise EwfDamageError("the section list ends before its last section")
        name, following = struct.unpack_from("<16sQ", _checked(descriptor))
        kind = name.rstrip(b"\0")
        yield "descriptor", offset, _V1_DESCRIPTOR
        if kind in (b"done", b"next"):
            return
        if following > length:
            raise EwfDamageError("a section starts outside its segment file")
        if following <= offset:
            raise EwfDamageError("the section list does not go forward")
        body, size = offset + _V1_DESCRIPTOR, following - offset - _V1_DESCRIPTOR
        if kind == b"table":
            handle.seek(body)
            entries = int.from_bytes(_checked(handle.read(24))[:4], "little")
            # WHY: EWF: the first writers put the sector data behind the entries of the table section.
            size = min(size, 24 + 4 * entries + 4)
        if kind != b"sectors":
            yield kind, body, size
        offset = following


def _sections_v2(handle: BinaryIO) -> Iterator[tuple[object, int, int]]:
    """:func:`_sections_v1` for version 2, whose section list goes back from the end of the file."""
    yield "file header", 0, 32
    offset = handle.seek(0, 2) - _V2_DESCRIPTOR
    while offset > 0:
        handle.seek(offset)
        descriptor = _checked(handle.read(_V2_DESCRIPTOR))
        kind, _flags, previous, size = struct.unpack_from("<IIQQ", descriptor)
        yield "descriptor", offset, _V2_DESCRIPTOR
        if kind != _V2_SECTOR_DATA and size:
            if size > offset:
                raise EwfDamageError("a section starts before its segment file")
            yield kind, offset - size, size
        if previous >= offset:
            raise EwfDamageError("the section list does not go backward")
        offset = previous
