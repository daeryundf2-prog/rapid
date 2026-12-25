"""The NTFS metadata streams ``$MFT``, ``$UsnJrnl:$J`` and ``$LogFile`` read without external tools.

Works on the volume ``ntfs_volume_facts`` opens (MFT record 0 already followed). Layout: MFT record,
attribute, attribute list and runlist as in libfsntfs' NTFS format documentation; the valid data
length of a non-resident attribute as in [MS-FSCC] 2.4.49. Read-only; stdlib only.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ..ntfs_unalloc import NtfsUnallocError
from ..ntfs_volume import apply_fixups, ntfs_name
from .media import NativeImageError
from .ntfs_compressed import CompressedStream
from .ntfs_volume_facts import (
    _ATTR_ATTRIBUTE_LIST,
    _ATTR_DATA,
    _ATTR_FILE_NAME,
    _COPY_BYTES,
    _MAX_ATTRIBUTE_LIST_BYTES,
    NtfsVolumeFacts,
    _Attribute,
    record_attributes,
)

MFT_RECORD = 0
LOGFILE_RECORD = 2
ROOT_RECORD = 5
EXTEND_RECORD = 11
FIRST_USER_RECORD = 24
USN_JOURNAL_NAME = "$UsnJrnl"
_RECORD_NUMBER_MASK = 0xFFFF_FFFF_FFFF
_DOS_NAMESPACE = 2
_MAX_PATH_DEPTH = 256
UNKNOWN_PARENT = "?"


@dataclass(frozen=True)
class NtfsStream:
    """A ``$DATA`` stream: its bytes when resident, else its runs in file order."""

    size: int
    valid_size: int
    content: bytes | None
    runs: tuple[tuple[int | None, int], ...]
    unit_clusters: int = 0
    """Clusters per compression unit; 0 for a stream that is not compressed."""


def _file_names(attributes: list[_Attribute]) -> Iterator[tuple[int, str]]:
    """``(parent record, name)`` of every ``$FILE_NAME``."""
    for attribute in attributes:
        if attribute.type_code == _ATTR_FILE_NAME and attribute.resident:
            value = attribute.value()
            if len(value) >= 66:
                name = ntfs_name(value[66 : 66 + 2 * value[64]])
                yield int.from_bytes(value[:6], "little"), name


def written_runs(attribute: _Attribute, cluster_size: int, end: int | None = None) -> Iterator[tuple[int, int]]:
    """``(first cluster, count)`` stored by a non-resident ``attribute``, up to cluster ``end`` of its stream.

    WHY: clusters behind the valid data length were given to the file but still hold what was there before."""
    try:
        runs = attribute.runs()
    except NtfsUnallocError:
        return
    position = attribute.first_cluster()
    if end is None and position == 0:
        unit = 1 << attribute.raw[0x22]
        end = -(-attribute.valid_data_length() // (cluster_size * unit)) * unit
    for lcn, count in runs:
        used = count if end is None else min(count, end - position)
        position += count
        if lcn is not None and used > 0:
            yield lcn, used


class NtfsMetadataStreams(NtfsVolumeFacts):
    """Opens and copies single streams of the volume by MFT record number."""

    def record(self, number: int) -> list[_Attribute]:
        record = apply_fixups(self.read_mft(number * self.record_size, self.record_size))
        if record is None:
            raise NativeImageError(f"MFT 레코드 #{number}가 올바른 FILE 레코드가 아닙니다")
        return list(record_attributes(record))

    def whole_record(self, number: int) -> list[_Attribute]:
        """The attributes of MFT record ``number`` and of all its extension records."""
        attributes = self.record(number)
        listing = next((a for a in attributes if a.type_code == _ATTR_ATTRIBUTE_LIST), None)
        if listing is not None:
            size = min(listing.data_size(), _MAX_ATTRIBUTE_LIST_BYTES)
            content = listing.value() if listing.resident else self._read_runs(listing.runs(), 0, size)
            for extension in sorted(self._extension_records(content) - {number}):
                attributes += self.record(extension)
        return attributes

    def _data_parts(self, number: int, name: str) -> list[_Attribute]:
        """The ``$DATA`` attributes of the stream ``name`` in MFT record ``number`` and its extension records."""
        attributes = self.record(number)
        listing = next((a for a in attributes if a.type_code == _ATTR_ATTRIBUTE_LIST), None)
        if listing is not None:
            size = min(listing.data_size(), _MAX_ATTRIBUTE_LIST_BYTES)
            content = listing.value() if listing.resident else self._read_runs(listing.runs(), 0, size)
            for extension in sorted(self._extension_records(content, name) - {number}):
                attributes += self.record(extension)
        return [a for a in attributes if a.type_code == _ATTR_DATA and a.name() == name]

    def content_clusters(self, number: int) -> tuple[list[tuple[int, int]], bool]:
        """``(first cluster, count)`` that the content of MFT record ``number`` is read from, none when resident, and
        whether the first of them holds the first byte of the file (a sparse file can start with a hole)."""
        parts = sorted((a for a in self._data_parts(number, "") if not a.resident), key=lambda part: part.first_cluster())
        if not parts:
            return [], False
        first = parts[0]
        unit = 1 << first.raw[0x22]  # WHY: format: a compressed stream is stored in units of this many clusters.
        end = -(-min(first.data_size(), first.valid_data_length()) // (self.cluster_size * unit)) * unit
        runs = [run for part in parts for run in written_runs(part, self.cluster_size, end)]
        pieces = first.runs()
        return runs, not first.first_cluster() and bool(pieces) and pieces[0][0] is not None

    def open_stream(self, number: int, name: str = "") -> NtfsStream | None:
        """The ``$DATA`` stream ``name`` of MFT record ``number``, or ``None`` when it has none."""
        parts = self._data_parts(number, name)
        resident = next((a for a in parts if a.resident), None)
        if resident is not None:
            value = resident.value()
            return NtfsStream(len(value), len(value), value, ())
        if not parts:
            return None
        parts.sort(key=lambda part: part.first_cluster())
        first, runs, next_vcn = parts[0], [], 0
        for part in parts:
            if part.first_cluster() != next_vcn:
                raise NativeImageError(f"MFT 레코드 #{number}의 스트림 조각이 이어지지 않습니다(확장 레코드 손상)")
            pieces = part.runs()
            runs += pieces
            next_vcn += sum(count for _lcn, count in pieces)
        valid = self._mft_valid if number == MFT_RECORD and not name else first.valid_data_length()
        unit_clusters = 1 << first.raw[0x22] if first.raw[0x0C] else 0
        return NtfsStream(first.data_size(), valid, None, tuple(runs), unit_clusters)

    def cluster_bytes(self, stream: NtfsStream, limit: int) -> bytes:
        """The first ``limit`` bytes the clusters of ``stream`` hold, also behind its valid data length."""
        size = min(stream.size, limit)
        return stream.content[:size] if stream.content is not None else self._read_runs(list(stream.runs), 0, size)

    @staticmethod
    def _extension_records(listing: bytes, name: str | None = None) -> set[int]:
        """The records ``listing`` names for the ``$DATA`` stream ``name``, or for every attribute."""
        found: set[int] = set()
        offset = 0
        while offset + 26 <= len(listing):
            type_code, length, name_length, name_offset = struct.unpack_from("<IHBB", listing, offset)
            if length < 26:
                break
            entry_name = listing[offset + name_offset : offset + name_offset + 2 * name_length]
            if name is None or (type_code == _ATTR_DATA and ntfs_name(entry_name) == name):
                found.add(int.from_bytes(listing[offset + 16 : offset + 22], "little"))
            offset += length
        return found

    def iter_records(self, *, deleted: bool = False, damaged: list[int] | None = None) -> Iterator[tuple[int, bytes]]:
        """``(record number, record)`` of every readable ``FILE`` record in use, or of every ``deleted`` one.

        ``damaged`` receives the numbers of those that cannot be read."""
        step = max(_COPY_BYTES // self.record_size, 1) * self.record_size
        for start in range(0, self.mft_size, step):
            chunk = self.read_mft(start, step)
            for offset in range(0, len(chunk) - self.record_size + 1, self.record_size):
                raw = chunk[offset : offset + self.record_size]
                if raw[:4] == b"FILE" and (not raw[0x16] & 1) == deleted:
                    record = apply_fixups(raw)
                    if record is not None:
                        yield (start + offset) // self.record_size, record
                    elif damaged is not None:
                        damaged.append((start + offset) // self.record_size)

    def path_of(self, attributes: list[_Attribute]) -> str:
        """Path of a record from its Win32 name up to the root; ``?`` stands for a parent that is gone."""
        parts: list[str] = []
        for _ in range(_MAX_PATH_DEPTH):
            names = [a.value() for a in attributes if a.type_code == _ATTR_FILE_NAME and a.resident and len(a.value()) >= 66]
            if not names:
                break
            value = min(names, key=lambda item: item[65] == _DOS_NAMESPACE)
            parts.append(ntfs_name(value[66 : 66 + 2 * value[64]]))
            parent, sequence = int.from_bytes(value[:6], "little"), int.from_bytes(value[6:8], "little")
            if parent == ROOT_RECORD:
                return "/".join(reversed(parts))
            record = apply_fixups(self.read_mft(parent * self.record_size, self.record_size))
            if record is None or int.from_bytes(record[0x10:0x12], "little") != sequence:
                break
            attributes = list(record_attributes(record))
        return "/".join([UNKNOWN_PARENT, *reversed(parts)])

    def find_usn_journal(self) -> int | None:
        """Record number of ``$Extend\\$UsnJrnl``, found by its name so that a damaged index does not hide it."""
        needle = USN_JOURNAL_NAME.encode("utf-16-le")
        step = max(_COPY_BYTES // self.record_size, 1) * self.record_size
        for start in range(0, self.mft_size, step):
            chunk = self.read_mft(start, step)
            position = chunk.find(needle)
            while position >= 0:
                slot = position // self.record_size
                record = apply_fixups(chunk[slot * self.record_size : (slot + 1) * self.record_size])
                in_use = record is not None and record[0x16] & 1
                if in_use and (EXTEND_RECORD, USN_JOURNAL_NAME) in _file_names(list(record_attributes(record))):
                    base = int.from_bytes(record[0x20:0x26], "little") & _RECORD_NUMBER_MASK
                    return base or start // self.record_size + slot
                position = chunk.find(needle, (slot + 1) * self.record_size)
        return None

    def copy_stream(self, stream: NtfsStream, out_path: Path, *, skip_holes: bool = False) -> dict[str, object]:
        """Write ``stream`` to ``out_path`` and return its manifest entry.

        ``skip_holes`` leaves the unallocated ranges out and names how many bytes come before the first
        stored one. ``incomplete_reason`` says why the copy is shorter than the stream."""
        out_path.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        written, leading_hole, incomplete = 0, None, ""
        with out_path.open("wb") as target:
            for offset, piece in self._pieces(stream, skip_holes):
                if isinstance(piece, str):
                    incomplete = piece
                    break
                if leading_hole is None:
                    leading_hole = offset
                target.write(piece)
                digest.update(piece)
                written += len(piece)
        entry: dict[str, object] = {
            "path": str(out_path),
            "size_bytes": written,
            "sha256": digest.hexdigest(),
            "extraction_mode": "native-sparse-holes-omitted" if skip_holes else "native-full-stream",
        }
        if skip_holes:
            entry.update(stream_size_bytes=stream.size, first_stored_offset=leading_hole or 0)
        if incomplete:
            entry["incomplete_reason"] = incomplete
        return entry

    def _pieces(self, stream: NtfsStream, skip_holes: bool) -> Iterator[tuple[int, bytes | str]]:
        """``(stream offset, bytes)`` in order; a reason instead of the bytes ends an unreadable stream."""
        if stream.content is not None:
            yield 0, stream.content
            return
        if stream.unit_clusters:
            yield from self._decoded_pieces(stream)
            return
        offset = 0
        for lcn, count in stream.runs:
            end = min(offset + count * self.cluster_size, stream.size)
            if lcn is None and skip_holes:
                offset = max(offset, end)
                continue
            start, base = offset, 0 if lcn is None else lcn * self.cluster_size
            if lcn is not None and (lcn < 0 or (self._volume_bytes and base + end - start > self._volume_bytes)):
                yield offset, "데이터 런이 볼륨 밖을 가리킵니다"
                return
            while offset < end:
                size = min(_COPY_BYTES, end - offset)
                stored = 0 if lcn is None else min(size, max(stream.valid_size - offset, 0))
                data = self._read_volume(base + offset - start, stored) if stored else b""
                if data or not stored:
                    whole = len(data) == stored
                    yield offset, data + bytes(size - stored if whole else 0)
                if len(data) < stored:
                    yield offset + len(data), "이미지가 스트림 끝보다 먼저 끝났습니다"
                    return
                offset += size
        if offset < stream.size:
            yield offset, "데이터 런이 스트림 크기보다 짧습니다"

    def _decoded_pieces(self, stream: NtfsStream) -> Iterator[tuple[int, bytes | str]]:
        """``_pieces`` of a compressed stream."""
        source = CompressedStream(
            self._reader, stream.runs, size=stream.size, valid=min(stream.valid_size, stream.size),
            cluster_size=self.cluster_size, unit_clusters=stream.unit_clusters,
        )
        for offset in range(0, stream.size, _COPY_BYTES):
            data = source.read(_COPY_BYTES)
            damaged = source.first_undecoded_offset
            if damaged is not None:
                yield offset, data[: damaged - offset]
                yield damaged, "압축 자료를 풀지 못했습니다(손상되었거나 이미지에 없음)"
                return
            yield offset, data
