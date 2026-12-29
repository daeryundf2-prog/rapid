"""OLE compound file reader ([MS-CFB]): allocation tables and directory in memory, streams read run by run."""

from __future__ import annotations

import io
import struct
from array import array
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import BinaryIO, NamedTuple

from .. import collection_index
from .decoding import CUT_SHORT_NOTE, DAMAGED_START_NOTE

OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
STORAGE, STREAM = 1, 2
MAX_STORAGE_DEPTH = 64
LISTED_PROBLEMS = 20
_END_OF_CHAIN = 0xFFFFFFFE
_FREESECT = 0xFFFFFFFF
_MAX_SECT = 0xFFFFFFFA
_RUN_BYTES = 1024 * 1024


class OleError(ValueError):
    """An OLE file whose structure is damaged."""

    text_status = "error"


class NotOleError(OleError):
    """Content of another kind."""

    text_status = "unsupported"


def is_blank(head: bytes) -> bool:
    """Whether the first bytes of a file are missing or all zero: its content was not kept, whatever its name says."""
    return not head.strip(b"\0")


class OleEntry(NamedTuple):
    name: str
    kind: int
    left: int
    right: int
    child: int
    start: int
    size: int


class OleFile:
    """Read-only compound file; ``problems`` names the damaged structures it was opened without."""

    def __init__(self, source: bytes | BinaryIO) -> None:
        self._source: BinaryIO = io.BytesIO(source) if isinstance(source, bytes) else source
        self.length = self._source.seek(0, 2)
        self.problems: list[str] = []
        header = self.read_at(0, 512)
        if len(header) < 512 or not header.startswith(OLE_SIGNATURE):
            raise (OleError if header.startswith(OLE_SIGNATURE) or is_blank(header) else NotOleError)("not an OLE2 compound file")
        sector_shift, mini_shift = struct.unpack_from("<HH", header, 0x1E)
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise OleError("unsupported OLE sector size")
        self.sector_size = 1 << sector_shift
        self.mini_sector_size = 1 << mini_shift
        self._sector_count = max(0, -(-self.length // self.sector_size) - 1)
        fat_count, first_directory = struct.unpack_from("<II", header, 0x2C)
        self.mini_cutoff, first_minifat, _minifat_count, first_difat, difat_count = struct.unpack_from("<5I", header, 0x38)
        self.fat = self._read_fat(list(struct.unpack_from("<109I", header, 0x4C)), fat_count, first_difat, difat_count)
        self.entries = self._read_directory(first_directory)
        self._minifat = self._table(self._structure(first_minifat, "작은 섹터 표")) if first_minifat < _MAX_SECT else array("I")
        self._mini_sectors = self._chain(self.entries[0].start, "작은 스트림 영역") if self._minifat else array("I")
        self.paths: dict[str, int] = {}
        self._members: dict[int, dict[str, int]] = {}
        self._link()

    @property
    def cut_short(self) -> bool:
        """Whether the allocation table gives sectors past the end of the file a use."""
        return any(use != _FREESECT for use in self.fat[self._sector_count :])

    def read_at(self, offset: int, size: int) -> bytes:
        self._source.seek(offset)
        return self._source.read(size)

    def _note(self, text: str) -> None:
        if len(self.problems) < LISTED_PROBLEMS and text not in self.problems:
            self.problems.append(text)

    @staticmethod
    def _table(data: bytes) -> array[int]:
        table = array("I")
        table.frombytes(data[: len(data) // 4 * 4])
        return table

    def _sector(self, index: int) -> bytes:
        """One sector of a table or of the directory; the part past the end of the file reads as unused."""
        return self.read_at((index + 1) * self.sector_size, self.sector_size).ljust(self.sector_size, b"\xff")

    def _read_fat(self, difat: list[int], fat_count: int, first_difat: int, difat_count: int) -> array[int]:
        sector, seen = first_difat, set()
        while sector < _MAX_SECT and len(seen) < difat_count:
            if sector in seen or sector >= self._sector_count:
                self._note("섹터 할당 표의 목록이 끊김")
                break
            seen.add(sector)
            *entries, sector = self._table(self._sector(sector))
            difat.extend(entries)
        sectors = [item for item in difat if item < _MAX_SECT][: fat_count or None]
        # WHY: a FAT of this format has one 4-byte entry per sector; more sectors than that describe nothing.
        del sectors[-(-self._sector_count * 4 // self.sector_size) + 1 :]
        fat = array("I")
        for item in sectors:
            if item >= self._sector_count:
                self._note("섹터 할당 표가 파일 밖에 있음")
            fat.frombytes(self._sector(item))
        return fat

    def _walk(self, start: int, table: Sequence[int]) -> Iterator[int]:
        """Sector numbers of a chain; raises :class:`OleError` where it loops or leaves the table."""
        seen = bytearray(len(table) // 8 + 1)
        sector = start
        while sector != _END_OF_CHAIN:
            if sector >= len(table):
                raise OleError("섹터 사슬이 파일 밖을 가리킴")
            if seen[sector >> 3] >> (sector & 7) & 1:
                raise OleError("섹터 사슬이 되돌아감")
            seen[sector >> 3] |= 1 << (sector & 7)
            yield sector
            sector = table[sector]

    def _chain(self, start: int, what: str) -> array[int]:
        """The sectors of a structure, up to where its chain breaks (noted)."""
        found = array("I")
        try:
            for sector in self._walk(start, self.fat):
                found.append(sector)
        except OleError as exc:
            self._note(f"{what}: {exc}")
        return found

    def _structure(self, start: int, what: str) -> bytes:
        return b"".join(map(self._sector, self._chain(start, what)))

    def _read_directory(self, start: int) -> list[OleEntry]:
        data = self._structure(start, "디렉터리")
        entries: list[OleEntry] = []
        for offset in range(0, len(data) - 127, 128):
            name_length, kind = struct.unpack_from("<HB", data, offset + 0x40)
            left, right, child = struct.unpack_from("<III", data, offset + 0x44)
            first, size = struct.unpack_from("<IQ", data, offset + 0x74)
            name = data[offset : offset + min(64, max(0, name_length - 2))].decode("utf-16le", errors="replace")
            if self.sector_size == 512:
                size &= 0xFFFFFFFF
            entries.append(OleEntry(name, kind, left, right, child, first, size))
        if not entries:
            raise OleError("empty OLE directory")
        return entries

    def _link(self) -> None:
        """Fill ``paths`` and the members of every storage; an entry belongs to the first storage that reaches it."""
        seen = bytearray(len(self.entries))
        seen[0] = 1
        storages = [(0, "", 0)]
        while storages:
            storage, prefix, depth = storages.pop()
            members = self._members[storage] = {}
            nodes = [self.entries[storage].child]
            while nodes:
                index = nodes.pop()
                if index == _FREESECT:
                    continue
                if index >= len(self.entries) or seen[index]:
                    self._note("디렉터리 항목의 연결이 손상됨")
                    continue
                seen[index] = 1
                entry = self.entries[index]
                nodes += (entry.left, entry.right)
                if entry.kind not in (STORAGE, STREAM):
                    self._note("디렉터리 항목의 종류가 손상됨")
                    continue
                name = entry.name.lower()
                members.setdefault(name, index)
                self.paths.setdefault(f"{prefix}{name}", index)
                if entry.kind == STORAGE and depth < MAX_STORAGE_DEPTH:
                    storages.append((index, f"{prefix}{name}/", depth + 1))
                elif entry.kind == STORAGE:
                    self._note(f"{MAX_STORAGE_DEPTH}단계보다 깊은 저장소는 읽지 않음")
        lost = [entry.name for entry, known in zip(self.entries, seen) if entry.kind in (STORAGE, STREAM) and not known]
        if lost:
            self._note(f"디렉터리에서 이어지지 않는 항목 {len(lost):,}개({', '.join(lost[:3])})")

    def members(self, storage: int = 0) -> dict[str, int]:
        """``lower-case name -> entry index`` of the direct children of a storage (0: the root)."""
        return self._members.get(storage, {})

    def exists(self, path: str) -> bool:
        return path.lower() in self.paths

    def list_streams(self) -> list[str]:
        return sorted(name for name, index in self.paths.items() if self.entries[index].kind == STREAM)

    def read(self, path: str) -> bytes:
        """The bytes of a stream; a damaged one gives what is stored before the damage."""
        index = self.paths.get(path.lower())
        if index is None:
            raise OleError(f"OLE stream not found: {path}")
        blocks: list[bytes] = []
        try:
            blocks.extend(OleStream(self, index))
        except OleError:
            pass
        return b"".join(blocks)

    def offsets(self, entry: OleEntry) -> tuple[Iterator[int], int]:
        """``(file offset of every allocation unit of a stream, unit size)``."""
        if entry.size >= self.mini_cutoff:
            return ((sector + 1) * self.sector_size for sector in self._walk(entry.start, self.fat)), self.sector_size
        return self._mini_offsets(entry.start), self.mini_sector_size

    def _mini_offsets(self, start: int) -> Iterator[int]:
        per_sector = self.sector_size // self.mini_sector_size
        for unit in self._walk(start, self._minifat):
            position, rest = divmod(unit, per_sector)
            if position >= len(self._mini_sectors):
                raise OleError("작은 스트림 영역의 끝을 넘음")
            yield (self._mini_sectors[position] + 1) * self.sector_size + rest * self.mini_sector_size


class OleStream:
    """The bytes of one stream, read from the file as they are iterated."""

    def __init__(self, ole: OleFile, index: int) -> None:
        self._ole = ole
        self._entry = ole.entries[index]
        self.size = self._entry.size

    def __iter__(self) -> Iterator[bytes]:
        """Blocks of up to 1 MiB; a damaged stream raises :class:`OleError` after the bytes before the damage."""
        if not self.size:
            return
        offsets, unit = self._ole.offsets(self._entry)
        left, start, held = self.size, 0, 0
        broken: OleError | None = None
        while held < left:
            try:
                offset = next(offsets, None)
            except OleError as exc:
                broken = exc
                break
            if offset is None:
                break
            if held and (offset != start + held or held >= _RUN_BYTES):
                yield from self._run(start, held)
                left, held = left - held, 0
            if not held:
                start = offset
            held += unit
        if held:
            yield from self._run(start, min(held, left))
        if held < left:
            raise broken or OleError(f"{self.size:,}바이트 중 {self.size - left + held:,}바이트에서 끝남")

    def _run(self, start: int, size: int) -> Iterator[bytes]:
        data = self._ole.read_at(start, size)
        yield data
        if len(data) < size:
            raise OleError(f"파일이 {size - len(data):,}바이트 모자람")

    def read(self, limit: int) -> bytes:
        if self.size > limit:
            raise OleError(f"읽기 한도 {limit:,}바이트를 넘음")
        return b"".join(self)


def read_document_bytes(path: Path) -> bytes:
    with collection_index.open_content(path) as stream:
        return stream.read()


def ole_damage(path: Path) -> str:
    """How the compound file at ``path`` is damaged so that text can be missing, in Korean; empty for any other file."""
    data = read_document_bytes(path)
    # WHY: format: no document format starts with zeros, so such a file lost its first bytes.
    if data and not any(data[:512]):
        return DAMAGED_START_NOTE
    try:
        return CUT_SHORT_NOTE if data.startswith(OLE_SIGNATURE) and OleFile(data).cut_short else ""
    except OleError:
        return DAMAGED_START_NOTE


def open_ole(path: Path) -> OleFile:
    return OleFile(read_document_bytes(path))
