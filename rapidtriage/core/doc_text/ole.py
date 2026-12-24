"""OLE compound file reader."""

from __future__ import annotations

import struct
from collections.abc import Sequence
from pathlib import Path

from .. import collection_index

OLE_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


# --- OLE2 / CFB reader --------------------------------------------------------


class OleError(ValueError):
    pass


_FREESECT = 0xFFFFFFFF
_MAX_SECT = 0xFFFFFFFA


class OleFile:
    """Minimal read-only Compound File Binary reader (MS-CFB)."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or not data.startswith(OLE_SIGNATURE):
            raise OleError("not an OLE2 compound file")
        self.data = data
        sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise OleError("unsupported OLE sector size")
        self.sector_size = 1 << sector_shift
        self.mini_sector_size = 1 << mini_shift
        num_fat = struct.unpack_from("<I", data, 0x2C)[0]
        first_dir = struct.unpack_from("<I", data, 0x30)[0]
        self.mini_cutoff = struct.unpack_from("<I", data, 0x38)[0]
        first_minifat = struct.unpack_from("<I", data, 0x3C)[0]
        first_difat = struct.unpack_from("<I", data, 0x44)[0]
        num_difat = struct.unpack_from("<I", data, 0x48)[0]
        difat = list(struct.unpack_from("<109I", data, 0x4C))
        sector = first_difat
        difat_sectors: set[int] = set()
        while sector < _MAX_SECT and sector not in difat_sectors and len(difat_sectors) < min(num_difat + 1, 100_000):
            difat_sectors.add(sector)
            raw = self._sector(sector)
            entries = struct.unpack(f"<{self.sector_size // 4}I", raw)
            difat.extend(entries[:-1])
            sector = entries[-1]
        # WHY: a FAT sector is a sector of the file ([MS-CFB] 2.3), so a looping DIFAT chain names at most that many.
        fat_sectors = [item for item in difat if item < _MAX_SECT][: min(num_fat or len(difat), len(data) // self.sector_size)]
        fat_bytes = b"".join(self._sector(item) for item in fat_sectors)
        self.fat = list(struct.unpack(f"<{len(fat_bytes) // 4}I", fat_bytes))
        dir_bytes = self._chain_bytes(first_dir, self.fat, self.sector_size, self._sector)
        self.entries: list[dict[str, object]] = []
        for offset in range(0, len(dir_bytes) - 127, 128):
            raw = dir_bytes[offset : offset + 128]
            name_len = struct.unpack_from("<H", raw, 0x40)[0]
            name = raw[: max(0, name_len - 2)].decode("utf-16le", errors="replace")
            entry_type = raw[0x42]
            left, right, child = struct.unpack_from("<III", raw, 0x44)
            start = struct.unpack_from("<I", raw, 0x74)[0]
            size = struct.unpack_from("<Q", raw, 0x78)[0]
            if self.sector_size == 512:
                size &= 0xFFFFFFFF
            self.entries.append(
                {"name": name, "type": entry_type, "left": left, "right": right, "child": child, "start": start, "size": size}
            )
        if not self.entries:
            raise OleError("empty OLE directory")
        root = self.entries[0]
        self.ministream = self._chain_bytes(int(root["start"]), self.fat, self.sector_size, self._sector)[: int(root["size"])]
        minifat_bytes = self._chain_bytes(first_minifat, self.fat, self.sector_size, self._sector) if first_minifat < _MAX_SECT else b""
        self.minifat = list(struct.unpack(f"<{len(minifat_bytes) // 4}I", minifat_bytes))
        self.paths = self._build_paths()

    def _sector(self, index: int) -> bytes:
        offset = (index + 1) * self.sector_size
        chunk = self.data[offset : offset + self.sector_size]
        if len(chunk) < self.sector_size:
            chunk = chunk.ljust(self.sector_size, b"\x00")
        return chunk

    def _mini_sector(self, index: int) -> bytes:
        offset = index * self.mini_sector_size
        return self.ministream[offset : offset + self.mini_sector_size]

    def _chain_bytes(self, start: int, table: Sequence[int], size: int, reader) -> bytes:  # type: ignore[no-untyped-def]
        chunks: list[bytes] = []
        seen: set[int] = set()
        sector = start
        # WHY: a chain visits each sector of the file at most once; entries past the file's end hold no evidence bytes.
        limit = len(self.data) // size + 1
        while sector < _MAX_SECT and sector < len(table) + 1 and sector not in seen and len(seen) < limit:
            seen.add(sector)
            chunks.append(reader(sector))
            if sector >= len(table):
                break
            sector = table[sector]
        return b"".join(chunks)

    def _build_paths(self) -> dict[str, int]:
        """Path -> directory entry. Every entry belongs to one storage at most ([MS-CFB] 4.1 warns of cyclic trees)."""
        paths: dict[str, int] = {}
        seen: set[int] = set()
        storages = [(int(self.entries[0]["child"]), "", 0)]
        for child, prefix, depth in storages:
            stack = [child]
            while stack:
                current = stack.pop()
                if current >= len(self.entries) or current in seen or current == _FREESECT:
                    continue
                seen.add(current)
                entry = self.entries[current]
                name = str(entry["name"])
                full = f"{prefix}{name}"
                paths[full.lower()] = current
                if entry["type"] == 1 and depth < 32:  # storage
                    storages.append((int(entry["child"]), f"{full}/", depth + 1))
                stack.append(int(entry["left"]))
                stack.append(int(entry["right"]))
        return paths

    def exists(self, path: str) -> bool:
        return path.lower() in self.paths

    def list_streams(self) -> list[str]:
        return sorted(name for name, index in self.paths.items() if self.entries[index]["type"] == 2)

    def read(self, path: str) -> bytes:
        index = self.paths.get(path.lower())
        if index is None:
            raise OleError(f"OLE stream not found: {path}")
        entry = self.entries[index]
        size = int(entry["size"])
        start = int(entry["start"])
        if size < self.mini_cutoff:
            data = self._chain_bytes(start, self.minifat, self.mini_sector_size, self._mini_sector)
        else:
            data = self._chain_bytes(start, self.fat, self.sector_size, self._sector)
        return data[:size]


def read_document_bytes(path: Path) -> bytes:
    with collection_index.open_content(path) as stream:
        return stream.read()


def open_ole(path: Path) -> OleFile:
    return OleFile(read_document_bytes(path))
