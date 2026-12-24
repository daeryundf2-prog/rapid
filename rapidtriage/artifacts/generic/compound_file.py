"""Bounded reader of the OLE compound file (CFB) container."""

from __future__ import annotations

import mmap
import struct
from collections.abc import Sequence

CFB_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
CFB_MAX_REGULAR = 0xFFFFFFFA


class CompoundFileError(ValueError):
    pass


class CompoundFile:
    """Minimal read-only OLE2 / Compound File Binary reader (FAT, miniFAT, directory)."""

    def __init__(self, data: bytes | mmap.mmap) -> None:
        if len(data) < 512 or bytes(data[:8]) != CFB_MAGIC:
            raise CompoundFileError("not a compound file")
        self.data = data
        major = struct.unpack_from("<H", data, 0x1A)[0]
        sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if sector_shift not in (9, 12) or mini_shift != 6:
            raise CompoundFileError("unsupported sector size")
        self.major_version = major
        self.sector_size = 1 << sector_shift
        self.mini_sector_size = 1 << mini_shift
        self.mini_cutoff = struct.unpack_from("<I", data, 0x38)[0] or 4096
        first_dir = struct.unpack_from("<I", data, 0x30)[0]
        first_minifat = struct.unpack_from("<I", data, 0x3C)[0]
        minifat_count = struct.unpack_from("<I", data, 0x40)[0]
        first_difat = struct.unpack_from("<I", data, 0x44)[0]
        difat_count = struct.unpack_from("<I", data, 0x48)[0]
        self.sector_count = max(0, (len(data) - self.sector_size) // self.sector_size + 1)
        fat_sectors = [sid for sid in struct.unpack_from("<109I", data, 0x4C) if sid <= CFB_MAX_REGULAR]
        per_sector = self.sector_size // 4
        sid = first_difat
        seen: set[int] = set()
        while sid <= CFB_MAX_REGULAR and sid not in seen and len(seen) < max(difat_count, 1) + 1:
            seen.add(sid)
            block = self.sector(sid)
            if len(block) < self.sector_size:
                break
            entries = struct.unpack_from(f"<{per_sector}I", block, 0)
            fat_sectors.extend(entry for entry in entries[:-1] if entry <= CFB_MAX_REGULAR)
            sid = entries[-1]
        fat: list[int] = []
        for fat_sid in fat_sectors:
            block = self.sector(fat_sid)
            if len(block) < self.sector_size:
                continue
            fat.extend(struct.unpack_from(f"<{per_sector}I", block, 0))
        self.fat = fat
        directory = self.read_chain(first_dir, self.fat, regular=True)
        self.entries: list[dict[str, object]] = []
        for offset in range(0, len(directory) - 127, 128):
            self.entries.append(self.parse_entry(directory[offset : offset + 128]))
        if not self.entries or self.entries[0].get("type") != 5:
            raise CompoundFileError("missing root entry")
        self.minifat: list[int] = []
        if minifat_count and first_minifat <= CFB_MAX_REGULAR:
            raw = self.read_chain(first_minifat, self.fat, regular=True)
            self.minifat = list(struct.unpack_from(f"<{len(raw) // 4}I", raw, 0))
        root = self.entries[0]
        self.mini_stream = self.read_chain(int(root["start"]), self.fat, regular=True)
        self.paths = self.build_paths()

    def sector(self, sid: int) -> bytes:
        offset = (sid + 1) * self.sector_size
        return bytes(self.data[offset : offset + self.sector_size])

    def read_chain(self, start: int, table: Sequence[int], *, regular: bool, size: int | None = None) -> bytes:
        chunks: list[bytes] = []
        seen: set[int] = set()
        sid = start
        unit = self.sector_size if regular else self.mini_sector_size
        while sid <= CFB_MAX_REGULAR and sid < len(table) and sid not in seen:
            seen.add(sid)
            if regular:
                chunks.append(self.sector(sid))
            else:
                offset = sid * unit
                chunks.append(self.mini_stream[offset : offset + unit])
            sid = table[sid]
            if size is not None and len(chunks) * unit >= size:
                break
        blob = b"".join(chunks)
        return blob if size is None else blob[:size]

    def parse_entry(self, raw: bytes) -> dict[str, object]:
        name_length = struct.unpack_from("<H", raw, 0x40)[0]
        name = raw[: max(0, min(64, name_length) - 2)].decode("utf-16le", errors="replace")
        size = struct.unpack_from("<Q", raw, 0x78)[0]
        if self.major_version == 3:
            size &= 0xFFFFFFFF
        return {
            "name": name,
            "type": raw[0x42],
            "left": struct.unpack_from("<I", raw, 0x44)[0],
            "right": struct.unpack_from("<I", raw, 0x48)[0],
            "child": struct.unpack_from("<I", raw, 0x4C)[0],
            "created": struct.unpack_from("<Q", raw, 0x64)[0],
            "modified": struct.unpack_from("<Q", raw, 0x6C)[0],
            "start": struct.unpack_from("<I", raw, 0x74)[0],
            "size": size,
        }

    def build_paths(self) -> dict[str, int]:
        paths: dict[str, int] = {}
        stack: list[tuple[int, str]] = [(int(self.entries[0]["child"]), "")]
        visited: set[int] = set()
        while stack:
            index, prefix = stack.pop()
            if index > CFB_MAX_REGULAR or index >= len(self.entries) or index in visited:
                continue
            visited.add(index)
            entry = self.entries[index]
            path = f"{prefix}{entry['name']}"
            paths.setdefault(path, index)
            stack.append((int(entry["left"]), prefix))
            stack.append((int(entry["right"]), prefix))
            if entry["type"] == 1:
                stack.append((int(entry["child"]), path + "/"))
        return paths

    def has_stream(self, name: str) -> bool:
        index = self.paths.get(name)
        return index is not None and self.entries[index]["type"] == 2

    def stream_size(self, name: str) -> int:
        """Bytes the directory states for a stream; ``read_stream`` gives fewer when its sector chain ends early."""
        return int(self.entries[self.paths[name]]["size"]) if self.has_stream(name) else 0

    def read_stream(self, name: str) -> bytes | None:
        index = self.paths.get(name)
        if index is None:
            return None
        entry = self.entries[index]
        if entry["type"] != 2:
            return None
        size = int(entry["size"])
        if size < self.mini_cutoff:
            return self.read_chain(int(entry["start"]), self.minifat, regular=False, size=size)
        return self.read_chain(int(entry["start"]), self.fat, regular=True, size=size)
