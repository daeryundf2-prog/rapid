"""Native regf hive readers (Python and Rust engines) and the free-cell walk."""

from __future__ import annotations

import re
import struct
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path

from ....core.unread_evidence import note_damaged_start
from ..._shared import (
    decode_utf16le_string,
    read_or_map_source,
    read_u16,
    read_u32,
    read_u64,
)
from ..registry_depth import RegistryValueMap
from ..registry_engine import load_registry_extension, registry_engine_status
from .cells import (
    align_registry_cell_size,
    decode_registry_cell_name,
    is_plausible_registry_cell_name,
    parse_registry_nk_cell,
    parse_registry_vk_cell,
    registry_hbin_offset_for_cell,
)
from .constants import (
    HIVE_BIN_BASE_OFFSET,
    HIVE_BIN_HEADER_SIZE,
    REG_QWORD,
    REGF_BIG_DATA_SEGMENT_SIZE,
    REGF_KEY_COMP_NAME,
    REGF_MAX_SUBKEY_LIST_DEPTH,
    REGF_VALUE_COMP_NAME,
    REGISTRY_HBIN_SIGNATURE,
    REGISTRY_HIVE_SIGNATURE,
)
from .values import (
    decode_native_registry_name,
    decode_registry_value_data,
    extract_utf16le_strings,
    filetime_to_iso_ticks,
)

CELL_SIGNATURE_RE = re.compile(rb"[nv]k")

# ---------------------------------------------------------------------------
# Native regf reader: full nk/vk/lf/lh/li/ri/db walk over a memory-mapped hive.
#
# The reader follows the live key tree from the base-block root cell, so key and
# value counts equal what a dedicated hive parser reports (no read or cell cap).
# Names honour the KEY_COMP_NAME / VALUE_COMP_NAME flags (Latin-1 when set,
# UTF-16LE otherwise -- Korean key names are UTF-16LE). Transaction logs are
# never replayed; ``registry_transaction_log_evidence`` discloses newer log
# sequences instead.
# ---------------------------------------------------------------------------


def registry_base_block_checksum(header: bytes) -> int:
    """XOR-32 of the first 508 bytes of a base block; 0 is stored as 1 and 0xFFFFFFFF as 0xFFFFFFFE."""
    checksum = 0
    for (word,) in struct.iter_unpack("<I", header[:508]):
        checksum ^= word
    return {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum)


def parse_registry_hive_header(header: bytes) -> dict[str, object]:
    """Fields of a base block; the hive is dirty when its last write did not end or its checksum is wrong."""
    valid = header.startswith(REGISTRY_HIVE_SIGNATURE)
    sequence_primary = read_u32(header, 4)
    sequence_secondary = read_u32(header, 8)
    timestamp = filetime_to_iso_ticks(read_u64(header, 12))
    major = read_u32(header, 20)
    minor = read_u32(header, 24)
    hive_type = read_u32(header, 28)
    format_version = read_u32(header, 32)
    root_cell_offset = read_u32(header, 36)
    hbin_data_size = read_u32(header, 40)
    clustering_factor = read_u32(header, 44)
    embedded_name = decode_utf16le_string(header[48:112])
    checksum = read_u32(header, 508)
    checksum_valid = len(header) >= 512 and checksum == registry_base_block_checksum(header)
    return {
        "regf_valid": valid,
        "sequence_primary": sequence_primary,
        "sequence_secondary": sequence_secondary,
        "dirty": valid and (sequence_primary != sequence_secondary or not checksum_valid),
        "last_written_at": timestamp,
        "major_version": major,
        "minor_version": minor,
        "hive_type": hive_type,
        "format_version": format_version,
        "root_cell_offset": root_cell_offset,
        "hbin_data_size": hbin_data_size,
        "clustering_factor": clustering_factor,
        "embedded_name": embedded_name,
        "base_block_checksum": checksum,
        "base_block_checksum_valid": checksum_valid,
    }


class NativeRegistryKey:
    __slots__ = (
        "allocated",
        "flags",
        "last_written_filetime",
        "name",
        "name_encoding",
        "offset",
        "parent_offset",
        "subkey_count",
        "subkey_list_offset",
        "value_count",
        "value_list_offset",
    )

    def __init__(self, **fields: object) -> None:
        for slot in self.__slots__:
            setattr(self, slot, fields.get(slot))

    @property
    def last_written_at(self) -> str:
        return filetime_to_iso_ticks(self.last_written_filetime)


class NativeRegistryValue:
    __slots__ = (
        "allocated",
        "data_offset",
        "data_size",
        "flags",
        "inline",
        "name",
        "name_encoding",
        "offset",
        "value_type",
    )

    def __init__(self, **fields: object) -> None:
        for slot in self.__slots__:
            setattr(self, slot, fields.get(slot))


class NativeRegistryHive:
    """Read-only regf reader over ``mmap`` (bytes for in-memory blobs).

    ``open``/``from_bytes`` return a :class:`RustRegistryHive` when the Rust engine is selected
    (``RAPIDTRIAGE_REGISTRY_ENGINE``, default ``auto``, see ``registry_engine.py``); ``engine_status`` records
    the requested/active engine and any fallback notice."""

    def __init__(self, data: object, *, path: Path | None = None, handle: object = None) -> None:
        self._data = data
        self._handle = handle
        self.path = path
        self.size = len(data)  # type: ignore[arg-type]
        self.header = parse_registry_hive_header(bytes(data[:4096]))  # type: ignore[index]
        hbin_size = int(self.header.get("hbin_data_size") or 0)
        self.hbin_end = min(self.size, HIVE_BIN_BASE_OFFSET + hbin_size) if hbin_size else self.size
        self.minor_version = int(self.header.get("minor_version") or 0)
        self.errors: Counter[str] = Counter()
        self._root: NativeRegistryKey | None = None
        self.engine_status: dict[str, str] = {"requested": "python", "active": "python", "notice_ko": ""}

    @classmethod
    def _create(cls, data: object, *, path: Path | None = None, handle: object = None) -> NativeRegistryHive:
        status = registry_engine_status()
        native = load_registry_extension()[0] if status["active"] == "rust" else None
        hive = (
            RustRegistryHive(data, path=path, handle=handle, native=native)
            if native is not None
            else cls(data, path=path, handle=handle)
        )
        hive.engine_status = status
        return hive

    @classmethod
    def open(cls, path: Path) -> NativeRegistryHive | None:
        try:
            handle = path.open("rb")
        except OSError:
            return None
        try:
            head = handle.read(4096)
            if len(head) < 512 or not head.startswith(REGISTRY_HIVE_SIGNATURE):
                handle.close()
                if head:
                    note_damaged_start(path)
                return None
            handle.seek(0)
            try:
                data: object = read_or_map_source(path, handle)
            except (OSError, ValueError):
                data = handle.read()
        except OSError:
            handle.close()
            return None
        return cls._create(data, path=path, handle=handle)

    @classmethod
    def from_bytes(cls, blob: bytes) -> NativeRegistryHive | None:
        if len(blob) < 512 or not blob.startswith(REGISTRY_HIVE_SIGNATURE):
            return None
        return cls._create(blob)

    def close(self) -> None:
        closer = getattr(self._data, "close", None)
        if callable(closer):
            closer()
        if self._handle is not None:
            self._handle.close()  # type: ignore[attr-defined]
            self._handle = None

    def __enter__(self) -> NativeRegistryHive:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # -- primitive reads -------------------------------------------------
    def _u16(self, offset: int) -> int:
        return int.from_bytes(self._data[offset : offset + 2], "little")  # type: ignore[index]

    def _u32(self, offset: int) -> int:
        return int.from_bytes(self._data[offset : offset + 4], "little")  # type: ignore[index]

    def _u64(self, offset: int) -> int:
        return int.from_bytes(self._data[offset : offset + 8], "little")  # type: ignore[index]

    def _cell(self, relative_offset: int) -> tuple[int, int, bool] | None:
        """Return (data_start, data_length, allocated) for a cell, or None."""
        if relative_offset in (0, 0xFFFFFFFF):
            return None
        if relative_offset % 8:
            self.errors["misaligned-cell-offset"] += 1
            return None
        offset = HIVE_BIN_BASE_OFFSET + relative_offset
        if offset + 8 > self.hbin_end:
            self.errors["cell-offset-out-of-bounds"] += 1
            return None
        raw_size = int.from_bytes(self._data[offset : offset + 4], "little", signed=True)  # type: ignore[index]
        size = abs(raw_size)
        if size < 8 or offset + size > self.hbin_end:
            self.errors["cell-size-invalid"] += 1
            return None
        if raw_size > 0:
            self.errors["free-cell-referenced"] += 1
        return offset + 4, size - 4, raw_size < 0

    # -- keys -------------------------------------------------------------
    @property
    def root(self) -> NativeRegistryKey | None:
        if self._root is None:
            self._root = self.key_at(int(self.header.get("root_cell_offset") or 0))
        return self._root

    def key_at(self, relative_offset: int) -> NativeRegistryKey | None:
        cell = self._cell(relative_offset)
        if cell is None:
            return None
        start, length, allocated = cell
        if length < 76 or self._data[start : start + 2] != b"nk":  # type: ignore[index]
            self.errors["nk-signature-mismatch"] += 1
            return None
        flags = self._u16(start + 2)
        name_length = self._u16(start + 72)
        raw_name = bytes(self._data[start + 76 : start + 76 + min(name_length, length - 76)])  # type: ignore[index]
        name, encoding = decode_native_registry_name(raw_name, compressed=bool(flags & REGF_KEY_COMP_NAME))
        return NativeRegistryKey(
            offset=relative_offset,
            name=name,
            name_encoding=encoding,
            flags=flags,
            last_written_filetime=self._u64(start + 4),
            parent_offset=self._u32(start + 16),
            subkey_count=self._u32(start + 20),
            subkey_list_offset=self._u32(start + 28),
            value_count=self._u32(start + 36),
            value_list_offset=self._u32(start + 40),
            allocated=allocated,
        )

    def _subkey_offsets(self, list_offset: int, depth: int = 0) -> list[int]:
        if depth > REGF_MAX_SUBKEY_LIST_DEPTH:
            self.errors["subkey-list-depth-exceeded"] += 1
            return []
        cell = self._cell(list_offset)
        if cell is None:
            return []
        start, length, _allocated = cell
        signature = bytes(self._data[start : start + 2])  # type: ignore[index]
        count = self._u16(start + 2)
        offsets: list[int] = []
        if signature in (b"lf", b"lh"):
            for index in range(min(count, (length - 4) // 8)):
                offsets.append(self._u32(start + 4 + index * 8))
        elif signature == b"li":
            for index in range(min(count, (length - 4) // 4)):
                offsets.append(self._u32(start + 4 + index * 4))
        elif signature == b"ri":
            for index in range(min(count, (length - 4) // 4)):
                offsets.extend(self._subkey_offsets(self._u32(start + 4 + index * 4), depth + 1))
        else:
            self.errors["subkey-list-signature-unknown"] += 1
        return offsets

    def subkeys(self, key: NativeRegistryKey) -> list[NativeRegistryKey]:
        if not key.subkey_count:
            return []
        children: list[NativeRegistryKey] = []
        for offset in self._subkey_offsets(int(key.subkey_list_offset or 0)):
            child = self.key_at(offset)
            if child is not None:
                children.append(child)
        if len(children) != key.subkey_count:
            self.errors["subkey-count-mismatch"] += 1
        return children

    def subkey(self, key: NativeRegistryKey, name: str) -> NativeRegistryKey | None:
        wanted = name.casefold()
        for child in self.subkeys(key):
            if str(child.name).casefold() == wanted:
                return child
        return None

    def open_key(self, relative_path: str, *, start: NativeRegistryKey | None = None) -> NativeRegistryKey | None:
        current = start or self.root
        for part in [segment for segment in relative_path.replace("/", "\\").split("\\") if segment]:
            if current is None:
                return None
            current = self.subkey(current, part)
        return current

    def iter_keys(
        self,
        start: NativeRegistryKey | None = None,
        components: tuple[str, ...] = (),
    ) -> Iterable[tuple[tuple[str, ...], NativeRegistryKey]]:
        """Depth-first walk yielding (root-relative name components, key)."""
        first = start or self.root
        if first is None:
            return
        visited: set[int] = set()
        stack: list[tuple[tuple[str, ...], NativeRegistryKey]] = [(components, first)]
        while stack:
            parts, key = stack.pop()
            offset = int(key.offset or 0)
            if offset in visited:
                self.errors["key-cycle-skipped"] += 1
                continue
            visited.add(offset)
            yield parts, key
            children = self.subkeys(key)
            for child in reversed(children):
                stack.append(((*parts, str(child.name)), child))

    # -- values -----------------------------------------------------------
    def values(self, key: NativeRegistryKey) -> list[NativeRegistryValue]:
        count = int(key.value_count or 0)
        if not count:
            return []
        cell = self._cell(int(key.value_list_offset or 0))
        if cell is None:
            return []
        start, length, _allocated = cell
        if count > length // 4:
            self.errors["value-list-truncated"] += 1
        result: list[NativeRegistryValue] = []
        for index in range(min(count, length // 4)):
            value = self.value_at(self._u32(start + index * 4))
            if value is not None:
                result.append(value)
        return result

    def value_at(self, relative_offset: int) -> NativeRegistryValue | None:
        cell = self._cell(relative_offset)
        if cell is None:
            return None
        start, length, allocated = cell
        if length < 20 or self._data[start : start + 2] != b"vk":  # type: ignore[index]
            self.errors["vk-signature-mismatch"] += 1
            return None
        name_length = self._u16(start + 2)
        raw_size = self._u32(start + 4)
        flags = self._u16(start + 16)
        raw_name = bytes(self._data[start + 20 : start + 20 + min(name_length, length - 20)])  # type: ignore[index]
        name, encoding = decode_native_registry_name(raw_name, compressed=bool(flags & REGF_VALUE_COMP_NAME))
        return NativeRegistryValue(
            offset=relative_offset,
            name=name,
            name_encoding=encoding,
            value_type=self._u32(start + 12),
            data_size=raw_size & 0x7FFFFFFF,
            data_offset=self._u32(start + 8),
            inline=bool(raw_size & 0x80000000),
            flags=flags,
            allocated=allocated,
        )

    def value(self, key: NativeRegistryKey, name: str) -> NativeRegistryValue | None:
        wanted = name.casefold()
        for value in self.values(key):
            if str(value.name).casefold() == wanted:
                return value
        return None

    def cell_allocated(self, relative_offset: int) -> bool | None:
        """Allocation state of a referenced cell (negative size = allocated); None when it cannot be
        resolved. A read-only probe: records no walk errors."""
        if relative_offset in (0, 0xFFFFFFFF) or relative_offset % 8:
            return None
        offset = HIVE_BIN_BASE_OFFSET + relative_offset
        if offset + 8 > self.hbin_end:
            return None
        raw_size = int.from_bytes(self._data[offset : offset + 4], "little", signed=True)  # type: ignore[index]
        if abs(raw_size) < 8 or offset + abs(raw_size) > self.hbin_end:
            return None
        return raw_size < 0

    def value_data_allocated(self, value: NativeRegistryValue) -> bool | None:
        """Allocation state of a value's data cell(s) (big-data list and segments included); None for
        inline/empty data or an unresolvable cell."""
        size = int(value.data_size or 0)
        if value.inline or size <= 0:
            return None
        data_offset = int(value.data_offset or 0)
        state = self.cell_allocated(data_offset)
        if not state:
            return state
        start = HIVE_BIN_BASE_OFFSET + data_offset + 4
        if size > REGF_BIG_DATA_SEGMENT_SIZE and self.minor_version >= 4 and self._data[start : start + 2] == b"db":  # type: ignore[index]
            list_offset = self._u32(start + 4)
            list_state = self.cell_allocated(list_offset)
            if not list_state:
                return list_state
            list_start = HIVE_BIN_BASE_OFFSET + list_offset + 4
            for index in range(self._u16(start + 2)):
                segment = self.cell_allocated(self._u32(list_start + index * 4))
                if not segment:
                    return segment
        return True

    def value_bytes(self, value: NativeRegistryValue) -> bytes:
        size = int(value.data_size or 0)
        if value.inline:
            return int(value.data_offset or 0).to_bytes(4, "little")[: min(size, 4)]
        if size <= 0:
            return b""
        cell = self._cell(int(value.data_offset or 0))
        if cell is None:
            return b""
        start, length, _allocated = cell
        if (
            size > REGF_BIG_DATA_SEGMENT_SIZE
            and self.minor_version >= 4
            and self._data[start : start + 2] == b"db"  # type: ignore[index]
        ):
            segment_count = self._u16(start + 2)
            list_cell = self._cell(self._u32(start + 4))
            if list_cell is None:
                return b""
            list_start, list_length, _ = list_cell
            parts: list[bytes] = []
            remaining = size
            for index in range(min(segment_count, list_length // 4)):
                segment = self._cell(self._u32(list_start + index * 4))
                if segment is None:
                    self.errors["big-data-segment-missing"] += 1
                    break
                segment_start, segment_length, _ = segment
                take = min(remaining, segment_length, REGF_BIG_DATA_SEGMENT_SIZE)
                parts.append(bytes(self._data[segment_start : segment_start + take]))  # type: ignore[index]
                remaining -= take
                if remaining <= 0:
                    break
            if remaining > 0:
                self.errors["value-data-truncated"] += 1
            return b"".join(parts)
        if size > length:
            self.errors["value-data-truncated"] += 1
        return bytes(self._data[start : start + min(size, length)])  # type: ignore[index]

    def value_data(self, value: NativeRegistryValue) -> object:
        return decode_registry_value_data(int(value.value_type or 0), self.value_bytes(value))

    def values_dict(self, key: NativeRegistryKey) -> RegistryValueMap:
        return RegistryValueMap((str(value.name), self.value_data(value)) for value in self.values(key))

    def utf16le_strings(self, scan_end: int) -> list[str]:
        """String pivot over the first ``scan_end`` bytes (``extract_utf16le_strings``)."""
        return extract_utf16le_strings(bytes(self._data[:scan_end]))  # type: ignore[index]


class RustRegistryHive(NativeRegistryHive):
    """``NativeRegistryHive`` whose cell reads run in the ``rapid_registry_native`` extension.

    The extension reads the same buffer with the geometry computed above and records walk errors
    into this hive's ``errors`` Counter, so every consumer sees identical keys, values, errors
    and rows (``tests/test_registry_rust_differential.py``). Keys and values are the extension's
    ``NativeRegistryKey``/``NativeRegistryValue`` objects with the same attributes."""

    def __init__(self, data: object, *, path: Path | None = None, handle: object = None, native: object) -> None:
        super().__init__(data, path=path, handle=handle)
        self._native = native.RegistryReader(  # type: ignore[attr-defined]
            data, self.errors, self.hbin_end, self.minor_version, int(self.header.get("root_cell_offset") or 0)
        )

    def close(self) -> None:
        self._native.close()  # releases the buffer before the mmap closes
        super().close()

    def key_at(self, relative_offset: int) -> NativeRegistryKey | None:
        return self._native.key_at(relative_offset)

    def subkeys(self, key: NativeRegistryKey) -> list[NativeRegistryKey]:
        return self._native.subkeys(key)

    def subkey(self, key: NativeRegistryKey, name: str) -> NativeRegistryKey | None:
        return self._native.subkey(key, name)

    def open_key(self, relative_path: str, *, start: NativeRegistryKey | None = None) -> NativeRegistryKey | None:
        return self._native.open_key(relative_path, start or self.root)

    def iter_keys(
        self,
        start: NativeRegistryKey | None = None,
        components: tuple[str, ...] = (),
    ) -> Iterable[tuple[tuple[str, ...], NativeRegistryKey]]:
        first = start or self.root
        if first is None:
            return
        yield from self._native.iter_keys(first, tuple(components))

    def values(self, key: NativeRegistryKey) -> list[NativeRegistryValue]:
        return self._native.values(key)

    def value_at(self, relative_offset: int) -> NativeRegistryValue | None:
        return self._native.value_at(relative_offset)

    def value(self, key: NativeRegistryKey, name: str) -> NativeRegistryValue | None:
        return self._native.value(key, name)

    def cell_allocated(self, relative_offset: int) -> bool | None:
        return self._native.cell_allocated(relative_offset)

    def value_data_allocated(self, value: NativeRegistryValue) -> bool | None:
        return self._native.value_data_allocated(value)

    def value_bytes(self, value: NativeRegistryValue) -> bytes:
        return self._native.value_bytes(value)

    def value_data(self, value: NativeRegistryValue) -> object:
        return self._native.value_data(value)

    def values_dict(self, key: NativeRegistryKey) -> RegistryValueMap:
        return RegistryValueMap(self._native.value_items(key))

    def utf16le_strings(self, scan_end: int) -> list[str]:
        return self._native.utf16le_strings(scan_end)


def iter_merged_free_cells(data: bytes, start: int, end: int) -> Iterator[tuple[int, int]]:
    """``(offset, size)`` of the old nk/vk cells inside the free cell ``data[start:end]``, its first cell excepted.

    A freed cell is joined with its free neighbours: only the first size field is rewritten, the header of the
    others stays in the free space. A cell counts when its size, name and time or value type are valid. The search
    goes on right after the record, not after its size: that size can itself cover neighbours it was joined with.
    """
    position = start + 8
    for match in CELL_SIGNATURE_RE.finditer(data, start + 12, end):
        cell = match.start() - 4
        if cell < position or (cell - start) % 8:
            continue
        size = abs(int.from_bytes(data[cell : cell + 4], "little", signed=True))
        fixed = 80 if match[0] == b"nk" else 24
        if size < fixed or size % 8 or cell + size > end:
            continue
        name_length = read_u16(data, cell + (76 if fixed == 80 else 6))
        if fixed + name_length > size:
            continue
        name_bytes = bytes(data[cell + fixed : cell + fixed + name_length])
        if fixed == 80:
            compressed = bool(read_u16(data, cell + 6) & REGF_KEY_COMP_NAME)
            valid = bool(filetime_to_iso_ticks(read_u64(data, cell + 8)))
        else:
            compressed = bool(read_u16(data, cell + 20) & REGF_VALUE_COMP_NAME)
            valid = read_u32(data, cell + 16) <= REG_QWORD
        plausible = is_plausible_registry_cell_name(decode_registry_cell_name(name_bytes, compressed=compressed)[0])
        if valid and (plausible or (fixed == 24 and not name_length)):
            yield cell, size
            position = cell + align_registry_cell_size(fixed + name_length)


def iter_registry_free_cell_candidates(hive: NativeRegistryHive) -> tuple[list[dict[str, object]], dict[str, int]]:
    """hbin walk over the whole hive; returns free nk/vk cells (no cap) and allocator stats."""
    if isinstance(hive, RustRegistryHive):
        return hive._native.free_cell_candidates()
    data = hive._data
    candidates: list[dict[str, object]] = []
    stats: Counter[str] = Counter()
    offset = HIVE_BIN_BASE_OFFSET
    end = hive.hbin_end
    while offset + HIVE_BIN_HEADER_SIZE <= end:
        if data[offset : offset + 4] != REGISTRY_HBIN_SIGNATURE:  # type: ignore[index]
            stats["hbin-signature-gap"] += 1
            offset += 4096
            continue
        hbin_size = int.from_bytes(data[offset + 8 : offset + 12], "little")  # type: ignore[index]
        if hbin_size < 4096 or hbin_size % 4096:
            stats["hbin-size-invalid"] += 1
            offset += 4096
            continue
        stats["hbin_count"] += 1
        hbin_end = min(end, offset + hbin_size)
        stats["hbin_walked_bytes"] += hbin_end - offset
        cursor = offset + HIVE_BIN_HEADER_SIZE
        while cursor + 8 <= hbin_end:
            raw_size = int.from_bytes(data[cursor : cursor + 4], "little", signed=True)  # type: ignore[index]
            size = abs(raw_size)
            if size < 8 or cursor + size > hbin_end:
                stats["cell-walk-break"] += 1
                if any(data[cursor:hbin_end]):  # type: ignore[index]  # zeros hold no cell to miss
                    if not stats["cell-walk-unread-hbins"]:
                        stats["cell-walk-first-unread-offset"] = cursor
                    stats["cell-walk-unread-hbins"] += 1
                    stats["cell-walk-unread-bytes"] += hbin_end - cursor
                break
            signature = bytes(data[cursor + 4 : cursor + 6])  # type: ignore[index]
            if signature == b"nk":
                stats["allocated_nk" if raw_size < 0 else "free_nk"] += 1
            elif signature == b"vk":
                stats["allocated_vk" if raw_size < 0 else "free_vk"] += 1
            cells = [(cursor, size, "hbin-walk")] if raw_size > 0 and signature in (b"nk", b"vk") else []
            if raw_size > 0:
                merged = iter_merged_free_cells(data, cursor, cursor + size)  # type: ignore[arg-type]
                cells.extend((start, length, "merged-free-cell") for start, length in merged)
            for cell_offset, cell_size, scan_method in cells:
                cell = bytes(data[cell_offset : cell_offset + cell_size])  # type: ignore[index]
                is_key = cell[4:6] == b"nk"
                if is_key:
                    candidate = parse_registry_nk_cell(cell, 0, 4, cell_size, cell_size)
                else:
                    candidate = parse_registry_vk_cell(cell, 0, 4, cell_size, cell_size, allow_default=True)
                if candidate is None:
                    continue
                candidate["cell_offset"] = cell_offset
                candidate["cell_relative_offset"] = cell_offset - HIVE_BIN_BASE_OFFSET
                candidate["cell_scan_method"] = scan_method
                candidate["hbin_offset"] = offset
                candidate["cell_index"] = len(candidates)
                if is_key:
                    candidate["stable_subkey_list_offset"] = 0
                    candidate["volatile_subkey_list_offset"] = 0
                if scan_method == "merged-free-cell":
                    stats["merged_free_nk" if is_key else "merged_free_vk"] += 1
                candidates.append(candidate)
            cursor += align_registry_cell_size(size)
        offset += hbin_size
    return candidates, dict(stats)


def native_parent_key_candidates(
    hive: NativeRegistryHive,
    free_candidates: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    """Allocated ancestor nk cells for free key cells, root renamed to '' (mount replaces it)."""
    root_offset = int(hive.header.get("root_cell_offset") or 0)
    seen: set[int] = set()
    ancestors: list[dict[str, object]] = []
    for candidate in free_candidates:
        relative = int(candidate.get("parent_cell_relative_offset") or 0) if candidate.get("cell_kind") == "key-node" else 0
        depth = 0
        while relative and relative not in seen and depth < 64:
            key = hive.key_at(relative)
            if key is None:
                break
            seen.add(relative)
            ancestors.append(
                {
                    "cell_kind": "key-node",
                    "cell_signature": "nk",
                    "cell_offset": HIVE_BIN_BASE_OFFSET + relative,
                    "cell_relative_offset": relative,
                    "allocation_status": "allocated",
                    "name": "" if relative == root_offset else str(key.name),
                    "name_encoding": key.name_encoding,
                    "last_written_at": key.last_written_at,
                    "parent_cell_offset": 0 if relative == root_offset else HIVE_BIN_BASE_OFFSET + int(key.parent_offset or 0),
                    "value_count": key.value_count,
                    "value_list_offset": HIVE_BIN_BASE_OFFSET + int(key.value_list_offset or 0),
                    "subkey_count": key.subkey_count,
                    "cell_scan_method": "native-tree-ancestor",
                    "hbin_offset": registry_hbin_offset_for_cell(HIVE_BIN_BASE_OFFSET + relative),
                    "cell_size": 0,
                }
            )
            if relative == root_offset:
                break
            relative = int(key.parent_offset or 0)
            depth += 1
    return ancestors
