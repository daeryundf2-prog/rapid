"""A volume as it was when one of its shadow copies was made.

Windows keeps the 16 KiB blocks of the volume that changed since then in the *store* of the shadow copy; everything
else is still on the volume itself. ``open_shadow_volume`` reads the block list of the store, and of every newer one,
and gives a reader that takes each block from the place where its old content is.

Format: libyal libvshadow, "Volume Shadow Snapshot (VSS) format" 0.0.17, sections "Store block list", "Successive
block descriptors", "Store bitmap" and "Reading snapshot data". Implemented from that description; no code of
libvshadow is used.

WHY: a block taken from the wrong place shows today's evidence as the old one. Every part of the block lists has to be
whole and make sense, else ``ShadowVolumeError`` (Korean reason) and nothing is read. Blocks that Windows did not keep
because no file used them read as zeros and are named by ``origins``. Stdlib only; read-only.
"""

from __future__ import annotations

import struct
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field

from .vss_store import (
    BLOCK_BYTES,
    RECORD_BYTES,
    VSS_IDENTIFIER_BYTES,
    CatalogEntry,
    is_store_header,
)

RECORD_TYPE_BLOCK_LIST = 0x03
RECORD_TYPE_BITMAP = 0x06

FLAG_FORWARDER = 0x01
FLAG_OVERLAY = 0x02
FLAG_NOT_USED = 0x04
_KNOWN_FLAGS = 0xFF

SECTOR_BYTES = 512
_DESCRIPTOR = struct.Struct("<QQQII")
_BLOCK_HEADER = struct.Struct("<16sIIQQQ")
_BLOCK_MASK = BLOCK_BYTES - 1
_BITMAP_BITS = (BLOCK_BYTES - RECORD_BYTES) * 8
_WHOLE_OVERLAY = (1 << BLOCK_BYTES // SECTOR_BYTES) - 1

MAX_DESCRIPTORS = 2_000_000
"""Descriptors read for one shadow copy: a store of 30 GiB, about 300 MB of memory here."""

# WHY: format: places are multiples of BLOCK_BYTES, so their low bits are free for these marks.
_IN_NEXT = 1
_NO_BASE = 2
_UNCLEAR_PLACE = 4

ReadAt = Callable[[int, int], bytes]

FROM_STORE = "store"
FROM_VOLUME = "volume"
NOT_KEPT = "not-kept"
UNCLEAR = "unclear"

Origin = tuple[str, int, int]
"""``(FROM_STORE | FROM_VOLUME | NOT_KEPT | UNCLEAR, volume offset, byte count)``; the last two read as zeros."""


class ShadowVolumeError(RuntimeError):
    """The old state of the volume cannot be told for certain; ``str(exc)`` is the Korean reason."""


@dataclass
class _Store:
    """Where one store has the old content of the blocks it lists."""

    places: dict[int, int] = field(default_factory=dict)
    """Block offset to the volume offset of its content, or with ``_IN_NEXT`` to a block of the next newer store."""
    overlays: dict[int, tuple[int, int]] = field(default_factory=dict)
    """Block offset to ``(volume offset, bit per sector)`` of the sectors that replace those of ``places``."""
    moved_to: dict[int, int] = field(default_factory=dict)
    """The other direction of the blocks that were moved: new block offset to the old one."""
    unused: bytes = b""
    """Bit per block: not in use when the shadow copy was made. Only for the newest store."""


def _metadata_blocks(read: ReadAt, first: int, record_type: int, what: str, limit: int) -> Iterator[bytes]:
    """The body of each linked metadata block from volume offset ``first``."""
    offset, seen = first, set()
    while offset:
        if offset in seen or len(seen) >= limit:
            raise ShadowVolumeError(f"{what}의 블록 연결이 끝나지 않습니다(볼륨 오프셋 {offset})")
        seen.add(offset)
        block = read(offset, BLOCK_BYTES)
        if len(block) < BLOCK_BYTES:
            raise ShadowVolumeError(f"{what}의 블록이 이미지 끝에서 잘렸습니다(볼륨 오프셋 {offset})")
        identifier, _version, found_type, _relative, own, following = _BLOCK_HEADER.unpack_from(block)
        if identifier != VSS_IDENTIFIER_BYTES or found_type != record_type or own != offset:
            raise ShadowVolumeError(f"{what}의 블록 머리글이 맞지 않습니다(볼륨 오프셋 {offset}). 손상됐거나 덮어써졌습니다")
        yield block[RECORD_BYTES:]
        offset = following


def _load_store(read: ReadAt, entry: CatalogEntry, volume_size: int, budget: int) -> tuple[_Store, int]:
    """The store of ``entry`` and the number of its descriptors."""
    if not entry.store_header_offset or not entry.store_block_list_offset:
        raise ShadowVolumeError("카탈로그에 스토어의 위치가 없습니다")
    if entry.volume_size_bytes != volume_size:
        raise ShadowVolumeError(f"카탈로그의 볼륨 크기({entry.volume_size_bytes:,})가 이 볼륨의 크기({volume_size:,})와 다릅니다")
    if not is_store_header(read(entry.store_header_offset, BLOCK_BYTES)):
        raise ShadowVolumeError(f"스토어 머리글이 없습니다(볼륨 오프셋 {entry.store_header_offset})")
    store = _Store()
    count, ended = 0, False
    limit = budget // (BLOCK_BYTES // _DESCRIPTOR.size) + 1
    for body in _metadata_blocks(read, entry.store_block_list_offset, RECORD_TYPE_BLOCK_LIST, "스토어의 블록 목록", limit):
        for block, relative, place, flags, sectors in _DESCRIPTOR.iter_unpack(body):
            if not (block or relative or place or flags or sectors):
                ended = True
                continue
            if ended:
                # WHY: format: descriptors follow each other without gaps. Zeros between them are lost evidence, and the blocks
                # named there would be read from the volume of today.
                raise ShadowVolumeError("블록 목록 중간에 빈 곳이 있어 목록의 일부가 사라졌습니다(읽지 못한 섹터를 0으로 채운 이미지일 수 있습니다)")
            count += 1
            if count > budget:
                raise ShadowVolumeError(f"블록 목록이 너무 길어 읽지 않았습니다(상한 {MAX_DESCRIPTORS:,}개)")
            if not flags & FLAG_NOT_USED:
                _check_descriptor(block, relative, place, flags, volume_size)
                _apply(store, block, relative, place, flags, sectors)
    return store, count


def _check_descriptor(block: int, relative: int, place: int, flags: int, volume_size: int) -> None:
    forwarder = bool(flags & FLAG_FORWARDER)
    target = relative if forwarder else place
    if (
        flags & ~_KNOWN_FLAGS
        or (forwarder and flags & FLAG_OVERLAY)
        or block & _BLOCK_MASK
        or target & _BLOCK_MASK
        or max(block, target) >= volume_size
        or (not target and not forwarder)
    ):
        raise ShadowVolumeError(f"블록 목록에 맞지 않는 기록이 있습니다(블록 {block:#x}, 위치 {target:#x}, 플래그 {flags:#x})")


def _apply(store: _Store, block: int, relative: int, place: int, flags: int, sectors: int) -> None:
    """Add one descriptor behind the ones before it ("Successive block descriptors")."""
    if flags & FLAG_OVERLAY:
        if block not in store.places:
            store.places[block] = _NO_BASE
        first, kept = store.overlays.get(block, (place, 0))
        store.overlays[block] = first, kept | sectors
        return
    forwarder = bool(flags & FLAG_FORWARDER)
    if forwarder and block == relative:
        return
    source = store.moved_to.pop(block, None)
    if source is not None:
        block = source
        if forwarder and block == relative:
            # WHY: format: content that moved away and back. The description says to ignore the second move, which leaves
            # the block at the place it has left; the old evidence is not shown from either.
            store.places[block] = _UNCLEAR_PLACE
            return
    elif store.places.get(block, _NO_BASE) not in (_NO_BASE, _UNCLEAR_PLACE) or (forwarder and relative in store.moved_to):
        # WHY: Windows keeps the old evidence of a block once; which of two contents is the old one cannot be told.
        raise ShadowVolumeError(f"블록 목록에 한 블록의 옛 내용이 두 번 적혀 있습니다(블록 {block:#x})")
    store.places[block] = relative | _IN_NEXT if forwarder else place
    if forwarder:
        store.moved_to[relative] = block


def _bitmap(read: ReadAt, first: int | None, blocks: int) -> bytes:
    if not first:
        return b""
    what = "스토어의 사용 블록 표"
    data = b"".join(_metadata_blocks(read, first, RECORD_TYPE_BITMAP, what, blocks // _BITMAP_BITS + 2))
    if len(data) * 8 < blocks:
        raise ShadowVolumeError(f"{what}가 볼륨보다 짧습니다")
    return data


class ShadowVolume:
    """Seekable reads of the volume in the state of one shadow copy."""

    def __init__(self, read: ReadAt, stores: Sequence[_Store], size: int) -> None:
        self._read, self._stores, self.size, self._position = read, stores, size, 0

    def _place(self, block: int, offset: int, length: int, level: int = 0) -> Iterator[Origin]:
        """Where ``length`` bytes from ``offset`` of the block at ``block`` are, for the store ``level`` (0: the wanted one)."""
        store = self._stores[level]
        place = store.places.get(block)
        newest = level == len(self._stores) - 1
        if place is None or place == _NO_BASE:
            if not newest:
                yield from self._place(block, offset, length, level + 1)
                return
            number = block // BLOCK_BYTES
            # WHY: format: the bitmap tells what the newest store did not have to keep; what was moved there is no gap.
            kept = block in store.moved_to or not store.unused or not store.unused[number >> 3] >> (number & 7) & 1
            yield (FROM_VOLUME if kept else NOT_KEPT), block + offset, length
        elif place == _UNCLEAR_PLACE:
            yield UNCLEAR, block + offset, length
        elif not place & _IN_NEXT:
            yield FROM_STORE, place + offset, length
        elif newest:
            yield FROM_VOLUME, place - _IN_NEXT + offset, length
        else:
            yield from self._place(place - _IN_NEXT, offset, length, level + 1)

    def _block(self, block: int, offset: int, length: int) -> Iterator[Origin]:
        overlay = self._stores[0].overlays.get(block)
        if overlay is None:
            yield from self._place(block, offset, length)
            return
        place, sectors = overlay
        end = offset + length
        while offset < end:
            sector = offset // SECTOR_BYTES
            covered = sectors >> sector & 1
            stop = sector + 1
            while stop * SECTOR_BYTES < end and sectors >> stop & 1 == covered:
                stop += 1
            count = min(stop * SECTOR_BYTES, end) - offset
            if covered:
                yield FROM_STORE, place + offset, count
            else:
                yield from self._place(block, offset, count)
            offset += count

    def origins(self, offset: int, length: int) -> Iterator[Origin]:
        """Where the bytes come from, in order, neighbours joined."""
        end = min(offset + length, self.size)
        last: Origin | None = None
        while offset < end:
            inside = offset & _BLOCK_MASK
            count = min(BLOCK_BYTES - inside, end - offset)
            for kind, start, size in self._block(offset - inside, inside, count):
                if last is not None and last[0] == kind and last[1] + last[2] == start:
                    last = kind, last[1], last[2] + size
                else:
                    if last is not None:
                        yield last
                    last = kind, start, size
            offset += count
        if last is not None:
            yield last

    def listed_blocks(self) -> set[int]:
        """The offsets of all blocks that any of the stores says something about."""
        return {block for store in self._stores for block in (*store.places, *store.overlays)}

    def kept_pieces(self, offset: int, length: int, step: int) -> Iterator[tuple[int, Origin]]:
        """``(offset, origin)`` of the parts of a range, up to ``step`` bytes each, that are not at their own place on the volume."""
        for kind, place, size in self.origins(offset, length):
            if kind != FROM_VOLUME or place != offset:
                for at in range(0, size, step):
                    yield offset + at, (kind, place + at, min(step, size - at))
            offset += size

    def read_at(self, offset: int, length: int) -> bytes:
        self._position = offset
        return self.read(length)

    def seek(self, offset: int) -> int:
        self._position = offset
        return offset

    def read(self, length: int) -> bytes:
        pieces = []
        for kind, start, size in self.origins(self._position, length):
            data = bytes(size) if kind in (NOT_KEPT, UNCLEAR) else self._read(start, size)
            pieces.append(data)
            self._position += len(data)
            if len(data) < size:
                break
        return pieces[0] if len(pieces) == 1 else b"".join(pieces)


def open_shadow_volume(
    read: ReadAt, copies: Sequence[CatalogEntry], wanted: CatalogEntry, volume_size: int, *, read_lists: ReadAt | None = None
) -> ShadowVolume:
    """The volume as it was at the shadow copy ``wanted``; ``copies`` are all entries of its catalog.

    ``read`` gives bytes of the volume as it is now. ``read_lists`` reads the headers and lists of the stores instead and raises
    ``ShadowVolumeError`` for a place the image does not hold."""
    lists = read_lists or read
    by_time = sorted(copies, key=lambda entry: entry.creation_filetime)
    newer = [entry for entry in by_time if entry.creation_filetime >= wanted.creation_filetime]
    if newer[0] is not wanted or len({entry.creation_filetime for entry in newer}) != len(newer):
        raise ShadowVolumeError("같은 시각의 쉐도 복사본이 둘 이상이라 순서를 알 수 없습니다")
    # WHY: evidence order: the clock can have been set back between two copies; the numbers of the catalog grow with each one.
    if any(a.catalog_sequence_number > b.catalog_sequence_number for a, b in zip(by_time, by_time[1:])):
        raise ShadowVolumeError("쉐도 복사본의 시각과 번호가 서로 다른 순서라 어느 것이 나중인지 알 수 없습니다")
    stores = []
    budget = MAX_DESCRIPTORS
    for entry in newer:
        try:
            store, used = _load_store(lists, entry, volume_size, budget)
            if entry is newer[-1]:
                blocks = -(-volume_size // BLOCK_BYTES)
                store.unused = _bitmap(lists, entry.store_bitmap_offset, blocks)
                before = _bitmap(lists, entry.store_previous_bitmap_offset, blocks)
                if before and store.unused:
                    size = min(len(before), len(store.unused))
                    both = int.from_bytes(before[:size], "little") & int.from_bytes(store.unused[:size], "little")
                    store.unused = both.to_bytes(size, "little")
        except ShadowVolumeError as exc:
            if entry is wanted:
                raise
            raise ShadowVolumeError(f"더 나중에 만든 쉐도 복사본을 거쳐야 하는데 그쪽을 읽지 못했습니다: {exc}") from exc
        budget -= used
        stores.append(store)
    return ShadowVolume(read, stores, volume_size)
