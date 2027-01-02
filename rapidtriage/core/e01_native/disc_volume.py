"""What UDF and ISO 9660 discs have in common, as ``fat_extraction`` walks a volume.

Files of a disc are extents of blocks, never chains. A write-once disc is changed by writing a new state
behind the old one, so the older states are read as well: what only they show was deleted, renamed or
rewritten since.
"""

from __future__ import annotations

import contextlib
import datetime as dt
from collections.abc import Callable, Generator, Iterator
from dataclasses import dataclass
from typing import Any, NamedTuple

from .fat_volume import (
    BROKEN_CHAIN,
    COPY_BYTES,
    ClusterMap,
    EarlierEntry,
    FatEntryError,
    FatFamilyVolume,
    FatNode,
)

MAX_STATES = 4096
_SECTOR = 2048
Extent = tuple[int | None, int]
"""``(first block on the disc, bytes)``; no block for a part that was never recorded and reads as zeros."""
Place = tuple[int, int]
"""First block of the content of a file and the lower 32 bits of its size, all that an ISO 9660 folder states of a file over 4 GiB."""
OLDER_STATE_SHOWN = (
    "지금 있는 파일로 나온 것 가운데 나중에 지우거나 이름을 바꾼 파일이 있을 수 있고, 나중에 넣거나 바꾼 파일은 결과에 없거나 이전 내용일 수 있습니다. "
    "어떤 파일이 그런지는 이 이미지만으로 확정할 수 없습니다. 파일의 내용과 시각은 그때 기록된 그대로입니다. "
    "원본 디스크를 다시 이미징하거나 이미지를 취득 기록의 크기나 해시와 비교하세요."
)
LATER_RECORDS = (
    "이 디스크의 뒤쪽에 다른 세션의 기록이 더 있지만 그 세션의 목록으로 읽지 못했습니다. 이어서 구운 세션인지, 다시 쓰기 전의 기록이 남은 것인지 확정할 수 없습니다. "
    "그 기록에만 있는 파일은 결과에 없고, 결과의 파일 가운데 나중에 지우거나 바꾼 것이 있을 수 있습니다. "
    "원본 디스크를 Windows에 연결해 보이는 파일과 비교하고, 빠진 파일은 폴더로 복사해 그 폴더도 처리하세요."
)


class Session(NamedTuple):
    start: int
    """Its first block."""
    written: dt.datetime | None
    content: frozenset[Place]
    """Where the content of each of its files lies, those of earlier sessions included."""


@dataclass(slots=True)
class DiscNode(FatNode):
    """A file or directory with its content located: extents, or bytes kept in the file entry itself."""

    extents: tuple[Extent, ...] = ()
    inline: bytes | None = None
    inline_offset: int = 0
    content_error: str = ""
    interleave: tuple[tuple[int, int], ...] = ()
    """ISO file unit and gap in blocks per section. Empty for contiguous sections."""
    past_partition: bool = False
    """Whether the content goes on behind the end that the disc states for its partition."""

    def data_extents(self, block_size: int) -> Iterator[Extent]:
        """Expand interleaved units only while reading, including on UDF/ISO bridge discs."""
        if not self.interleave:
            yield from self.extents
            return
        for (first, length), (unit, gap) in zip(self.extents, self.interleave, strict=True):
            if gap and first is not None:
                while length > unit * block_size:
                    yield first, unit * block_size
                    first += unit + gap
                    length -= unit * block_size
            yield first, length


class DiscVolume(FatFamilyVolume):
    """A volume whose clusters are the blocks of the disc, counted from its first one."""

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        self._image_end = int(handle.get_media_size()) - base
        self.older: tuple[DiscVolume, ...] = ()
        """Other folder trees of the disc, from the most recent one back, whose files this one can lack."""
        self.later_records = False
        """Whether another session is recorded behind this one that could not be read or told to follow it."""

    def missing_end(self, *, unread: bool) -> tuple[str, str]:
        """``(problem, doubt)`` in Korean when the image seems to lack the end of the disc, else two empty texts.

        ``unread``: a file or folder lies behind the end of the volume or of the image. WHY: evidence: this only says so; what is read stays the same,
        since a disc that is whole can look alike."""
        raise NotImplementedError

    def readable_blocks(self, start: int = 0) -> Iterator[tuple[int, bytes]]:
        """The disc from byte ``start`` in large pieces; a piece that cannot be read, sector by sector."""
        for offset in range(start, self._size, COPY_BYTES):
            length = min(COPY_BYTES, self._size - offset)
            data = self._try_read(offset, length)
            if isinstance(data, bytes):
                yield offset, data
                continue
            for place in range(offset, offset + length, _SECTOR):
                sector = self._try_read(place, min(_SECTOR, self._size - place))
                if isinstance(sector, bytes):
                    yield place, sector

    def _set_blocks(self, block_size: int) -> None:
        blocks = self._size // block_size
        self._heap_offset, self.cluster_size = 2 * block_size, block_size
        self.last_cluster = blocks + 1

    def _content(self, node: DiscNode) -> Iterator[bytes]:
        if node.content_error:
            raise FatEntryError(node.content_error)
        left = node.size
        if node.inline is not None:
            if len(node.inline) < left:
                raise FatEntryError(BROKEN_CHAIN)
            yield node.inline[:left]
            return
        # WHY: Only EWF damage reports need every read range.
        read = self._read_content if hasattr(self._handle, "damage") else self.read
        for block, stored in node.data_extents(self.cluster_size):
            offset, length = (block or 0) * self.cluster_size, min(stored, left)
            left -= length
            while length:
                piece = min(length, COPY_BYTES)
                yield bytes(piece) if block is None else read(offset, piece)
                offset += piece
                length -= piece
        if left:
            raise FatEntryError(BROKEN_CHAIN)

    def read_file(self, node: FatNode, claims: ClusterMap) -> Iterator[bytes]:
        """WHY: ``claims`` is left alone, since two names may share one content on a disc (hard links)."""
        assert isinstance(node, DiscNode)
        return self._content(node)

    def deleted_content(self, node: FatNode) -> tuple[Iterator[bytes], int, str]:
        assert isinstance(node, DiscNode)
        return self._content(node), node.size, "earlier-state-recorded"

    def orphan_directories(self, known: ClusterMap, tick: Callable[[], None]) -> Iterator[tuple[int, bool]]:
        return iter(())

    def _earlier_states(self) -> Generator[None, None, None]:
        """Puts each older state of the disc in force in turn, the newest again at the end."""
        raise NotImplementedError

    def earlier_entries(self) -> Iterator[EarlierEntry]:
        """What the older states show and the newest does not, from the most recent one back."""
        seen = {(self._content_key(node), path) for path, node in self._tree()}
        named = dict(sorted(seen, key=lambda item: item[1], reverse=True))
        for _ in self._earlier_states():
            for path, node in self._tree():
                key = self._content_key(node)
                if (key, path) not in seen:
                    seen.add((key, path))
                    node.deleted = True
                    yield EarlierEntry(node, path, named.get(key, ""))
                    named.setdefault(key, path)
        yield from self._entries_of_older(seen)

    def _entries_of_older(self, seen: set[tuple[object, str]]) -> Iterator[EarlierEntry]:
        """What only the volumes ``older`` show, by the place of the content: the same file can have other times in another tree."""
        if not self.older:
            return
        paths = {path for _key, path in seen}
        listed: set[tuple[Place | bytes | None, str]] = set()
        shown: dict[Place | bytes | None, str] = {}
        for _ in self._states():
            for path, node in self._tree():
                listed.add((self._place_of(node), path))
                shown.setdefault(self._place_of(node), path)
        for volume in self.older:
            for _ in volume._states():
                for path, node in volume._tree():
                    place = self._place_of(node)
                    # WHY: File format: UDF and ISO 9660 can shorten one name differently, so only a tree of the same kind tells of a renaming.
                    same_kind = volume.filesystem == self.filesystem
                    if (not same_kind or path in paths) if place is None else (place, path) in listed if same_kind else place in shown:
                        continue
                    paths.add(path)
                    listed.add((place, path))
                    node.deleted = True
                    yield EarlierEntry(node, path, shown.get(place, "") if place else "")
                    shown.setdefault(place, path)

    def _states(self) -> Iterator[None]:
        """The state in force, then each older one of this volume."""
        yield
        yield from self._earlier_states()

    @staticmethod
    def _place_of(node: DiscNode) -> Place | bytes | None:
        """Where the content of a file lies, or the content itself when it is in the file entry; None for an empty file."""
        if node.inline:
            return node.inline
        first = node.extents[0][0] if node.size and node.extents else None
        return None if first is None else (first, node.size & 0xFFFF_FFFF)

    def sessions(self) -> list[Session]:
        """The sessions of the disc that this folder tree knows of, the first one first."""
        raise NotImplementedError

    def _content_places(self) -> frozenset[Place]:
        """Where the content of each file of the state in force lies."""
        return frozenset(place for _path, node in self._tree() if isinstance(place := self._place_of(node), tuple))

    def has_large_files(self) -> bool:
        return any(node.size >> 32 for _path, node in self._tree())

    def in_a_file(self, block: int) -> bool:
        """Whether ``block`` is content of a file that a session lists, such as an image of another disc."""

        def listed() -> bool:
            extents = (extent for _path, node in self._tree() for extent in node.data_extents(self.cluster_size))
            return any(first is not None and first <= block < first + self.clusters_for(length) for first, length in extents)

        with contextlib.closing(self._earlier_states()) as older:
            return listed() or any(listed() for _ in older)

    @staticmethod
    def _content_key(node: DiscNode) -> object:
        """What a rename, a move or changed attributes leave as it was; an empty file has only its name."""
        if node.content_error:
            return node.content_error, node.entry_offset
        return (node.size, node.created, node.extents or node.inline, node.interleave) if node.size else node.name

    def _tree(self) -> Iterator[tuple[str, DiscNode]]:
        """Every file of the state in force, with its path."""
        claims = ClusterMap(self.last_cluster)
        pending: list[tuple[str, FatNode | None]] = [("", None)]
        while pending:
            parent, folder = pending.pop()
            try:
                for entry in self.entries(folder, claims):
                    if isinstance(entry, DiscNode):
                        path = f"{parent}/{entry.name}" if parent else entry.name
                        if entry.is_dir:
                            pending.append((path, entry))
                        else:
                            yield path, entry
            except FatEntryError:
                continue
