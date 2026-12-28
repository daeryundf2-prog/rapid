"""What UDF and ISO 9660 discs have in common, as ``fat_extraction`` walks a volume.

Files of a disc are extents of blocks, never chains. A write-once disc is changed by writing a new state
behind the old one, so the older states are read as well: what only they show was deleted, renamed or
rewritten since.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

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
Extent = tuple[int | None, int]
"""``(first block on the disc, bytes)``; no block for a part that was never recorded and reads as zeros."""
OLDER_STATE_SHOWN = (
    "지금 있는 파일로 나온 것 가운데 나중에 지우거나 이름을 바꾼 파일이 있을 수 있고, 나중에 넣거나 바꾼 파일은 결과에 없거나 이전 내용일 수 있습니다. "
    "어떤 파일이 그런지는 이 이미지만으로 확정할 수 없습니다. 파일의 내용과 시각은 그때 기록된 그대로입니다. "
    "원본 디스크를 다시 이미징하거나 이미지를 취득 기록의 크기나 해시와 비교하세요."
)


@dataclass(slots=True)
class DiscNode(FatNode):
    """A file or directory with its content located: extents, or bytes kept in the file entry itself."""

    extents: tuple[Extent, ...] = ()
    inline: bytes | None = None
    inline_offset: int = 0
    content_error: str = ""


class DiscVolume(FatFamilyVolume):
    """A volume whose clusters are the blocks of the disc, counted from its first one."""

    def __init__(self, handle: Any, base: int, size: int) -> None:
        super().__init__(handle, base, size)
        self._image_end = int(handle.get_media_size()) - base

    def missing_end(self, *, unread: bool) -> tuple[str, str]:
        """``(problem, doubt)`` in Korean when the image seems to lack the end of the disc, else two empty texts.

        ``unread``: a file or folder lies behind the end of the volume or of the image. WHY: evidence: this only says so; what is read stays the same,
        since a disc that is whole can look alike."""
        raise NotImplementedError

    def _set_blocks(self, block_size: int) -> None:
        blocks = self._size // block_size
        self._heap_offset, self.cluster_size = 2 * block_size, block_size
        self.last_cluster = blocks + 1

    def _content(self, node: DiscNode) -> Iterator[bytes]:
        if node.content_error:
            raise FatEntryError(node.content_error)
        left = node.size
        if node.inline is not None:
            yield node.inline[:left]
            return
        for block, stored in node.extents:
            offset, length = (block or 0) * self.cluster_size, min(stored, left)
            left -= length
            while length:
                piece = min(length, COPY_BYTES)
                yield bytes(piece) if block is None else self._read_content(offset, piece)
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

    def _earlier_states(self) -> Iterator[None]:
        """Puts each older state of the disc in force in turn, the newest again at the end."""
        raise NotImplementedError

    def earlier_entries(self) -> Iterator[EarlierEntry]:
        """What the older states show and the newest does not, from the most recent one back."""
        named = {self._content_key(node): path for path, node in self._tree()}
        seen = {(key, path) for key, path in named.items()}
        for _ in self._earlier_states():
            for path, node in self._tree():
                key = self._content_key(node)
                if (key, path) not in seen:
                    seen.add((key, path))
                    node.deleted = True
                    yield EarlierEntry(node, path, named.get(key, ""))
                    named.setdefault(key, path)

    @staticmethod
    def _content_key(node: DiscNode) -> object:
        """What a rename, a move or changed attributes leave as it was; an empty file has only its name."""
        return (node.size, node.created, node.extents or node.inline) if node.size else node.name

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
