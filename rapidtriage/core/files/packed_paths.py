"""The path of every file of the evidence, in the memory that its text takes when it is compressed."""

from __future__ import annotations

import marshal
import zlib
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import overload

_PART = 4096


class PackedPaths(Sequence[Path]):
    """Paths in their order, kept as text, some thousands together.

    WHY: evidence: a ``Path`` that was asked for its name takes some 800 bytes. An evidence PC with three million files needs over 2 GB
    for one list of them, and several collectors hold such a list at the same time."""

    def __init__(self, texts: Sequence[str], made: type[Path]) -> None:
        self._count, self._made = len(texts), made
        self._parts = [zlib.compress(marshal.dumps(list(texts[start : start + _PART])), 1) for start in range(0, len(texts), _PART)]

    def _part(self, number: int) -> list[str]:
        return marshal.loads(zlib.decompress(self._parts[number]))  # type: ignore[no-any-return]

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[Path]:
        for number in range(len(self._parts)):
            yield from map(self._made, self._part(number))

    @overload
    def __getitem__(self, place: int) -> Path: ...
    @overload
    def __getitem__(self, place: slice) -> list[Path]: ...
    def __getitem__(self, place: int | slice) -> Path | list[Path]:
        if isinstance(place, slice):
            return [self._made(text) for text in self._texts(range(self._count)[place])]
        return self._made(next(self._texts([range(self._count)[place]])))

    def _texts(self, places: Iterable[int]) -> Iterator[str]:
        opened, part = -1, []
        for at in places:
            if at // _PART != opened:
                opened, part = at // _PART, self._part(at // _PART)
            yield part[at % _PART]

    def kept(self, keep: Callable[[Path], bool]) -> PackedPaths:
        """These paths without those that ``keep`` refuses; the same object when it refuses none."""
        gone = {at for at, path in enumerate(self) if not keep(path)}
        if not gone:
            return self
        return PackedPaths(list(self._texts(at for at in range(self._count) if at not in gone)), self._made)
