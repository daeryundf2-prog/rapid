"""File times found again by the path of the file."""

from __future__ import annotations

from typing import Generic, TypeVar

from .evidence_text import path_key

TimeT = TypeVar("TimeT")


class TimesByPath(Generic[TimeT]):
    """The first time given for each path, ``None`` for a listed file without one.

    A path is found in another spelling (upper and lower case) only when the listing has no file of that very spelling
    and one candidate alone.
    """

    __slots__ = ("_first", "_others")

    def __init__(self) -> None:
        self._first: dict[str, tuple[str, TimeT | None]] = {}
        # WHY: evidence of a case-sensitive file system can hold "A.jpg" beside "a.jpg": two files with a time each.
        self._others: dict[str, dict[str, TimeT | None]] = {}

    def __len__(self) -> int:
        return len(self._first) + sum(map(len, self._others.values()))

    def __contains__(self, path: str) -> bool:
        return self._find(path) is not None

    def add(self, path: str, time: TimeT | None) -> None:
        key, spelled = path_key(path), path.replace("\\", "/")
        held = self._first.setdefault(key, (spelled, time))
        if held[0] != spelled:
            self._others.setdefault(key, {}).setdefault(spelled, time)

    def get(self, path: str) -> TimeT | None:
        found = self._find(path)
        return found[0] if found is not None else None

    def _find(self, path: str) -> tuple[TimeT | None] | None:
        key, spelled = path_key(path), path.replace("\\", "/")
        held = self._first.get(key)
        if held is None:
            return None
        others = self._others.get(key)
        if others is None or held[0] == spelled:
            return (held[1],)
        return (others[spelled],) if spelled in others else None
