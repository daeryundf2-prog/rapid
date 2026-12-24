"""Which of several deleted files stored its bytes last on the clusters they share.

Two files never hold one cluster at the same time, so of two deleted files the one deleted last also held it last.
WHY: an order is only stated when two independent traces agree. The file times can be set at will, and defragmentation
moves an old file to a place that a newer one had left; the order of deletion can be lost when the log is reset."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field

Run = tuple[int, int]
"""``(first cluster, cluster count)``."""
POSSIBLE, CERTAIN = 1, 2
_NEVER = (-1, 0)
_UNWRITTEN = (float("-inf"), 0)
_ANY_TIME = 1 << 64


@dataclass(slots=True)
class DeletedFile:
    """A deleted file with the clusters it had written; ``deleted``, ``created`` and ``alive`` are 0 when not known."""

    key: int
    runs: list[Run]
    created: int
    """When it was made."""
    alive: int
    """The last moment it is known to have existed."""
    deleted: int = 0
    """Its place in the order of deletions."""


@dataclass(slots=True)
class Overlap:
    """What other deleted files did to the clusters of one file."""

    states: ClusterValues = field(default_factory=lambda: ClusterValues((0, 0)))
    later: set[int] = field(default_factory=set)


class ClusterValues:
    """The highest value given to each cluster, kept as pieces of equal value."""

    def __init__(self, lowest: tuple[float, int]) -> None:
        self._starts, self._values = [0], [lowest]

    def pieces(self, start: int, count: int) -> Iterator[tuple[int, int, tuple[float, int]]]:
        """``(first cluster, count, value)`` of the run in order."""
        end = start + count
        at = bisect_right(self._starts, start) - 1
        while start < end:
            at += 1
            stop = min(self._starts[at], end) if at < len(self._starts) else end
            yield start, stop - start, self._values[at - 1]
            start = stop

    def raise_to(self, start: int, count: int, value: tuple[float, int]) -> None:
        end = start + count
        first, last = bisect_right(self._starts, start) - 1, bisect_left(self._starts, end)
        pieces = [(self._starts[first], self._values[first])] if self._starts[first] < start else []
        for at in range(first, last):
            raised = max(self._values[at], value)
            if not pieces or pieces[-1][1] != raised:
                pieces.append((max(self._starts[at], start), raised))
        if last == len(self._starts) or self._starts[last] > end:
            pieces.append((end, self._values[last - 1]))
        self._starts[first:last] = [piece[0] for piece in pieces]
        self._values[first:last] = [piece[1] for piece in pieces]


def later_owners(files: Sequence[DeletedFile], wanted: set[int]) -> dict[int, Overlap]:
    """For each ``wanted`` file that shares clusters: where another file wrote after it (``CERTAIN``) or may have (``POSSIBLE``)."""
    places = Counter(file.deleted for file in files)

    def order(file: DeletedFile) -> int:
        return file.deleted if places[file.deleted] == 1 else 0

    found: dict[int, Overlap] = {}

    def note(file: DeletedFile, start: int, count: int, state: int) -> None:
        found.setdefault(file.key, Overlap()).states.raise_to(start, count, (state, 0))

    newest_first = sorted(files, key=order, reverse=True)
    owners = ClusterValues(_NEVER)
    for file in newest_first:
        if file.key in wanted:
            for run in file.runs:
                for start, count, (created, key) in owners.pieces(*run):
                    if created > file.alive > 0 and order(file):
                        note(file, start, count, CERTAIN)
                        found[file.key].later.add(key)
                    elif created >= 0:
                        note(file, start, count, POSSIBLE)
        for run in file.runs:
            owners.raise_to(*run, (file.created, file.key))
    # The files deleted before: they are no later owners unless their times say so.
    owners = ClusterValues(_NEVER)
    for file in reversed(newest_first):
        if file.key in wanted:
            for run in file.runs:
                for start, count, (created, _key) in owners.pieces(*run):
                    if created > file.alive:
                        note(file, start, count, POSSIBLE)
        made = file.created if file.created and order(file) else _ANY_TIME
        for run in file.runs:
            owners.raise_to(*run, (made, file.key))
    return found


@dataclass(slots=True)
class TimedFile:
    """A deleted file of a volume without an order of deletions."""

    runs: list[Run]
    clock: int
    """Files of one clock can be compared: a wall clock without a zone says nothing about one with a zone."""
    created: float | None
    alive: float


def possibly_overwritten(files: Sequence[TimedFile]) -> dict[int, ClusterValues]:
    """By index, the files on whose clusters another one may have written later: every sharer that its times do not put
    clearly before the file. The clusters concerned have a value above ``(0, 0)``."""
    found: dict[int, ClusterValues] = {}
    for indexes in (range(len(files)), range(len(files) - 1, -1, -1)):
        clocks: dict[int | None, ClusterValues] = {}
        for index in indexes:
            file = files[index]
            own = None if file.created is None else file.clock
            for clock, writers in clocks.items():
                for run in file.runs:
                    for start, count, value in writers.pieces(*run):
                        if value == _UNWRITTEN:
                            continue
                        if own is None or clock != own or value[0] >= file.created:  # type: ignore[operator]
                            found.setdefault(index, ClusterValues((0, 0))).raise_to(start, count, (POSSIBLE, 0))
            for run in file.runs:
                clocks.setdefault(own, ClusterValues(_UNWRITTEN)).raise_to(*run, (file.alive, 0))
    return found
