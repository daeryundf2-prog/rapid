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


_CUT_EVERY = 256


class _SortedClusters:
    """``ClusterValues`` of a set of runs known beforehand, cut into stretches of ``_CUT_EVERY`` run ends.

    WHY: a change moves the rest of its list; in one list for the volume, that made the time grow with the square of the files."""

    def __init__(self, runs: Sequence[Run], lowest: tuple[float, int]) -> None:
        ends = sorted({end for start, count in runs for end in (start, start + count)})
        self._cuts = [0, *(cut for cut in ends[_CUT_EVERY::_CUT_EVERY] if cut)]
        self._parts = [ClusterValues(lowest) for _cut in self._cuts]

    def _split(self, start: int, count: int) -> Iterator[tuple[ClusterValues, int, int]]:
        end = start + count
        at = bisect_right(self._cuts, start) - 1
        while start < end:
            stop = min(self._cuts[at + 1], end) if at + 1 < len(self._cuts) else end
            yield self._parts[at], start, stop - start
            start = stop
            at += 1

    def pieces(self, start: int, count: int) -> Iterator[tuple[int, int, tuple[float, int]]]:
        for part, first, length in self._split(start, count):
            yield from part.pieces(first, length)

    def raise_to(self, start: int, count: int, value: tuple[float, int]) -> None:
        for part, first, length in self._split(start, count):
            part.raise_to(first, length, value)


def _shared_runs(owned: Sequence[list[Run]]) -> list[list[Run]]:
    """The runs of each file without those that no other run touches: most of them on any volume."""
    spans = sorted((start, start + count, index) for index, runs in enumerate(owned) for start, count in runs)
    shared: list[list[Run]] = [[] for _runs in owned]
    reached = -1
    for at, (start, end, index) in enumerate(spans):
        if start < reached or (at + 1 < len(spans) and spans[at + 1][0] < end):
            shared[index].append((start, end - start))
        reached = max(reached, end)
    return shared


def later_owners(files: Sequence[DeletedFile], wanted: set[int]) -> dict[int, Overlap]:
    """For each ``wanted`` file that shares clusters: where another file wrote after it (``CERTAIN``) or may have (``POSSIBLE``)."""
    places = Counter(file.deleted for file in files)

    def order(file: DeletedFile) -> int:
        return file.deleted if places[file.deleted] == 1 else 0

    found: dict[int, Overlap] = {}

    def note(file: DeletedFile, start: int, count: int, state: int) -> None:
        found.setdefault(file.key, Overlap()).states.raise_to(start, count, (state, 0))

    shared = _shared_runs([file.runs for file in files])
    every_run = [run for runs in shared for run in runs]
    newest_first = sorted(((file, runs) for file, runs in zip(files, shared) if runs), key=lambda item: order(item[0]), reverse=True)
    owners = _SortedClusters(every_run, _NEVER)
    for file, runs in newest_first:
        if file.key in wanted:
            for run in runs:
                for start, count, (created, key) in owners.pieces(*run):
                    if created > file.alive > 0 and order(file):
                        note(file, start, count, CERTAIN)
                        found[file.key].later.add(key)
                    elif created >= 0:
                        note(file, start, count, POSSIBLE)
        for run in runs:
            owners.raise_to(*run, (file.created, file.key))
    # WHY: evidence identity: The files deleted before: they are no later owners unless their times say so.
    owners = _SortedClusters(every_run, _NEVER)
    for file, runs in reversed(newest_first):
        if file.key in wanted:
            for run in runs:
                for start, count, (created, _key) in owners.pieces(*run):
                    if created > file.alive:
                        note(file, start, count, POSSIBLE)
        made = file.created if file.created and order(file) else _ANY_TIME
        for run in runs:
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
    shared = _shared_runs([file.runs for file in files])
    every_run = [run for runs in shared for run in runs]
    for indexes in (range(len(files)), range(len(files) - 1, -1, -1)):
        clocks: dict[int | None, _SortedClusters] = {}
        for index in indexes:
            file = files[index]
            own = None if file.created is None else file.clock
            for clock, writers in clocks.items():
                for run in shared[index]:
                    for start, count, value in writers.pieces(*run):
                        if value == _UNWRITTEN:
                            continue
                        if own is None or clock != own or value[0] >= file.created:  # type: ignore[operator]
                            found.setdefault(index, ClusterValues((0, 0))).raise_to(start, count, (POSSIBLE, 0))
            if shared[index] and own not in clocks:
                clocks[own] = _SortedClusters(every_run, _UNWRITTEN)
            for run in shared[index]:
                clocks[own].raise_to(*run, (file.alive, 0))
    return found
