"""Replacements in a text that keep the places of what was not replaced."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Sequence
from itertools import accumulate

Edit = tuple[int, int, str]
"""``text[start:end]`` becomes the string."""
Stage = Callable[[str], Sequence[Edit]]
"""The edits of a text, in rising order and apart from each other."""


class EditedText:
    """``text`` and what the ``stages`` make of it one after the other (``shown``), with each place of one in the other."""

    def __init__(self, text: str, stages: Iterable[Stage]) -> None:
        self.text = text
        self.shown = text
        self._steps: list[tuple[list[int], list[int], list[int], list[int]]] = []
        for stage in stages:
            edits = [edit for edit in stage(self.shown) if self.shown[edit[0] : edit[1]] != edit[2]]
            if not edits:
                continue
            sizes = [len(new) for _start, _end, new in edits]
            shifts = list(accumulate((size - end + start for (start, end, _new), size in zip(edits, sizes)), initial=0))
            self._steps.append(([start for start, _end, _new in edits], [end for _start, end, _new in edits], sizes, shifts))
            pieces: list[str] = []
            done = 0
            for start, end, new in edits:
                pieces += (self.shown[done:start], new)
                done = end
            self.shown = "".join((*pieces, self.shown[done:]))

    @property
    def changed(self) -> bool:
        return bool(self._steps)

    def hides(self, begin: int, end: int) -> bool:
        """Whether a replacement covers or crosses ``text[begin:end]``."""
        for starts, ends, _sizes, shifts in self._steps:
            index = bisect_right(ends, begin)
            if index < len(starts) and starts[index] < end:
                return True
            begin, end = begin + shifts[index], end + shifts[index]
        return False

    def window(self, begin: int, end: int) -> str:
        """What ``text[begin:end]`` became; a replacement that an end cuts is given whole."""
        for starts, ends, sizes, shifts in self._steps:
            index = bisect_right(ends, begin)
            begin = (starts[index] if index < len(starts) and starts[index] < begin else begin) + shifts[index]
            index = bisect_right(ends, end)
            end = starts[index] + shifts[index] + sizes[index] if index < len(starts) and starts[index] < end else end + shifts[index]
        return self.shown[begin:end]
