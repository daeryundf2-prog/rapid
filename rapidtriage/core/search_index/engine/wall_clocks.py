"""SQL conditions on the indexed times of unknown zone (``ts_wall``: ISO text, or ``YYYYMMDD`` for a day)."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Sequence
from typing import NamedTuple

from ...filetime import WALL_CLOCK_MAX_EAST, WALL_CLOCK_MAX_WEST
from ..textutil import EPOCH

_DAY = dt.timedelta(days=1)


class Window(NamedTuple):
    """An asked time range in epoch milliseconds, inclusive; ``None`` = open."""

    low: int | None
    high: int | None


class _Form(NamedTuple):
    """One way the indexed text is written; texts of one form sort by time among each other."""

    guard: str
    text: str
    unit: dt.timedelta
    """The span one text of the form can stand for, beside its unknown zone."""


# WHY: ts_wall is ISO 8601 text as the evidence writes it: with a time after "T", else read by its day alone.
_FORMS = (
    _Form("substr({column}, 11, 1) = 'T'", "-%m-%dT%H:%M:%S", dt.timedelta(seconds=1)),
    _Form("substr({column}, 5, 1) = '-' AND substr({column}, 11, 1) != 'T'", "-%m-%d", _DAY),
    _Form("substr({column}, 5, 1) != '-'", "%m%d", _DAY),
)


def _text(millis: int | None, shift: dt.timedelta, form: _Form, open_text: str) -> str:
    if millis is None:
        return open_text
    try:
        moment = EPOCH + dt.timedelta(milliseconds=millis) + shift
    except OverflowError:
        return "0" if shift < dt.timedelta(0) else ":"
    return f"{moment.year:04d}{moment.strftime(form.text)}"


def _spans(window: Window, form: _Form, *, undecided: bool) -> tuple[list[object], list[object]]:
    """``[first, behind the last)`` text of the clocks that can match ``window``, and of those that match for certain.

    A clock matches when it lies inside in every zone, with ``undecided`` when it does in at least one."""
    first, last = (-WALL_CLOCK_MAX_WEST, WALL_CLOCK_MAX_EAST) if undecided else (WALL_CLOCK_MAX_EAST, -WALL_CLOCK_MAX_WEST)
    outer = [_text(window.low, first - form.unit, form, "0"), _text(window.high, last + form.unit, form, ":")]
    sure = [_text(window.low, first + form.unit, form, "0"), _text(window.high, last - form.unit, form, ":")]
    if not undecided and form.unit == _DAY:
        # WHY: A UTC date can overlap the window even when a floating date is uncertain.
        outer = [_text(window.low, -_DAY, form, "0"), _text(window.high, _DAY, form, ":")]
    return outer, sure


def any_of(conditions: Sequence[str]) -> str:
    """``conditions`` joined by OR, nested in halves.

    WHY: SQLite refuses an expression deeper than 1,000, which a flat chain of the times of one evidence reference reaches."""
    if len(conditions) <= 1:
        return "".join(conditions)
    half = len(conditions) // 2
    return f"({any_of(conditions[:half])} OR {any_of(conditions[half:])})"


def inside_sql(column: str, windows: Sequence[Window], *, undecided: bool) -> tuple[str, list[object]]:
    """Clocks inside one of ``windows`` whatever their zone; with ``undecided`` also those only their zone decides about.

    Only the clocks at a limit are read by ``sx_wall``; the index settles all others."""
    spans = [(window, form, *_spans(window, form, undecided=undecided)) for window in windows for form in _FORMS]
    if undecided:
        # WHY: this one stands behind NOT, where SQLite computes both sides of every OR; CASE stops at the first answer, so an
        # evidence timestamp is read once and not once for every window.
        ranges = any_of([_range(column, form) for _window, form, _outer, _sure in spans])
        # WHY: the first limits hold the timestamps that are inside for certain, the second those that can be.
        params = [bound for index in (3, 2) for span in spans for bound in span[index]]
        return (
            f"CASE WHEN {ranges} THEN 1 WHEN {ranges} THEN COALESCE(sx_wall({column}, ?), 1) ELSE 0 END",
            [*params, json.dumps(windows)],
        )
    parts = [
        f"({_range(column, form)} AND (({column} >= ? AND {column} < ?) OR COALESCE(sx_wall({column}, ?), 0)))" for _window, form, _outer, _sure in spans
    ]
    return any_of(parts), [value for window, _form, outer, sure in spans for value in (*outer, *sure, json.dumps([window]))]


def _range(column: str, form: _Form) -> str:
    return f"({column} > '' AND {column} >= ? AND {column} < ? AND {form.guard.format(column=column)})"


def undecided_count_sql(windows: Sequence[Window], limit: int) -> tuple[str, list[object]]:
    """How many indexed clocks only their zone decides about, counted up to ``limit``; they lie at the limits of a window."""
    parts: list[str] = []
    params: list[object] = []
    for window in windows:
        for form in _FORMS:
            (first, behind), _ = _spans(window, form, undecided=True)
            _, (inside, outside) = _spans(window, form, undecided=False)
            limits = [(first, inside), (outside, behind)] if str(inside) < str(outside) else [(first, behind)]
            for low, high in limits:
                parts.append(_range("ts_wall", form))
                params.extend([low, high])
    where = f"{any_of(parts)} AND sx_wall(ts_wall, ?) IS NULL"
    return f"SELECT COUNT(*) FROM (SELECT 1 FROM search_doc WHERE {where} LIMIT ?)", [*params, json.dumps(windows), limit]
