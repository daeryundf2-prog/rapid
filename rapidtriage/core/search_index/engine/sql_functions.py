"""Row-level SQL functions registered on the index connection."""

from __future__ import annotations

import datetime as dt
import functools
import json
import re
import sqlite3
from collections.abc import Iterator

from ...filetime import clock_in_window, is_date_only, parse_iso_utc
from ..textutil import EPOCH, fold, nfc

# ---------------------------------------------------------------------------
# SQL functions (row-level predicates; linear time -- regexes never run in SQLite)
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=256)
def literal_regex(field_name: str, literal: str, cased: bool) -> re.Pattern[str]:
    """Occurrences of ``literal`` the SQL predicate accepts: exact when ``cased``, else folding A-Z only.

    WHY: SQL matches case-sensitive search with ``instr`` and otherwise folds only ASCII letters
    (``LIKE``, ``lower``), so a Unicode ``IGNORECASE`` match can sit on text the row did not match on.
    """
    pieces = [f"[{char}{char.swapcase()}]" if not cased and char.isascii() and char.isalpha() else re.escape(char) for char in literal]
    if field_name != "word":
        return re.compile("".join(pieces))
    return re.compile("".join(pieces[:1]) + r"(?<!\w.)" + "".join(pieces[1:]) + r"(?!\w)", re.DOTALL)


def sx_word(text: object, term: object, cased: object = 0) -> int:
    if not isinstance(text, str) or not isinstance(term, str):
        return 0
    return 1 if literal_regex("word", nfc(term), bool(cased)).search(text) else 0


_WORD_START_RE = re.compile(r"(?<!\w)\w")


def sx_near(text: object, left: object, right: object, distance: object, cased: object = 0, *, max_hits: int | None = 1000) -> int:
    """Direct callers can bound occurrences. Indexed queries scan the whole row."""
    if not isinstance(text, str) or not isinstance(left, str) or not isinstance(right, str):
        return 0
    form = nfc if cased else fold
    return int(near_positions(form(text), form(left), form(right), int(distance or 0), max_hits) is not None)


def near_positions(folded: str, a: str, b: str, distance: int, max_hits: int | None = None) -> tuple[int, int] | None:
    """Offsets of a qualifying pair in the same comparison text used by SQL."""
    first_a, first_b = folded.find(a), folded.find(b)
    if first_a < 0 or first_b < 0:
        return None

    first_word = _WORD_START_RE.search(folded)
    if first_word is None:
        return None
    limit = int(distance or 0)
    if limit < 0:
        return None

    def remaining_hits(needle: str, index: int) -> Iterator[int]:
        count = 1
        while max_hits is None or count < max_hits:
            count += 1
            index = folded.find(needle, index + 1)
            if index < 0:
                break
            yield index

    lo, hi = first_a, first_b
    earlier, later = remaining_hits(a, lo), remaining_hits(b, hi)
    if lo > hi:
        lo, hi, earlier, later = hi, lo, later, earlier
    while lo != hi:
        # WHY: Word positions never decrease with offset, so only the last hit
        # at or before hi can be closest. The next hit bounds the reversed pair.
        for following in earlier:
            if following > hi:
                break
            lo = following
        else:
            following = None
        # WHY: Offsets before the first word also map to word zero, so skip its start.
        pos = max(lo, first_word.start()) + 1
        remaining = limit
        while (start := _WORD_START_RE.search(folded, pos, hi + 1)) is not None:
            if not remaining:
                break
            remaining -= 1
            pos = start.end()
        else:
            return lo, hi
        if following is None:
            return None
        lo, hi, earlier, later = hi, following, later, earlier
    return lo, hi


def sx_data(text: object, data_lines: object, name: object, value: object, prefix: object) -> int:
    """An EventData ``Name=Value`` line of the row text equals (or, with ``prefix``, starts with) the value."""
    if not isinstance(text, str) or not data_lines or not isinstance(name, str):
        return 0
    wanted_name = fold(name)
    wanted = fold(value)
    lines = text.split("\n")
    for entry in str(data_lines).split(","):
        number, _, count = entry.partition(":")
        start = int(number)
        stop = start + int(count or 1)  # WHY: Older indexes stored only the first line of the source record.
        if stop > len(lines):
            break
        key, sep, rest = "\n".join(lines[start:stop]).partition("=")
        if not sep or fold(key) != wanted_name:
            continue
        candidate = fold(rest)
        if (prefix and candidate.startswith(wanted)) or candidate == wanted:
            return 1
    return 0


@functools.lru_cache(maxsize=512)
def _wall_windows(windows: str) -> list[tuple[dt.datetime | None, dt.datetime | None]]:
    return [
        tuple(None if ms is None else EPOCH + dt.timedelta(milliseconds=ms) for ms in window) for window in json.loads(windows)
    ]


def sx_wall(text: object, windows: str) -> int | None:
    """Whether a time of unknown zone lies in one of ``windows`` (JSON ``[[low, high], ...]`` in epoch ms, inclusive; null = open).

    ``None``: its zone decides (:func:`clock_in_window`). WHY: SQLite before 3.48 passes a function at most 127 values, and
    the times of one evidence reference can ask for more windows."""
    if isinstance(text, str) and len(text) in (9, 11) and text.endswith("Z") and is_date_only(text[:-1]):
        date = parse_iso_utc(text[:-1])
        if date is None:
            return None
        return int(any((first is None or first <= date.replace(hour=23, minute=59, second=59, microsecond=999999))
                       and (last is None or last >= date) for first, last in _wall_windows(windows)))
    clock = parse_iso_utc(text)
    if clock is None:
        return None
    day_only = is_date_only(text)
    answers = {clock_in_window(clock, first, last, day_only=day_only) for first, last in _wall_windows(windows)}
    return 1 if True in answers else None if None in answers else 0


def register_functions(connection: sqlite3.Connection) -> None:
    connection.create_function("sx_word", 3, sx_word, deterministic=True)
    connection.create_function("sx_near", 5, functools.partial(sx_near, max_hits=None), deterministic=True)
    connection.create_function("sx_data", 5, sx_data, deterministic=True)
    connection.create_function("sx_wall", 2, sx_wall, deterministic=True)
