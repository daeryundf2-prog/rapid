"""Row-level SQL functions registered on the index connection."""

from __future__ import annotations

import datetime as dt
import functools
import json
import re
import sqlite3
from collections.abc import Iterator
from functools import lru_cache

from ...evidence_volumes import WINDOWS_VOLUME_FOLDERS
from ...filetime import clock_in_window, is_date_only, parse_iso_utc
from ..textutil import EPOCH, epoch_ms, fold, nfc, parse_offset

# ---------------------------------------------------------------------------
# SQL functions (row-level predicates; linear time -- regexes never run in SQLite)
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=256)
def _word_regex(term: str, cased: bool = False) -> re.Pattern[str]:
    # WHY: Seeking the first literal skips unrelated offsets. Check the boundary
    # before the rest of the term, even when the first character is a newline.
    left = r"(?<!\w.)" if term else r"(?<!\w)"
    return re.compile(re.escape(term[:1]) + left + re.escape(term[1:]) + r"(?!\w)", re.DOTALL | (0 if cased else re.IGNORECASE))


@functools.lru_cache(maxsize=256)
def _literal_regex(term: str) -> re.Pattern[str]:
    return re.compile(re.escape(term), re.IGNORECASE)


def sx_word(text: object, term: object, cased: object = 0) -> int:
    if not isinstance(text, str) or not isinstance(term, str):
        return 0
    return 1 if _word_regex(nfc(term), bool(cased)).search(text) else 0


_WORD_START_RE = re.compile(r"(?<!\w)\w")


def sx_telephone(text: object, pattern: object) -> int:
    """Whether ``text`` holds the telephone number that ``pattern`` (``row_values.telephone_forms``) describes."""
    return int(isinstance(text, str) and _telephone(str(pattern)).search(text) is not None)


@lru_cache(maxsize=64)
def _telephone(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def sx_near(text: object, left: object, right: object, distance: object, cased: object = 0) -> int:
    """Both phrases occur within ``distance`` words of each other (without case unless ``cased``)."""
    if not isinstance(text, str) or not isinstance(left, str) or not isinstance(right, str):
        return 0
    form = nfc if cased else fold
    folded = form(text)
    a, b = form(left), form(right)
    first_a, first_b = folded.find(a), folded.find(b)
    if first_a < 0 or first_b < 0:
        return 0

    first_word = _WORD_START_RE.search(folded)
    if first_word is None:
        return 0
    limit = int(distance or 0)
    if limit < 0:
        return 0

    def remaining_hits(needle: str, index: int) -> Iterator[int]:
        for _ in range(999):  # WHY: The initial offset counts toward the 1,000-hit cap.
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
            return 1
        if following is None:
            return 0
        lo, hi, earlier, later = hi, following, later, earlier
    return 1


def sx_data(text: object, name: object, value: object, prefix: object) -> int:
    """An EventData ``Name=Value`` line of the row text equals (or, with ``prefix``, starts with) the value."""
    if not isinstance(text, str) or not isinstance(name, str):
        return 0
    wanted_name = fold(name)
    wanted = fold(value)
    for line in text.split("\n"):
        key, sep, rest = line.partition("=")
        if not sep or fold(key) != wanted_name:
            continue
        candidate = fold(rest)
        if (prefix and candidate.startswith(wanted)) or candidate == wanted:
            return 1
    return 0


@functools.lru_cache(maxsize=512)
def _millisecond_windows(windows: str) -> list[tuple[int | None, int | None]]:
    return json.loads(windows)


@functools.lru_cache(maxsize=512)
def _wall_windows(windows: str) -> list[tuple[dt.datetime | None, dt.datetime | None]]:
    return [
        tuple(None if ms is None else EPOCH + dt.timedelta(milliseconds=ms) for ms in window) for window in _millisecond_windows(windows)
    ]


def sx_wall(text: object, windows: str) -> int | None:
    """Whether a wall clock or a calendar day lies in one of ``windows`` (JSON ``[[low, high], ...]`` in epoch ms, inclusive; null = open).

    ``None``: its zone or time of day decides (:func:`clock_in_window`). WHY: SQLite before 3.48 passes a function at most 127 values, and
    the times of one evidence reference can ask for more windows."""
    if isinstance(text, str) and "@" in text:
        day, _, zone = text.partition("@")
        midnight, offset = parse_iso_utc(day), parse_offset(zone)
        if midnight is None or offset is None:
            return None
        first = epoch_ms(midnight) - int(offset.total_seconds()) * 1000
        last = first + 86_400_000 - 1
        overlaps = False
        for low, high in _millisecond_windows(windows):
            if (low is None or low <= first) and (high is None or high >= last):
                return 1
            if (low is None or low <= last) and (high is None or high >= first):
                overlaps = True
        return None if overlaps else 0
    clock = parse_iso_utc(text)
    if clock is None:
        return None
    day_only = is_date_only(text)
    answers = {clock_in_window(clock, first, last, day_only=day_only) for first, last in _wall_windows(windows)}
    return 1 if True in answers else None if None in answers else 0


_DRIVE_FOLDER_PATH_RE = re.compile(
    rf"(?:/(?!(?:{'|'.join(map(re.escape, map(str.lower, WINDOWS_VOLUME_FOLDERS)))})/)[^/]+)??"
    r"(?:/uploads/[^/]+)?/(?:%5c%5c[.?]%5c)?(?P<letter>[a-z])(?::|%3a)?(?P<rest>/.*)",
    re.DOTALL,
)


def sx_drive(path_fold: object) -> str | None:
    """``c:/users/x`` of a folded evidence path below the drive folder of a triage collection, else ``None``.

    The layouts are those of ``core/evidence_volumes.py``: a drive folder in the evidence root or in ``uploads/<accessor>``, also
    one folder deeper when that folder is none of a Windows volume."""
    match = _DRIVE_FOLDER_PATH_RE.fullmatch(path_fold) if isinstance(path_fold, str) else None
    return f"{match['letter']}:{match['rest']}" if match is not None else None


def register_functions(connection: sqlite3.Connection) -> None:
    connection.create_function("sx_word", 3, sx_word, deterministic=True)
    connection.create_function("sx_telephone", 2, sx_telephone, deterministic=True)
    connection.create_function("sx_near", 5, sx_near, deterministic=True)
    connection.create_function("sx_data", 4, sx_data, deterministic=True)
    connection.create_function("sx_wall", 2, sx_wall, deterministic=True)
    connection.create_function("sx_drive", 1, sx_drive, deterministic=True)
