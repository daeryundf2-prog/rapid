"""Unicode normalization for search matching and indexing.

Evidence text arrives in mixed normalization forms: macOS (HFS+/APFS) file
names and many Mac-authored documents carry NFD text, so Korean syllables are
stored as decomposed Hangul jamo ("진정서" becomes 9 jamo code points) and an
NFC keyword typed on Windows never matches with plain ``str.lower()``.
``str.lower()`` also misses full case folding (``ß``/``ss``, ``İ``).

Only matching and indexing normalize. Provider output values stay as parsed.

* :func:`normalize_search_text` - NFC then full casefold. Apply it to BOTH the
  haystack and the needle of substring / token matching. For ASCII input it is
  identical to ``str.lower()``.
* :func:`normalize_nfc` - NFC only. Used where something else already folds
  case (SQLite FTS5 ``unicode61`` tokenizer, ``re.IGNORECASE``) and where
  casefolding would change meaning (regex patterns: ``\\D`` must not become
  ``\\d``). ``unicode61`` folds case and strips diacritics but does not compose
  Hangul jamo, so NFC on both the inserted text and the MATCH query is what
  makes NFD Korean searchable.
* :func:`json_search_text` - the text of a JSON-encoded row with its string
  escapes undone. A keyword is typed as the value reads (``C:\\Users\\kim``),
  not as JSON writes it (``C:\\\\Users\\\\kim``).
* :class:`FoldedText` - normalized text for a search whose hits cite offsets of the original text.
* :func:`locate_normalized` - find a normalized needle in original text and
  return the matching span on the NFC form of that text, for previews.
  Normalization changes string length (NFD -> NFC shrinks, ``ß`` -> ``ss``
  grows), so offsets found in normalized text must not slice the original.
"""

from __future__ import annotations

import functools
import heapq
import re
import unicodedata
from bisect import bisect_right
from collections.abc import Iterable, Iterator

from .evidence_text import plain_text

__all__ = [
    "FoldedText",
    "first_hits",
    "json_search_text",
    "locate_normalized",
    "normalize_nfc",
    "normalize_search_term",
    "normalize_search_text",
]


_PIECE_CHARS = 4096
# WHY: ASCII, compatibility jamo, Hangul syllables and ideographs never compose with the character before them (Unicode TR15), so the evidence text can be cut there.
_UNIT_START = re.compile("[\x00-\x7f\u3131-\u318e\u4e00-\u9fff\uac00-\ud7a3]")


def normalize_nfc(value: str) -> str:
    """Return ``value`` in NFC (canonical composition); ASCII is returned as-is."""
    if value.isascii():
        return value
    return unicodedata.normalize("NFC", value)


def normalize_search_text(value: str) -> str:
    """Return the canonical caseless form used for search matching.

    ``unicodedata.normalize("NFC", value).casefold()``; equals ``value.lower()``
    for ASCII input.
    """
    if value.isascii():
        return value.lower()
    return unicodedata.normalize("NFC", value).casefold()


_JSON_ESCAPES = (('\\"', '"'), ("\\n", "\n"), ("\\r", "\r"), ("\\t", "\t"), ("\\b", "\b"), ("\\f", "\f"))
_JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-f]{4})")


def json_search_text(encoded: str) -> str:
    """``encoded`` (``json.dumps(..., ensure_ascii=False)`` output) with its RFC 8259 string escapes undone."""
    if "\\" not in encoded:
        return plain_text(encoded)
    # WHY: the JSON format has no raw control character, so NUL can stand for the escaped backslash until the other escapes are undone.
    text = encoded.replace("\\\\", "\0")
    for escape, char in _JSON_ESCAPES:
        text = text.replace(escape, char)
    if "\\" not in text:
        return plain_text(text.replace("\0", "\\"))
    return plain_text("\\".join(_JSON_UNICODE_ESCAPE_RE.sub(lambda match: chr(int(match[1], 16)), part) for part in text.split("\0")))


@functools.lru_cache(maxsize=8192)
def normalize_search_term(value: str) -> str:
    """Cached :func:`normalize_search_text` for short, repeated needles (rule terms, keywords)."""
    return normalize_search_text(value)


class FoldedText:
    """``text`` as :func:`normalize_search_text` reads it (``folded``), with the way back to its own offsets.

    A match found in ``folded`` is cited in the evidence text as stored: :meth:`span` gives its offsets
    in ``text``. A decomposed syllable, or ``ß`` folded to ``ss``, is one unit: a match of a part covers it all.
    Offsets are equal when NFC text keeps its length, because every code point folds to at least one.
    """

    __slots__ = ("_folded_starts", "_same", "_starts", "_units", "folded", "text")

    def __init__(self, text: str) -> None:
        self.text = text
        self._starts, self._folded_starts, self.folded = _fold_parts(text, () if text.isascii() else _pieces(text))
        self._same = text.isascii() or (len(self.folded) == len(text) and unicodedata.is_normalized("NFC", text))
        self._units: tuple[int, list[int], list[int]] = (-1, [], [])

    def find(self, needle: str) -> Iterator[tuple[int, int]]:
        """Offsets in ``text`` of each match of the normalized ``needle``, one per place."""
        position, last = 0, -1
        while needle and (index := self.folded.find(needle, position)) >= 0:
            begin, end = self.span(index, index + len(needle))
            if begin > last:
                yield begin, end
                last = begin
            position = index + len(needle)

    def span(self, start: int, end: int) -> tuple[int, int]:
        """Offsets in ``text`` of the non-empty ``folded[start:end]``."""
        if self._same:
            return start, end
        return self._unit(start)[0], self._unit(end - 1)[1]

    def _unit(self, offset: int) -> tuple[int, int]:
        """The unit of ``text`` that holds the character ``folded[offset]``."""
        piece = bisect_right(self._folded_starts, offset) - 1
        begin = self._starts[piece]
        if self._units[0] != piece:
            text = self.text[begin : self._starts[piece + 1]]
            self._units = (piece, *_fold_parts(text, _unit_starts(text))[:2])
        _, starts, folded_starts = self._units
        unit = bisect_right(folded_starts, offset - self._folded_starts[piece]) - 1
        return begin + starts[unit], begin + starts[unit + 1]


def first_hits(text: FoldedText, terms: Iterable[str]) -> Iterator[tuple[int, int, str]]:
    """``(begin, end, term)`` of every term's matches in text order, so a cut list holds the first ones of the text."""

    def hits(term: str) -> Iterator[tuple[int, int, str]]:
        for begin, end in text.find(normalize_search_term(term)):
            yield begin, end, term

    return heapq.merge(*map(hits, terms), key=lambda hit: hit[0])


def _fold_parts(text: str, cuts: Iterable[int]) -> tuple[list[int], list[int], str]:
    """``(offsets in text, offsets in the folded text)`` of the parts between ``cuts`` with both ends, and the folded
    text. Folding part by part keeps ``str.casefold``'s working buffer (12 bytes a character) small."""
    starts, folded_starts, folded = [0], [0], []
    for cut in (*cuts, len(text)):
        folded.append(normalize_search_text(text[starts[-1] : cut]))
        folded_starts.append(folded_starts[-1] + len(folded[-1]))
        starts.append(cut)
    return starts, folded_starts, "".join(folded)


def _pieces(text: str) -> Iterator[int]:
    """Cuts about every ``_PIECE_CHARS``, each before a character that composes with nothing in front of it."""
    position = _PIECE_CHARS
    while (found := _UNIT_START.search(text, position)) is not None:
        yield found.start()
        position = found.start() + _PIECE_CHARS


def _unit_starts(text: str) -> Iterator[int]:
    """Where each part of ``text`` starts that NFC normalizes on its own."""
    begin = 0
    for index in range(1, len(text)):
        char = text[index]
        if _UNIT_START.match(char) is None:
            if unicodedata.combining(unicodedata.normalize("NFD", char)[0]):
                continue
            unit = text[begin:index]
            if normalize_nfc(unit + char) != normalize_nfc(unit) + normalize_nfc(char):
                continue
        begin = index
        yield index


def locate_normalized(text: str, needle: str) -> tuple[str, int, int] | None:
    """Find ``needle`` (any form) in ``text`` under :func:`normalize_search_text`.

    Returns ``(display_text, start, end)`` where ``display_text`` is the NFC
    form of ``text`` (identical to ``text`` when it is already NFC) and
    ``display_text[start:end]`` covers the match, or ``None`` when absent.
    The span is mapped back from casefolded offsets character by character,
    so length-changing folds (``ß`` -> ``ss``) never shift the preview window.
    """
    folded_needle = normalize_search_text(needle)
    if not folded_needle:
        return None
    display = normalize_nfc(text)
    folded = display.lower() if display.isascii() else display.casefold()
    index = folded.find(folded_needle)
    if index < 0:
        return None
    end_folded = index + len(folded_needle)
    if len(folded) == len(display):
        # casefold maps each code point to >= 1 code points, so equal total
        # length means every code point folded to exactly one: offsets agree.
        return display, index, end_folded
    start = -1
    end = len(display)
    consumed = 0
    for position, char in enumerate(display):
        width = len(char.casefold())
        if start < 0 and consumed + width > index:
            start = position
        consumed += width
        if consumed >= end_folded:
            end = position + 1
            break
    return display, max(start, 0), end
