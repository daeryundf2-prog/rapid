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
* :func:`search_haystack` - the values of a row as one text. A keyword is typed
  as the value reads (``C:\\Users\\kim``), and key names are not evidence.
* :func:`json_search_text` - the text of a JSON-encoded row, keys included, with
  its string escapes undone: what the FTS indexes store (a superset of the above).
* :func:`lowered_offset_map` - offsets found in ``text.lower()`` back to ``text``.
* :func:`locate_normalized` - find a normalized needle in original text and
  return the matching span on the NFC form of that text, for previews.
  Normalization changes string length (NFD -> NFC shrinks, ``ß`` -> ``ss``
  grows), so offsets found in normalized text must not slice the original.
"""

from __future__ import annotations

import functools
import re
import unicodedata
from bisect import bisect_right
from collections.abc import Callable, Mapping

from .evidence_text import plain_text

__all__ = [
    "json_search_text",
    "locate_normalized",
    "lowered_offset_map",
    "normalize_nfc",
    "normalize_search_term",
    "normalize_search_text",
    "search_haystack",
]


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


def search_haystack(row: object) -> str:
    """The string and number values of ``row``, one per line; key names, booleans and nulls left out.

    WHY: a key name (``path``, ``sha256``) in the searched text reported every evidence row as a hit.
    """
    values: list[str] = []
    pending = [row]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            values.append(item)
        elif isinstance(item, Mapping):
            pending.extend(reversed(item.values()))
        elif isinstance(item, (list, tuple)):
            pending.extend(reversed(item))
        elif isinstance(item, (int, float)) and not isinstance(item, bool):
            values.append(str(item))
    return plain_text("\n".join(values))


@functools.lru_cache(maxsize=8192)
def normalize_search_term(value: str) -> str:
    """Cached :func:`normalize_search_text` for short, repeated needles (rule terms, keywords)."""
    return normalize_search_text(value)


def lowered_offset_map(text: str, lowered: str) -> Callable[[int], int]:
    """Map a character offset in ``lowered`` (``text.lower()``) to the offset of that character in ``text``.

    ``İ`` (U+0130) is the only character whose lower case is longer (``i`` + U+0307).
    """
    if len(lowered) == len(text):
        return lambda offset: offset
    added = [match.start() + count for count, match in enumerate(re.finditer("\u0130", text), start=1)]
    return lambda offset: offset - bisect_right(added, offset)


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
