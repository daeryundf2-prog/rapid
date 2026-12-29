"""Bounded-memory reads of large exported JSON event logs.

The rows are the ones ``json.loads`` on the whole file gives. The file is
checked in full before the first row is handed out, because a damaged export
is reported as unreadable instead of yielding the rows before the damage.
"""

from __future__ import annotations

import codecs
import json
from collections.abc import Iterator
from pathlib import Path
from typing import TextIO

from ....core.evidence_json import evidence_json_value

WINDOW_CHARS = 1 << 20
EVENT_LIST_KEYS = ("events", "Events", "records", "Rows")
ROOT_ARRAY = -1
_NUMBER_TAIL_CHARS = 3


class NotStreamable(ValueError):
    """The document has no event list to stream, or it is damaged; the caller reads it whole."""


class _Window:
    """A forward-only text window that holds one JSON value at a time."""

    def __init__(self, handle: TextIO) -> None:
        self._handle = handle
        self._text = ""
        self._pos = 0
        self._eof = False

    def _more(self) -> bool:
        """Drop the consumed text and at least double the rest, so one large value is not rescanned per block."""
        block = "" if self._eof else self._handle.read(max(WINDOW_CHARS, len(self._text) - self._pos))
        if not block:
            self._eof = True
            return False
        self._text = self._text[self._pos :] + block
        self._pos = 0
        return True

    def peek(self) -> str:
        while True:
            while self._pos < len(self._text) and self._text[self._pos] in " \t\n\r":
                self._pos += 1
            if self._pos < len(self._text):
                return self._text[self._pos]
            if not self._more():
                return ""

    def take(self, allowed: str) -> str:
        char = self.peek()
        if not char or char not in allowed:
            raise NotStreamable
        self._pos += 1
        return char

    def value(self) -> object:
        self.peek()
        while True:
            try:
                value, end = evidence_json_value(self._text, self._pos)
            except json.JSONDecodeError as exc:
                if self._more():
                    continue
                raise NotStreamable from exc
            # WHY: JSON format: a number of the export can go on in the next block; only a number ends in a digit.
            if self._text[end - 1].isdigit() and len(self._text) - end < _NUMBER_TAIL_CHARS and self._more():
                continue
            self._pos = end
            return value

    def items(self) -> Iterator[object]:
        self.take("[")
        if self.peek() == "]":
            self.take("]")
            return
        while True:
            yield self.value()
            if self.take(",]") == "]":
                return

    def keys(self) -> Iterator[str]:
        """Member names of an object; the caller reads each value before the next name."""
        self.take("{")
        if self.peek() == "}":
            self.take("}")
            return
        while True:
            if self.peek() != '"':
                raise NotStreamable
            yield str(self.value())
            if self.take(",}") == "}":
                return

    def member(self) -> None:
        self.take(":")


def find_event_list(path: Path, encoding: str = "utf-8-sig") -> int:
    """Check the whole document; the ordinal of the member holding its events (:data:`ROOT_ARRAY` for a root array).

    The member is chosen as ``payload.get("events") or payload.get("Events") or ...``
    does on the parsed document: the last value of a repeated name counts and an
    empty list is passed over. Raises :class:`NotStreamable` otherwise.
    """
    with path.open("r", encoding=encoding) as handle:
        window = _Window(handle)
        if window.peek() == "[":
            for _ in window.items():
                pass
            found: int | None = ROOT_ARRAY
        else:
            lists: dict[str, int | None] = {}
            for ordinal, key in enumerate(window.keys()):
                window.member()
                if key not in EVENT_LIST_KEYS:
                    window.value()
                elif window.peek() == "[":
                    lists[key] = ordinal if sum(1 for _ in window.items()) else None
                elif window.value():
                    raise NotStreamable
                else:
                    lists[key] = None
            found = next((lists[key] for key in EVENT_LIST_KEYS if lists.get(key) is not None), None)
        if found is None or window.peek():
            raise NotStreamable
        return found


def iter_event_list(path: Path, position: int, encoding: str = "utf-8-sig") -> Iterator[object]:
    """The elements of the list :func:`find_event_list` located, decoded one at a time."""
    with path.open("r", encoding=encoding) as handle:
        window = _Window(handle)
        if position == ROOT_ARRAY:
            yield from window.items()
            return
        for ordinal, _key in enumerate(window.keys()):
            window.member()
            if ordinal == position:
                yield from window.items()
                return
            window.value()


def utf8_error(path: Path) -> str:
    """Text of the error ``path.read_text("utf-8-sig")`` raises, or ``""`` for a decodable file."""
    decoder = codecs.getincrementaldecoder("utf-8")()
    consumed = 0
    with path.open("rb") as handle:
        if handle.read(len(codecs.BOM_UTF8)) != codecs.BOM_UTF8:
            handle.seek(0)
        while True:
            block = handle.read(WINDOW_CHARS)
            start = consumed - len(decoder.getstate()[0])
            try:
                decoder.decode(block, final=not block)
            except UnicodeDecodeError as exc:
                first, last = start + exc.start, start + exc.end - 1
                where = f"byte 0x{exc.object[exc.start]:02x} in position {first}" if first == last else f"bytes in position {first}-{last}"
                return f"'{exc.encoding}' codec can't decode {where}: {exc.reason}"
            if not block:
                return ""
            consumed += len(block)
