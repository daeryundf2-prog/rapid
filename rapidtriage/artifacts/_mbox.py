"""Bounded-memory mbox splitting, for a mailbox file and for a ZIP member read as a stream.

``MESSAGE_PARSE_ERRORS`` is what the standard library mail parser raises on damaged headers or an
unknown charset; a collector turns it into a row and goes on with the next message.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

_LINE_READ_BYTES = 64 * 1024
MBOX_MESSAGE_MAX_BYTES = 64 * 1024 * 1024
MESSAGE_PARSE_ERRORS = (ValueError, LookupError, TypeError, AttributeError, AssertionError, RecursionError)


def mbox_separator(line: bytes) -> bool:
    return (
        line.startswith(b"From ") and line.endswith(b"\n")
        and (7 if line.endswith(b"\r\n") else 6) < len(line) <= _LINE_READ_BYTES
    )


@dataclass
class MboxMessage:
    raw: bytes
    offset: int
    size: int

    @property
    def truncated(self) -> bool:
        return self.size > len(self.raw)


class MboxReader:
    """Split a stream once, retaining at most one bounded message at a time.

    A separator consumes the preceding LF and any blank lines before the next header.
    Count skipped and excess messages without buffering them. Downloads can select a
    single ordinal and stop as soon as it is yielded.
    """

    def __init__(
        self, handle: BinaryIO, *, message_limit: int | None, skip: int = 0, max_bytes: int | None = None
    ) -> None:
        self._handle = handle
        self._limit = message_limit
        self._skip = skip
        self._max_bytes = MBOX_MESSAGE_MAX_BYTES if max_bytes is None else max_bytes
        self.total = 0
        self.read = 0

    def __iter__(self) -> Iterator[MboxMessage]:
        kept = bytearray()
        size = start = offset = 0
        line_start = True
        for line in iter(lambda: self._handle.readline(_LINE_READ_BYTES), b""):
            if line_start and mbox_separator(line):
                if size:
                    yield from self._finish(kept, start, size - 1)
                kept.clear()
                size = 0
            elif size or line.strip():
                if not size:
                    start = offset
                if self._selected() and len(kept) < self._max_bytes:
                    kept.extend(line[: self._max_bytes - len(kept)])
                size += len(line)
            offset += len(line)
            line_start = line.endswith(b"\n")
        if size:
            yield from self._finish(kept, start, size)

    def _selected(self) -> bool:
        return self.total >= self._skip and (self._limit is None or self.read < self._limit)

    def _finish(self, kept: bytearray, start: int, size: int) -> Iterator[MboxMessage]:
        selected = self._selected()
        self.total += 1
        if selected:
            self.read += 1
            del kept[size:]
            yield MboxMessage(bytes(kept), start, size)
