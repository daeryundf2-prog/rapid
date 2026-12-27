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
    """Messages of an mbox stream, one in memory at a time, each at most ``MBOX_MESSAGE_MAX_BYTES``.

    A message ends before a line ``From <text>``; the line break before that line belongs to neither
    message, nor do blank lines right after it. Past ``message_limit`` messages the rest is only counted, so ``total`` is always the number
    of messages in the part of the stream that could be read and ``read`` how many were handed out.
    """

    def __init__(self, handle: BinaryIO, *, message_limit: int) -> None:
        self._handle = handle
        self._limit = message_limit
        self.total = 0
        self.read = 0

    def __iter__(self) -> Iterator[MboxMessage]:
        kept: list[bytes] = []
        kept_bytes = size = start = offset = 0
        blank = True
        line_start = True
        for line in iter(lambda: self._handle.readline(_LINE_READ_BYTES), b""):
            if line_start and mbox_separator(line):
                if not blank:
                    message = self._finish(kept, start, size - 1)
                    if message is not None:
                        yield message
                kept, kept_bytes, size, blank = [], 0, 0, True
                start = offset + len(line)
            elif blank and not line.strip():
                start = offset + len(line)
            else:
                blank = False
                if self.read < self._limit and kept_bytes < MBOX_MESSAGE_MAX_BYTES:
                    kept.append(line)
                    kept_bytes += len(line)
                size += len(line)
            offset += len(line)
            line_start = line.endswith(b"\n")
        if not blank:
            message = self._finish(kept, start, size)
            if message is not None:
                yield message

    def _finish(self, kept: list[bytes], start: int, size: int) -> MboxMessage | None:
        self.total += 1
        if self.read >= self._limit:
            return None
        self.read += 1
        return MboxMessage(b"".join(kept)[: min(size, MBOX_MESSAGE_MAX_BYTES)], start, size)
