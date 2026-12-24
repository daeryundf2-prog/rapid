"""Bounded-memory mbox splitting, for a mailbox file and for a ZIP member read as a stream.

``MESSAGE_PARSE_ERRORS`` is what the standard library mail parser raises on damaged headers or an
unknown charset; a collector turns it into a row and goes on with the next message.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

_LINE_READ_BYTES = 64 * 1024
MBOX_MESSAGE_MAX_BYTES = 64 * 1024 * 1024
MESSAGE_PARSE_ERRORS = (ValueError, LookupError, TypeError, AttributeError, AssertionError, RecursionError)
_DATED_SEPARATOR_RE = re.compile(
    rb"From .*\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? +(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +\d{1,2} +\d{1,2}:\d{2}"
)
_ADDRESS_SEPARATOR_RE = re.compile(rb"From \S+@\S+\s*")
_HEADER_LINE_RE = re.compile(rb"[!-9;-~]+[ \t]*:|>From ")


def is_mbox_separator(line: bytes, following: bytes, *, previous_blank: bool) -> bool:
    """Whether ``line`` starts a message rather than being body text such as "From now on we meet at five"."""
    # WHY: RFC 4155 separators carry the delivery date; writers that leave it out still put a blank line before the
    # separator, or name only the sender's address on it, and a header line after it.
    if not line.startswith(b"From ") or not line.endswith(b"\n") or not line[5:].strip():
        return False
    if _DATED_SEPARATOR_RE.match(line):
        return True
    undated = previous_blank or _ADDRESS_SEPARATOR_RE.fullmatch(line)
    return bool(undated and _HEADER_LINE_RE.match(following))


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

    A message ends before a separator line (:func:`is_mbox_separator`); the line break before that line belongs
    to neither message. Past ``message_limit`` messages the rest is only counted, so ``total`` is always the number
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
        line_start = previous_blank = True
        line = self._handle.readline(_LINE_READ_BYTES)
        while line:
            following = self._handle.readline(_LINE_READ_BYTES)
            if line_start and is_mbox_separator(line, following, previous_blank=previous_blank):
                if not blank:
                    message = self._finish(kept, start, size - 1)
                    if message is not None:
                        yield message
                kept, kept_bytes, size, blank = [], 0, 0, True
                start = offset + len(line)
            else:
                if self.read < self._limit and kept_bytes < MBOX_MESSAGE_MAX_BYTES:
                    kept.append(line)
                    kept_bytes += len(line)
                size += len(line)
                blank = blank and not line.strip()
            offset += len(line)
            previous_blank = line_start and not line.strip(b"\r\n")
            line_start = line.endswith(b"\n")
            line = following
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
