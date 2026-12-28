"""Bounded-memory mbox splitting, for a mailbox file and for a ZIP member read as a stream.

``MESSAGE_PARSE_ERRORS`` is what the standard library mail parser raises on damaged headers or an
unknown charset; a collector turns it into a row and goes on with the next message.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

_LINE_READ_BYTES = 64 * 1024
MBOX_MESSAGE_MAX_BYTES = 64 * 1024 * 1024
MESSAGE_PARSE_ERRORS = (ValueError, LookupError, TypeError, AttributeError, AssertionError, RecursionError)


def mbox_separator(line: bytes) -> bool:
    if not line.startswith(b"From ") or not line.endswith(b"\n") or len(line) > _LINE_READ_BYTES:
        return False
    # WHY: writers date the envelope in many forms (ISO, epoch, two-digit year, none), so a sender address is enough;
    # a sentence such as "From Monday we serve tea" names neither an address nor a clock.
    parts = line.split()
    return len(parts) == 2 or parts[1:2] == [b"-"] or b"@" in b"".join(parts[1:2]) or bool(
        re.search(rb"\b\d{1,2}:\d{2}(?::\d{2})?\b", line) and re.search(rb"\b\d{4}\b", line)
    )


class MboxBoundaries:
    """Recognize mboxcl lengths only when the byte count ends at a message boundary."""

    def __init__(self, stream: BinaryIO, *, read_limit: int | None = None) -> None:
        self.stream = stream
        self.read_limit = read_limit
        self.body_end = 0
        self.length: int | None = None
        self.in_headers = True

    def separator(self, line: bytes, offset: int, *, allowed: bool = True) -> bool:
        if offset < self.body_end:
            return False
        if allowed and mbox_separator(line):
            self.in_headers = True
            self.length = None
            return True
        if self.in_headers:
            if line in (b"\n", b"\r\n"):
                self.in_headers = False
                if self.length is not None:
                    end = offset + len(line) + self.length
                    if self._valid_boundary(end):
                        self.body_end = end
            elif match := re.fullmatch(rb"(?i)Content-Length:\s*(\d{1,15})\s*", line):
                self.length = int(match[1])
        return False

    def _valid_boundary(self, end: int) -> bool:
        stream = self.stream
        # WHY: a ZIP member seeks back by inflating it again from its start, once per message.
        if isinstance(stream, zipfile.ZipExtFile) or not stream.seekable() or (self.read_limit is not None and end > self.read_limit):
            return False
        position = stream.tell()
        try:
            stream.seek(end - 1)
            last = stream.read(1)
            if not last or stream.tell() != end:
                return False
            for _ in range(4):
                line = stream.readline(_LINE_READ_BYTES)
                if line not in (b"\n", b"\r\n"):
                    return not line or (last == b"\n" and mbox_separator(line))
                last = b"\n"
            return False
        finally:
            stream.seek(position)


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
        boundaries = MboxBoundaries(self._handle)
        line_start = True
        for line in iter(lambda: self._handle.readline(_LINE_READ_BYTES), b""):
            if line_start and boundaries.separator(line, offset):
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
