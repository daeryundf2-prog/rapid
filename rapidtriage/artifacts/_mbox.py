"""Bounded-memory mbox splitting, for a mailbox file and for a ZIP member read as a stream.

``MESSAGE_PARSE_ERRORS`` is what the standard library mail parser raises on damaged headers or an
unknown charset; a collector turns it into a row and goes on with the next message.
"""

from __future__ import annotations

import re
import zipfile
from array import array
from bisect import bisect_left
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import chain
from typing import BinaryIO

_LINE_READ_BYTES = 64 * 1024
MBOX_MESSAGE_MAX_BYTES = 64 * 1024 * 1024
MESSAGE_PARSE_ERRORS = (ValueError, LookupError, TypeError, AttributeError, AssertionError, RecursionError)


_MAIL_HEADER = re.compile(
    rb"(?:return-path|received|delivered-to|from|to|cc|subject|date|message-id|mime-version|content-type|reply-to|sender|status|x-[\w-]+):",
    re.IGNORECASE,
)
# Without a blank line, require the envelope date to look like a date, not a time range in prose.
_DATED_ENVELOPE = re.compile(
    rb"From \S+\s+(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+)?"
    rb"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+"
    rb"\d{1,2}:\d{2}(?::\d{2})?\s+(?:[A-Z]{1,5}\s+|[+-]\d{4}\s+)?\d{4}\b",
    re.IGNORECASE,
)
_CONTENT_LENGTH = re.compile(rb"Content-Length:\s*(\d{1,15})\s*", re.IGNORECASE)
_CLOCK = re.compile(rb"\b\d{1,2}:\d{2}(?::\d{2})?\b")
_YEAR = re.compile(rb"\b\d{4}\b")


def mbox_separator(line: bytes, following: bytes = b"") -> bool:
    """Whether ``line`` starts a message; ``following`` is the line after it."""
    if not line.startswith(b"From ") or not line.endswith(b"\n") or len(line) > _LINE_READ_BYTES:
        return False
    # WHY: The mbox format allows many envelope dates or none. The sender identifies the boundary.
    # a sentence such as "From Monday we serve tea" names neither an address nor a clock.
    parts = line.split()
    if len(parts) == 2 or parts[1:2] == [b"-"] or b"@" in b"".join(parts[1:2]):
        return True
    clock, year = _CLOCK.search(line), _YEAR.search(line)
    # A time range in the body can include a year and be followed by a literal "Subject:" line.
    if clock and line[clock.end():].lstrip().lower().startswith(b"to "):
        return False
    # WHY: an older envelope format has a two-digit year or no clock ("From joe Sat Jan  3 01:05:34 96"); the mail header after it decides.
    return bool(clock and year or (clock or year) and _MAIL_HEADER.match(following))


def lines_with_next(stream: BinaryIO) -> Iterator[tuple[bytes, bytes]]:
    """``(line, the line after it)``; a line longer than ``_LINE_READ_BYTES`` comes in pieces."""
    line = stream.readline(_LINE_READ_BYTES)
    while line:
        following = stream.readline(_LINE_READ_BYTES)
        yield line, following
        line = following


def mbox_body_ends(stream: BinaryIO, consume: Callable[[bytes], object]) -> array:
    """Offsets accepted by the length check, recorded during a forward pass over a compressed member."""
    ends = array("Q")
    offset = 0
    tail = b""
    for line, following in chain(lines_with_next(stream), [(b"", b"")]):
        if not line or (line.startswith(b"From ") and (not offset or tail.endswith(b"\n")) and mbox_separator(line, following)):
            candidates = [offset]
            cursor = len(tail)
            for _ in range(3):
                if not cursor or tail[cursor - 1] != 10:
                    break
                cursor -= 1
                candidates.append(offset - len(tail) + cursor)
                if cursor and tail[cursor - 1] == 13:
                    cursor -= 1
                    candidates.append(offset - len(tail) + cursor)
            ends.extend(reversed(candidates))
        if not line:
            break
        consume(line)
        tail = line[-6:] if len(line) > 5 else (tail + line)[-6:]
        offset += len(line)
    return ends


class MboxBoundaries:
    """Recognize mboxcl lengths only when the byte count ends at a message boundary."""

    def __init__(self, stream: BinaryIO, *, read_limit: int | None = None, ends: array | None = None) -> None:
        self.ends = ends
        self.stream = stream
        self.read_limit = read_limit
        self.body_end = 0
        self.length: int | None = None
        self.in_headers = True
        self.enclosed = 0
        """Lines inside the declared lengths that start a message with its own header."""

    def separator(self, line: bytes, offset: int, following: bytes = b"", *, require_dated_header: bool = False) -> bool:
        if not self.in_headers and not line.startswith(b"From "):
            return False
        if offset < self.body_end:
            if mbox_separator(line, following) and _MAIL_HEADER.match(following):
                self.enclosed += 1
            return False
        if mbox_separator(line, following):
            if require_dated_header and offset != self.body_end and not (_DATED_ENVELOPE.match(line) and _MAIL_HEADER.match(following)):
                self.body_end = 0
                return False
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
            elif match := _CONTENT_LENGTH.fullmatch(line):
                self.length = int(match[1])
        return False

    def message_size(self, offset: int, size: int, previous: bytes, separator: bytes) -> int:
        """Exclude the separator, retaining exactly the body bytes of a verified Content-Length."""
        start = offset - size
        if self.body_end > start:
            return self.body_end - start
        if not separator or not size:
            return size
        width = 2 if previous.endswith(b"\r\n") and separator.endswith(b"\r\n") else 1
        return max(0, size - width)

    def _valid_boundary(self, end: int) -> bool:
        stream = self.stream
        # WHY: a ZIP member seeks back by inflating it again from its start, once per message.
        if self.read_limit is not None and end > self.read_limit:
            return False
        if self.ends is None and isinstance(getattr(stream, "raw", stream), zipfile.ZipExtFile) and stream.seekable():
            position = stream.tell()
            stream.seek(0)
            self.ends = mbox_body_ends(stream, lambda _: None)
            stream.seek(position)
        if self.ends is not None:
            index = bisect_left(self.ends, end)
            return index < len(self.ends) and self.ends[index] == end
        if not stream.seekable():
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
                    return not line or (last == b"\n" and mbox_separator(line, stream.readline(_LINE_READ_BYTES)))
                last = b"\n"
            return False
        finally:
            stream.seek(position)


@dataclass
class MboxMessage:
    raw: bytes
    offset: int
    size: int
    enclosed: int = 0
    """Starts of other messages that its declared ``Content-Length`` covers."""

    @property
    def truncated(self) -> bool:
        return self.size > len(self.raw)


def enclosed_mail_fields(count: int) -> dict[str, object]:
    """Row fields of a message whose declared length covers the start of ``count`` others."""
    if not count:
        return {}
    return {
        "enclosed_mail_start_count": count,
        "incomplete_note_ko": f"Content-Length로 정한 본문 안에 다른 메일의 시작으로 보이는 곳이 {count:,}군데 있습니다. 한 통으로 읽었으니 원본을 확인하세요",
    }


class MboxReader:
    """Split a stream once, retaining at most one bounded message at a time.

    A separator consumes its preceding line break and any blank lines before the next header.
    Count skipped and excess messages without buffering them. Downloads can select a
    single ordinal and stop as soon as it is yielded.
    """

    def __init__(
        self, handle: BinaryIO, *, message_limit: int | None, skip: int = 0, max_bytes: int | None = None,
        ends: array | None = None,
    ) -> None:
        self._handle = handle
        self._ends = ends
        self._limit = message_limit
        self._skip = skip
        self._max_bytes = MBOX_MESSAGE_MAX_BYTES if max_bytes is None else max_bytes
        self.total = 0
        self.read = 0

    def __iter__(self) -> Iterator[MboxMessage]:
        kept = bytearray()
        size = start = offset = 0
        boundaries = MboxBoundaries(self._handle, ends=self._ends)
        tail = b""
        selected = self._selected()
        for line, following in lines_with_next(self._handle):
            if (not offset or tail.endswith(b"\n")) and boundaries.separator(line, offset, following):
                if size:
                    size = boundaries.message_size(offset, size, tail, line)
                    yield from self._finish(kept, start, size, boundaries.enclosed)
                    selected = self._selected()
                kept.clear()
                size = boundaries.enclosed = 0
            elif size or line.strip():
                if not size:
                    start = offset
                size += len(line)
                if selected and size <= self._max_bytes:
                    kept.extend(line)
                elif selected and len(kept) < self._max_bytes:
                    kept.extend(line[: self._max_bytes - len(kept)])
            offset += len(line)
            tail = line if len(line) > 1 else tail[-1:] + line
        if size:
            size = boundaries.message_size(offset, size, tail, b"")
            yield from self._finish(kept, start, size, boundaries.enclosed)

    def _selected(self) -> bool:
        return self.total >= self._skip and (self._limit is None or self.read < self._limit)

    def _finish(self, kept: bytearray, start: int, size: int, enclosed: int) -> Iterator[MboxMessage]:
        selected = self._selected()
        self.total += 1
        if selected:
            self.read += 1
            del kept[size:]
            yield MboxMessage(bytes(kept), start, size, enclosed)
