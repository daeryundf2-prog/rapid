"""HTTP/1 requests of one direction of a TCP connection, put together from its segments."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ", b"PROPFIND ")
_REQUEST_LINE = re.compile(rb"([A-Z]+) (.+?)(?: HTTP/(\d\.\d))?\s*\Z")
_HEADER_END = re.compile(rb"\r?\n\r?\n")
_MAX_HEADER_BYTES = 64 * 1024
_MAX_WAITING = 32
_HALF = 1 << 31


@dataclass(slots=True)
class HttpRequest:
    packet: int
    time: int | None
    method: str
    target: str
    headers: dict[str, str]
    complete: bool
    """Whether the end of the header was captured."""


@dataclass(slots=True)
class RequestStream:
    """Feed it the segments one side sent, in captured order; requests come out as their headers are complete."""

    requests: list[HttpRequest] = field(default_factory=list)
    _next: int | None = None
    _header: bytearray = field(default_factory=bytearray)
    _body_left: int = 0
    _started: tuple[int, int | None] = (0, None)
    _waiting: dict[int, tuple[bytes, int, int, int | None]] = field(default_factory=dict)

    def restart(self, sequence: int) -> None:
        """A new connection between the same addresses and ports begins at ``sequence``."""
        self.finish()
        self._next, self._body_left = sequence, 0

    def feed(self, sequence: int, content: bytes, missing: int, packet: int, time: int | None) -> None:
        if self._next is None:
            self._next = sequence
        ahead = (sequence - self._next) & 0xFFFFFFFF
        if ahead >= _HALF:
            # WHY: a retransmission repeats bytes that were read; only what goes beyond them is new.
            known = (1 << 32) - ahead
            if known >= len(content) + missing:
                return
            content, missing = content[known:], missing if known <= len(content) else missing - (known - len(content))
        elif ahead:
            self._waiting.setdefault(sequence, (content, missing, packet, time))
            if len(self._waiting) <= _MAX_WAITING:
                return
            self._skip_gap()
            return
        self._accept(content, missing, packet, time)
        self._take_waiting()

    def finish(self) -> list[HttpRequest]:
        """Every request; one whose header was not captured to its end is marked."""
        while self._waiting:
            self._skip_gap()
        self._end_header()
        return self.requests

    def _skip_gap(self) -> None:
        """The capture lost a segment: go on behind it."""
        self._end_header()
        self._body_left = 0
        assert self._next is not None
        reached = self._next
        self._next = min(self._waiting, key=lambda sequence: (sequence - reached) & 0xFFFFFFFF)
        self._take_waiting()

    def _take_waiting(self) -> None:
        while self._waiting:
            assert self._next is not None
            segment = self._waiting.pop(self._next, None)
            if segment is None:
                reached = self._next
                stale = [sequence for sequence in self._waiting if (sequence - reached) & 0xFFFFFFFF >= _HALF]
                if not stale:
                    return
                for sequence in stale:
                    self.feed(sequence, *self._waiting.pop(sequence))
                continue
            self._accept(*segment)

    def _accept(self, content: bytes, missing: int, packet: int, time: int | None) -> None:
        assert self._next is not None
        self._next = (self._next + len(content) + missing) & 0xFFFFFFFF
        if self._body_left:
            skipped = min(self._body_left, len(content))
            content = content[skipped:]
            self._body_left -= skipped
        while content or self._header:
            if not self._header:
                if not content.startswith(_METHODS) and not any(method.startswith(content) for method in _METHODS):
                    break
                self._started = (packet, time)
            scanned = max(0, len(self._header) - 3)
            self._header += content
            content = b""
            if len(self._header) >= 9 and not self._header.startswith(_METHODS):
                self._header.clear()
                break
            end = _HEADER_END.search(self._header, scanned)
            if end is None:
                if len(self._header) > _MAX_HEADER_BYTES:
                    self._end_header()
                break
            rest = bytes(self._header[end.end() :])
            del self._header[end.start() :]
            request = self._emit(complete=True)
            length = request.headers.get("content-length", "") if request else ""
            self._body_left = int(length) if length.isascii() and length.isdecimal() else 0
            skipped = min(self._body_left, len(rest))
            self._body_left -= skipped
            content = rest[skipped:]
        if missing:
            self._end_header()
            self._body_left = max(0, self._body_left - missing)

    def _end_header(self) -> None:
        if self._header:
            self._emit(complete=False)

    def _emit(self, *, complete: bool) -> HttpRequest | None:
        lines = re.split(rb"\r?\n", bytes(self._header))
        self._header.clear()
        line = _REQUEST_LINE.match(lines[0])
        # WHY: RTSP and SIP requests look the same but for the version; in a cut header the version may be missing.
        if line is None or (line[3] is None and complete):
            return None
        headers: dict[str, str] = {}
        for raw in lines[1:]:
            name, colon, value = raw.partition(b":")
            if colon:
                headers.setdefault(name.decode("latin-1").strip().lower(), value.decode("utf-8", "backslashreplace").strip())
        request = HttpRequest(
            *self._started, line[1].decode("ascii"), line[2].decode("utf-8", "backslashreplace"), headers, complete
        )
        self.requests.append(request)
        return request
