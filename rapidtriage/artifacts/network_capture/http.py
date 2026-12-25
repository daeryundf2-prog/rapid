"""HTTP/1 requests of one direction of a TCP connection, put together from its segments."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"CONNECT ", b"PATCH ", b"TRACE ", b"PROPFIND ")
_REQUEST_LINE = re.compile(rb"([A-Z]+) (.+?)(?: HTTP/(\d\.\d))?\s*\Z")
_HEADER_END = re.compile(rb"\r?\n\r?\n")
_MAX_HEADER_BYTES = 64 * 1024
_MAX_WAITING = 32
_START_SEGMENTS = 4
"""Segments held back to find the first one, when neither the start of the connection nor of a request was captured."""
_WHOLE_LINE = re.compile(rb"[A-Z]+ \S+ HTTP/1\.\d\r?\n")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}\s*(?:;.*)?\Z", re.DOTALL)
_MAX_CHUNK_LINE = 1024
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
    _chunk_line: bytearray | None = None
    """Start of the next chunk-size line while the body of a request comes in chunks."""
    _trailer: bool = False
    """The last chunk was read; the lines up to an empty one end the body."""
    _answers: bool = False
    """This side sent a response, so what looks like a request in it is content."""
    _lost: bool = False
    """The place in the conversation is unknown, so only a whole request line starts a request."""
    _started: tuple[int, int | None] = (0, None)
    _waiting: dict[int, tuple[bytes, int, int, int | None]] = field(default_factory=dict)

    def restart(self, sequence: int) -> None:
        """A new connection between the same addresses and ports begins at ``sequence``."""
        self.finish()
        self._next, self._answers = sequence, False
        self._leave_body(lost=False)

    def feed(self, sequence: int, content: bytes, missing: int, packet: int, time: int | None) -> None:
        if self._next is None:
            self._waiting.setdefault(sequence, (content, missing, packet, time))
            if content.startswith(_METHODS) or len(self._waiting) >= _START_SEGMENTS:
                self._start()
            return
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
        if self._next is None and self._waiting:
            self._start()
        while self._waiting:
            self._skip_gap()
        self._end_header()
        return self.requests

    def _start(self) -> None:
        """Begin with the earliest of the segments held back."""
        some = next(iter(self._waiting))
        self._next = min(self._waiting, key=lambda sequence: (sequence - some + _HALF) & 0xFFFFFFFF)
        self._take_waiting()

    def _skip_gap(self) -> None:
        """The capture lost a segment: go on behind it."""
        assert self._next is not None
        reached = self._next
        self._next = min(self._waiting, key=lambda sequence: (sequence - reached) & 0xFFFFFFFF)
        self._pass_over((self._next - reached) & 0xFFFFFFFF)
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

    def _pass_over(self, missing: int) -> None:
        """``missing`` bytes were not captured: harmless inside a body of known length, else the place is lost."""
        if missing <= self._body_left:
            self._body_left -= missing
        else:
            self._end_header()
            self._leave_body(lost=True)

    def _leave_body(self, *, lost: bool) -> None:
        self._body_left, self._chunk_line, self._trailer, self._lost = 0, None, False, lost

    def _skip_body(self, content: bytes) -> bytes:
        """What of ``content`` follows the body of the last request."""
        while content:
            if self._body_left:
                skipped = min(self._body_left, len(content))
                self._body_left -= skipped
                content = content[skipped:]
            elif self._chunk_line is None:
                break
            else:
                part, newline, content = content.partition(b"\n")
                self._chunk_line += part
                line = bytes(self._chunk_line).rstrip(b"\r")
                if len(line) > _MAX_CHUNK_LINE or (newline and not self._trailer and not _CHUNK_SIZE.match(line)):
                    self._leave_body(lost=True)
                elif newline:
                    self._chunk_line.clear()
                    if self._trailer and not line:
                        self._leave_body(lost=False)
                    elif not self._trailer:
                        size = int(line.partition(b";")[0], 16)
                        # WHY: Record format (RFC 9112): a line break ends the data of every chunk; a chunk of 0 bytes is the last.
                        self._body_left, self._trailer = size + 2 if size else 0, not size
        return content

    def _may_start(self, content: bytes, missing: int) -> bool:
        """Whether a request can begin with ``content``."""
        if self._answers or self._lost and not (missing and b"\n" not in content) and not _WHOLE_LINE.match(content):
            return False
        return content.startswith(_METHODS) or any(method.startswith(content) for method in _METHODS)

    def _accept(self, content: bytes, missing: int, packet: int, time: int | None) -> None:
        assert self._next is not None
        self._next = (self._next + len(content) + missing) & 0xFFFFFFFF
        content = self._skip_body(content)
        while content or self._header:
            if not self._header:
                # WHY: Record format (RFC 9112): old programs send a line break more after a request; it is ignored.
                content = content.lstrip(b"\r\n")
                if not content:
                    break
                if not self._may_start(content, missing):
                    self._answers = self._answers or content.startswith(b"HTTP/1.")
                    self._lost = True
                    break
                self._lost = False
                self._started = (packet, time)
            scanned = max(0, len(self._header) - 3)
            self._header += content
            content = b""
            if len(self._header) >= 9 and not self._header.startswith(_METHODS):
                self._header.clear()
                self._lost = True
                break
            end = _HEADER_END.search(self._header, scanned)
            if end is None:
                if len(self._header) > _MAX_HEADER_BYTES:
                    self._end_header()
                    self._lost = True
                break
            rest = bytes(self._header[end.end() :])
            del self._header[end.start() :]
            request = self._emit(complete=True)
            headers = request.headers if request else {}
            length = headers.get("content-length", "")
            if "chunked" in headers.get("transfer-encoding", "").lower():
                self._chunk_line = bytearray()
            elif length.isascii() and length.isdecimal():
                self._body_left = int(length)
            content = self._skip_body(rest)
        if missing:
            self._pass_over(missing)

    def _end_header(self) -> None:
        if self._header:
            self._emit(complete=False)

    def _emit(self, *, complete: bool) -> HttpRequest | None:
        lines = re.split(rb"\r?\n", bytes(self._header))
        self._header.clear()
        line = _REQUEST_LINE.match(lines[0])
        # WHY: Record format: RTSP and SIP requests look the same but for the version; in a cut header the version may be missing.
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
