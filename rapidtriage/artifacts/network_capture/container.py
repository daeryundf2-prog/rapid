"""Packets of pcap and pcapng files, read once from start to end; a damaged place costs only the packets in it.

Formats: https://www.ietf.org/archive/id/draft-ietf-opsawg-pcap-04.html and
https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-02.html
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import BinaryIO, NamedTuple

_READ_BYTES = 4 * 1024 * 1024
_MAX_PACKET_BYTES = 262_144
_MAX_OPTION_BYTES = 65_536
_MAX_BLOCK_BYTES = 64 * 1024 * 1024
_RESYNC_SECONDS = 366 * 86_400
_NANO = 1_000_000_000

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_BYTE_ORDER_MAGICS = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
OTHER_CAPTURES = {b"GMBU": "Microsoft Network Monitor 2", b"RTSS": "Microsoft Network Monitor 1", b"snoop\0\0\0": "Solaris snoop"}
HEAD_BYTES = 12
_SECTION, _INTERFACE, _OLD_PACKET, _SIMPLE_PACKET, _PACKET = 0x0A0D0D0A, 1, 2, 3, 6
_BLOCK_TYPES = frozenset({_SECTION, *range(1, 11), 0x0BAD, 0x40000BAD})


class Packet(NamedTuple):
    link_type: int
    time: int | None
    """Unix time in nanoseconds; ``None`` when the file records none."""
    data: bytes
    length: int
    """Bytes the packet had on the network; more than ``data`` when the capture kept only its start."""


def capture_format(head: bytes) -> str:
    """``pcap``, ``pcapng``, the name of a capture format that is not read, or an empty string."""
    if head[:4] in PCAP_MAGICS:
        return "pcap"
    if head[:4] == PCAPNG_MAGIC and head[8:12] in _BYTE_ORDER_MAGICS:
        return "pcapng"
    return next((name for magic, name in OTHER_CAPTURES.items() if head.startswith(magic)), "")


class _Source:
    """A stream with look-ahead that takes the digest of every byte it hands over."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._digest = hashlib.sha256()
        self.blob = b""
        self.at = 0
        self.passed = 0
        """Bytes of the file before ``blob``."""

    def need(self, count: int) -> bool:
        """Whether ``count`` bytes are there from ``at`` on."""
        while len(self.blob) - self.at < count:
            chunk = self._stream.read(max(_READ_BYTES, count))
            if not chunk:
                return False
            self._digest.update(chunk)
            self.passed += self.at
            self.blob = self.blob[self.at :] + chunk
            self.at = 0
        return True

    def left(self) -> int:
        return len(self.blob) - self.at

    def finish(self) -> str:
        """The SHA-256 of the whole file."""
        while chunk := self._stream.read(_READ_BYTES):
            self._digest.update(chunk)
        return self._digest.hexdigest()


@dataclass
class _Interface:
    link_type: int
    snap_length: int
    ticks: int = 1_000_000
    """Ticks per second of the packet times."""
    offset: int = 0


@dataclass
class CaptureReader:
    """Yields the packets of a capture and keeps what a reader must know of the file."""

    stream: BinaryIO
    format: str
    link_types: list[int] = field(default_factory=list)
    damaged_places: int = 0
    skipped_bytes: int = 0
    cut_short: bool = False
    """The file ends inside a packet."""

    def __post_init__(self) -> None:
        self._source = _Source(self.stream)

    def packets(self) -> Iterator[Packet]:
        return self._pcap() if self.format == "pcap" else self._pcapng()

    def sha256(self) -> str:
        return self._source.finish()

    def _link(self, link_type: int) -> None:
        if link_type not in self.link_types:
            self.link_types.append(link_type)

    def _skip(self, count: int) -> None:
        self._source.at += count
        self.skipped_bytes += count

    def _pcap(self) -> Iterator[Packet]:
        source = self._source
        if not source.need(24):
            self.cut_short = True
            return
        order, scale = PCAP_MAGICS[source.blob[source.at : source.at + 4]]
        snap_length, link = struct.unpack_from(f"{order}II", source.blob, source.at + 16)
        # WHY: Record format: the upper bits of the link type hold the length of the frame check sequence.
        link_type = link & 0xFFFF
        self._link(link_type)
        source.at += 24
        header = struct.Struct(f"{order}IIII")
        longest = max(snap_length if snap_length <= _MAX_BLOCK_BYTES else 0, _MAX_PACKET_BYTES)
        last = 0

        def plausible(at: int) -> tuple[int, int, int, int] | None:
            seconds, fraction, kept, length = header.unpack_from(source.blob, at)
            sound = 0 < length and kept <= longest and fraction * scale < _NANO
            return (seconds, fraction, kept, length) if sound else None

        def next_header(at: int) -> int:
            """Where the packet at ``at`` ends when it and the one behind it make sense, close in time to the last good one; else 0."""
            found = plausible(at)
            if found is None or not 0 < found[2] <= found[3] or (last and abs(found[0] - last) > _RESYNC_SECONDS):
                return 0
            after = at + 16 + found[2]
            if after == len(source.blob):
                return after
            follows = plausible(after) if after + 16 <= len(source.blob) else None
            return after if follows is not None and abs(follows[0] - found[0]) <= _RESYNC_SECONDS else 0

        def is_header(at: int) -> bool:
            """Whether a packet starts at ``at``; an unusual header is one when another follows it or the file ends."""
            found = plausible(at)
            if found is None:
                return False
            if 0 < found[2] <= found[3] and (not last or abs(found[0] - last) <= _RESYNC_SECONDS):
                return True
            after = at + 16 + found[2]
            return after == len(source.blob) or (after + 16 <= len(source.blob) and plausible(after) is not None)

        while source.need(16):
            fields = plausible(source.at)
            if fields is None:
                self.damaged_places += 1
                self._skip(1)
                self._resync(next_header, 2 * (longest + 16))
                continue
            seconds, fraction, kept, length = fields
            if not source.need(16 + kept):
                self.cut_short = True
                return
            data = source.blob[source.at + 16 : source.at + 16 + kept]
            last = seconds or last
            follows = source.need(32 + kept)
            if follows and (beyond := header.unpack_from(source.blob, source.at + 16 + kept)[2]) <= longest:
                source.need(48 + kept + beyond)
            if not follows or is_header(source.at + 16 + kept):
                source.at += 16 + kept
            else:
                # WHY: Record format: nothing marks the start of a packet, so bytes lost in this one show only where the next should
                # begin. That next one then starts inside what was taken for this packet and goes on behind it; packets that end inside
                # it belong to a capture file somebody sent.
                before = self.skipped_bytes
                end = source.passed + source.at + 16 + kept
                self._skip(16)
                self._resync(next_header, 2 * (longest + 16), end)
                self.damaged_places += 1
                if self.skipped_bytes - before < 16 + kept:
                    continue
                self.skipped_bytes -= 16 + kept
            yield Packet(link_type, seconds * _NANO + fraction * scale if seconds else None, data, max(length, kept))
        if source.left():
            self.cut_short = True

    def _resync(self, stop_of: Callable[[int], int], ahead: int, end_of_damaged: int = 0) -> None:
        """Go on at the next packet or block, or at the end of the file. ``stop_of``: where one that starts at a place ends, 0 for none.

        One that ends before ``end_of_damaged``, an offset in the file, is content of the damaged one and passed over."""
        source = self._source
        while True:
            more = source.need(ahead)
            end = len(source.blob) - (ahead if more else 16) + 1
            for at in range(source.at, end):
                if (stop := stop_of(at)) and source.passed + stop > end_of_damaged:
                    self._skip(at - source.at)
                    return
            if not more:
                self._skip(source.left())
                return
            self._skip(end - source.at)

    def _pcapng(self) -> Iterator[Packet]:
        source = self._source
        order = "<"
        interfaces: list[_Interface] = []

        def block_end(at: int) -> int:
            kind, length = struct.unpack_from(f"{order}II", source.blob, at)
            if source.blob[at : at + 4] == PCAPNG_MAGIC:
                return at + max(length, 12) if source.blob[at + 8 : at + 12] in _BYTE_ORDER_MAGICS else 0
            if kind not in _BLOCK_TYPES or length % 4 or not 12 <= length <= 2 * _MAX_PACKET_BYTES or at + length > len(source.blob):
                return 0
            return at + length if struct.unpack_from(f"{order}I", source.blob, at + length - 4)[0] == length else 0

        while source.need(12):
            at = source.at
            if source.blob[at : at + 4] == PCAPNG_MAGIC and source.blob[at + 8 : at + 12] in _BYTE_ORDER_MAGICS:
                order = _BYTE_ORDER_MAGICS[source.blob[at + 8 : at + 12]]
                interfaces = []
            kind, length = struct.unpack_from(f"{order}II", source.blob, at)
            whole = length % 4 == 0 and 12 <= length <= _MAX_BLOCK_BYTES
            named = length
            if not (whole and source.need(length) and struct.unpack_from(f"{order}I", source.blob, source.at + length - 4)[0] == length):
                length = self._packet_block_length(kind, order) or length
            if length != named:
                self.damaged_places += 1
                whole = True
            elif whole and not source.need(length):
                if kind in _BLOCK_TYPES:
                    self.cut_short = True
                    return
                whole = False
            if not whole or struct.unpack_from(f"{order}I", source.blob, source.at + length - 4)[0] != length:
                self.damaged_places += 1
                # WHY: Record format: blocks start at multiples of 4 bytes, but no longer once bytes were lost.
                end = source.passed + source.at + max(length if whole else 0, self._packet_end(kind, order))
                self._skip(1)
                self._resync(block_end, 2 * _MAX_PACKET_BYTES, end)
                continue
            body = source.blob[source.at + 8 : source.at + length - 4]
            source.at += length
            try:
                packet = self._block(kind, body, order, interfaces)
            except (struct.error, IndexError):
                self.damaged_places += 1
                continue
            if packet is not None:
                yield packet
        if source.left():
            self.cut_short = True

    def _packet_end(self, kind: int, order: str) -> int:
        """The bytes from the start of the packet block here to the end of its packet, by the length of the packet; 0 when not known."""
        source = self._source
        if kind not in (_PACKET, _OLD_PACKET) or not source.need(28):
            return 0
        (kept,) = struct.unpack_from(f"{order}I", source.blob, source.at + 20)
        return 28 + (kept + 3) // 4 * 4 if kept <= _MAX_PACKET_BYTES else 0

    def _packet_block_length(self, kind: int, order: str) -> int:
        """The length of a packet block whose first length is damaged: the one behind the packet and its options says how far it is
        from the start of the block. 0 when there is none.

        WHY: Record format: the search starts behind the packet, so a capture file somebody sent is not looked into."""
        source, at = self._source, self._packet_end(kind, order)
        if not at:
            return 0
        source.need(at + _MAX_OPTION_BYTES)
        for end in range(at, min(at + _MAX_OPTION_BYTES, source.left() - 3), 4):
            if struct.unpack_from(f"{order}I", source.blob, source.at + end)[0] == end + 4:
                return end + 4
        return 0

    def _block(self, kind: int, body: bytes, order: str, interfaces: list[_Interface]) -> Packet | None:
        if kind == _INTERFACE:
            link_type, _reserved, snap_length = struct.unpack_from(f"{order}HHI", body)
            interfaces.append(interface := _Interface(link_type, snap_length))
            self._link(link_type)
            _read_time_options(body[8:], order, interface)
        elif kind in (_PACKET, _OLD_PACKET):
            if kind == _PACKET:
                number, high, low, kept, length = struct.unpack_from(f"{order}IIIII", body)
            else:
                number, _drops, high, low, kept, length = struct.unpack_from(f"{order}HHIIII", body)
            interface = interfaces[number]
            ticks = high << 32 | low
            time = ticks * _NANO // interface.ticks + interface.offset * _NANO if ticks else None
            data = body[20 : 20 + kept]
            if len(data) < kept:
                raise IndexError("packet longer than its block")
            return Packet(interface.link_type, time, data, max(length, kept))
        elif kind == _SIMPLE_PACKET:
            (length,) = struct.unpack_from(f"{order}I", body)
            kept = min(length, interfaces[0].snap_length or length)
            return Packet(interfaces[0].link_type, None, body[4 : 4 + kept], length)
        return None


def _read_time_options(options: bytes, order: str, interface: _Interface) -> None:
    at = 0
    while at + 4 <= len(options):
        code, length = struct.unpack_from(f"{order}HH", options, at)
        value = options[at + 4 : at + 4 + length]
        if not code or len(value) < length:
            return
        if code == 9 and length == 1:
            # WHY: Record format: the high bit makes the resolution a power of 2, else it is a power of 10.
            exponent = value[0] & 0x7F
            interface.ticks = 2**exponent if value[0] & 0x80 else 10**exponent
        elif code == 14 and length == 8:
            interface.offset = struct.unpack(f"{order}q", value)[0]
        at += 4 + (length + 3) // 4 * 4
