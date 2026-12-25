"""One captured frame down to its TCP or UDP content."""

from __future__ import annotations

import socket
import struct
from functools import lru_cache
from typing import NamedTuple

LINK_NAMES = {
    0: "루프백", 1: "이더넷", 12: "IP", 14: "IP", 101: "IP", 105: "무선랜(802.11)", 108: "루프백", 113: "Linux 통합(SLL)",
    127: "무선랜(802.11, radiotap)", 192: "무선랜(802.11, PPI)", 228: "IPv4", 229: "IPv6", 276: "Linux 통합(SLL2)",
}
PROTOCOL_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP"}
_IPV4, _IPV6, _ARP = 0x0800, 0x86DD, 0x0806
_VLAN = frozenset({0x8100, 0x88A8, 0x9100})
_PPPOE = 0x8864
_IPV6_EXTENSIONS = frozenset({0, 43, 60})
_IPV6_FRAGMENT = 44
SYN, ACK = 0x02, 0x10
BUNDLED = "여러 패킷을 묶은 무선랜 프레임(A-MSDU)"


class Segment(NamedTuple):
    protocol: str
    source: str
    target: str
    source_port: int | None = None
    target_port: int | None = None
    flags: int = 0
    sequence: int = 0
    content: bytes = b""
    missing: int = 0
    """Bytes of the content that the capture did not keep."""


class NotDecoded(Exception):
    """The frame is whole but holds nothing this module reads; the text names it."""


@lru_cache(maxsize=65_536)
def _address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def decode_frame(link_type: int, frame: bytes) -> Segment:
    """Raises :class:`NotDecoded`, or ``struct.error``, ``IndexError`` or ``ValueError`` for a damaged frame."""
    if link_type == 1:
        return _ether_type(struct.unpack_from(">H", frame, 12)[0], frame, 14)
    if link_type in (12, 14, 101, 228, 229):
        return _ip(frame, 0)
    if link_type in (0, 108):
        return _ip(frame, 4)
    if link_type == 113:
        return _ether_type(struct.unpack_from(">H", frame, 14)[0], frame, 16)
    if link_type == 276:
        return _ether_type(struct.unpack_from(">H", frame)[0], frame, 20)
    if link_type == 105:
        return _wireless(frame, 0)
    if link_type == 127:
        return _wireless(frame, struct.unpack_from("<H", frame, 2)[0], padded=_radiotap_flags(frame) & 0x20 != 0)
    if link_type == 192:
        return _wireless(frame, struct.unpack_from("<H", frame, 2)[0])
    raise NotDecoded(f"링크 종류 {link_type}")


def _ether_type(kind: int, frame: bytes, at: int) -> Segment:
    while kind in _VLAN:
        kind, at = struct.unpack_from(">H", frame, at + 2)[0], at + 4
    if kind == _PPPOE:
        kind, at = {0x21: _IPV4, 0x57: _IPV6}.get(struct.unpack_from(">H", frame, at + 6)[0], 0), at + 8
    if kind in (_IPV4, _IPV6):
        return _ip(frame, at)
    if kind <= 1500:
        return _logical_link(frame, at)
    raise NotDecoded("ARP" if kind == _ARP else f"이더넷 종류 0x{kind:04x}")


def _logical_link(frame: bytes, at: int) -> Segment:
    if frame[at : at + 6] in (b"\xaa\xaa\x03\0\0\0", b"\xaa\xaa\x03\0\0\xf8"):
        kind = struct.unpack_from(">H", frame, at + 6)[0]
        if kind > 1500:
            return _ether_type(kind, frame, at + 8)
    raise NotDecoded("IP가 아닌 프레임")


def _radiotap_flags(frame: bytes) -> int:
    """The flags field of a radiotap header (https://www.radiotap.org/fields/Flags.html); 0 without one."""
    present = struct.unpack_from("<I", frame, 4)[0]
    if not present & 2:
        return 0
    at = 8
    while struct.unpack_from("<I", frame, at - 4)[0] & 1 << 31:
        at += 4
    # WHY: Record format: only the 8-byte time stamp, at a multiple of 8 bytes, comes before the flags.
    return frame[(at + 7 & ~7) + 8 if present & 1 else at]


def _wireless(frame: bytes, at: int, *, padded: bool = False) -> Segment:
    first, second = frame[at], frame[at + 1]
    # WHY: Record format (IEEE 802.11): type 2 is data; its subtype bit 4 means no content, bit 8 a QoS field.
    if first >> 2 & 3 != 2 or first & 0x40:
        raise NotDecoded("무선랜 관리·제어 프레임")
    if second & 0x40:
        raise NotDecoded("암호화된 무선랜 프레임")
    header = 24 + (6 if second & 3 == 3 else 0)
    if first & 0x80:
        if frame[at + header] & 0x80:
            raise NotDecoded(BUNDLED)
        header += 6 if second & 0x80 else 2
    if padded:
        header = header + 3 & ~3
    return _logical_link(frame, at + header)


def _ip(frame: bytes, at: int) -> Segment:
    version = frame[at] >> 4
    if version == 4:
        header = (frame[at] & 15) * 4
        total, _identity, fragment = struct.unpack_from(">HHH", frame, at + 2)
        protocol, source, target = frame[at + 9], frame[at + 12 : at + 16], frame[at + 16 : at + 20]
        if header < 20 or len(target) < 4:
            raise ValueError("damaged IPv4 header")
        # WHY: Record format: a capture on the sending computer sees packets before the network card fills in the length (0).
        end = at + total if total >= header else len(frame)
        return _transport(frame, at + header, end, protocol, source, target, later_part=bool(fragment & 0x1FFF))
    if version == 6:
        length, protocol = struct.unpack_from(">HB", frame, at + 4)
        source, target = frame[at + 8 : at + 24], frame[at + 24 : at + 40]
        if len(target) < 16:
            raise ValueError("damaged IPv6 header")
        start, later_part = at + 40, False
        end = start + length if length else len(frame)
        while protocol in _IPV6_EXTENSIONS or protocol == _IPV6_FRAGMENT:
            if protocol == _IPV6_FRAGMENT:
                later_part = bool(struct.unpack_from(">H", frame, start + 2)[0] & 0xFFF8)
                protocol, start = frame[start], start + 8
            else:
                protocol, start = frame[start], start + (frame[start + 1] + 1) * 8
        return _transport(frame, start, end, protocol, source, target, later_part=later_part)
    raise ValueError("no IP header")


def _transport(frame: bytes, at: int, end: int, protocol: int, source: bytes, target: bytes, *, later_part: bool) -> Segment:
    name = PROTOCOL_NAMES.get(protocol, f"IP 프로토콜 {protocol}")
    from_, to = _address(source), _address(target)
    if later_part or protocol not in (6, 17):
        return Segment(name, from_, to)
    source_port, target_port = struct.unpack_from(">HH", frame, at)
    if protocol == 17:
        return Segment(name, from_, to, source_port, target_port, content=frame[at + 8 : end], missing=max(0, end - max(len(frame), at + 8)))
    sequence = struct.unpack_from(">I", frame, at + 4)[0]
    start = at + (frame[at + 12] >> 4) * 4
    if start < at + 20:
        raise ValueError("damaged TCP header")
    missing = max(0, end - max(len(frame), start))
    return Segment(name, from_, to, source_port, target_port, frame[at + 13], sequence, frame[start:end], missing)
