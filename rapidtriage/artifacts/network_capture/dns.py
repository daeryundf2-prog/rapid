"""DNS messages (RFC 1035): the names asked for and what was answered."""

from __future__ import annotations

import socket
import struct
from typing import NamedTuple

TYPE_NAMES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}
CODE_NAMES = {0: "", 1: "형식 오류", 2: "서버 실패", 3: "없는 이름", 4: "지원 안 함", 5: "거부됨"}
_MAX_ANSWERS = 20
_MAX_LABELS = 128


class DnsMessage(NamedTuple):
    is_answer: bool
    name: str
    type: str
    code: str
    answers: list[str]


def parse_dns(raw: bytes) -> DnsMessage:
    """Raises ``ValueError``, ``IndexError`` or ``struct.error`` when ``raw`` is no whole DNS message with one question."""
    _identity, flags, questions, answers = struct.unpack_from(">HHHH", raw)
    if questions != 1 or flags >> 11 & 15 not in (0, 4, 5):
        raise ValueError("not one DNS question")
    name, at = _name(raw, 12)
    kind = struct.unpack_from(">H", raw, at)[0]
    at += 4
    found: list[str] = []
    try:
        for _index in range(min(answers, _MAX_ANSWERS)):
            _owner, at = _name(raw, at)
            answer_kind, _class, _ttl, length = struct.unpack_from(">HHIH", raw, at)
            at += 10
            if value := _value(raw, at, length, answer_kind):
                found.append(value)
            at += length
    except (ValueError, IndexError, struct.error):
        # WHY: evidence completeness: a capture that kept only the start of the packet still shows the question and the first answers.
        pass
    return DnsMessage(bool(flags & 0x8000), name, TYPE_NAMES.get(kind, f"TYPE{kind}"), CODE_NAMES.get(flags & 15, f"응답 코드 {flags & 15}"), found)


def _value(raw: bytes, at: int, length: int, kind: int) -> str:
    if kind == 1 and length == 4:
        return socket.inet_ntop(socket.AF_INET, raw[at : at + 4])
    if kind == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, raw[at : at + 16])
    return _name(raw, at)[0] if kind in (2, 5, 12) else ""


def _name(raw: bytes, at: int) -> tuple[str, int]:
    """The name at ``at`` and the offset behind it."""
    labels: list[str] = []
    end = 0
    for _step in range(_MAX_LABELS):
        length = raw[at]
        if length & 0xC0 == 0xC0:
            end = end or at + 2
            at = (length & 0x3F) << 8 | raw[at + 1]
        elif length & 0xC0:
            raise ValueError("bad DNS label")
        elif length:
            label = raw[at + 1 : at + 1 + length]
            if len(label) < length:
                raise ValueError("cut DNS name")
            labels.append(label.decode("utf-8", "backslashreplace"))
            at += 1 + length
        else:
            return ".".join(labels) or ".", end or at + 1
    raise ValueError("DNS name without an end")
