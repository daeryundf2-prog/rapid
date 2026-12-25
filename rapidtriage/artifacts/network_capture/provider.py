"""The ``network-capture`` collector: finds packet captures by content and lists what can be read of them."""

from __future__ import annotations

import contextlib
import socket
import struct
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from ...core import collection_index
from ...core.filetime import unix_ns_to_iso
from ...core.models import ArtifactRecord
from ...core.provider_progress import CountMessage, report_provider_progress
from ...core.read_ahead import read_ahead
from .._coverage import isolated_files, truncated_source_record
from .._walk import sorted_evidence_files
from ..url_redaction import redact_url_fields
from .container import HEAD_BYTES, CaptureReader, Packet, capture_format
from .dns import parse_dns
from .frames import ACK, BUNDLED, LINK_NAMES, SYN, NotDecoded, Segment, decode_frame
from .http import HttpRequest, RequestStream

KIND = "network-capture"
PARSER = "rapidtriage-network-capture"
PARSER_VERSION = "network-capture-v2"
MAX_PACKETS = 10_000_000
MAX_CONVERSATIONS = 200_000
MAX_CONVERSATION_ROWS = 5_000
MAX_DNS_ROWS = 10_000
MAX_HTTP_ROWS = 20_000
_MAX_TEXT = 2_000
_SHOWN_HOSTS = 20
_PROGRESS_PACKETS = 100_000
_WELL_KNOWN_PORTS = 1024
_TLS_PORTS = {443: "HTTPS", 465: "SMTPS", 636: "LDAPS", 853: "DNS over TLS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 3389: "RDP", 8443: "HTTPS"}
_SERVICES = {
    **_TLS_PORTS, 20: "FTP 자료", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 88: "Kerberos",
    110: "POP3", 119: "NNTP", 123: "NTP", 137: "NetBIOS 이름", 138: "NetBIOS", 139: "NetBIOS 공유", 143: "IMAP", 161: "SNMP", 389: "LDAP",
    445: "Windows 공유(SMB)", 587: "SMTP", 1900: "SSDP", 3306: "MySQL", 5353: "mDNS", 5355: "LLMNR", 6667: "IRC", 8080: "HTTP",
}
READING_NOTE = (
    "주소와 포트, DNS 질의, 암호화되지 않은 HTTP 요청의 머리글만 읽습니다. 암호화된 통신(HTTPS, SSH, VPN 등)의 내용은 읽지 못하고, "
    "주고받은 파일과 메일 등 다른 평문 통신의 내용은 풀지 않습니다. 필요하면 Wireshark로 이 파일을 여세요."
)
_ENCRYPTED_NOTE = "{}(으)로 암호화되어 내용을 읽지 못합니다. 주소, 시각, 크기만 압니다."
_MAYBE_ENCRYPTED_NOTE = "연결을 시작한 부분이 없어 확인하지 못했지만, 포트로 보아 암호화된 통신일 수 있습니다. 내용은 읽지 않았습니다."
_CONTENT_UNREAD_NOTE = "이 통신의 내용은 풀지 않았습니다."


@dataclass(slots=True)
class _Conversation:
    protocol: str
    client: tuple[str, int | None]
    server: tuple[str, int | None]
    packet: int
    client_known: bool
    """The start of the connection or the port of a known service below 1024 shows which side opened it."""
    first: int | None = None
    last: int | None = None
    sent: list[int] = field(default_factory=lambda: [0, 0])
    """Packets and bytes from the client."""
    received: list[int] = field(default_factory=lambda: [0, 0])
    encryption: str = ""
    has_content: bool = False
    streams: dict[tuple[str, int | None], RequestStream] = field(default_factory=dict)


@dataclass(slots=True)
class _DnsQuery:
    packet: int
    first: int | None
    last: int | None = None
    count: int = 0
    code: str = ""
    answers: dict[str, None] = field(default_factory=dict)


def _encryption(segment: Segment) -> str:
    """The encrypted protocol that the start of ``segment`` shows."""
    start = segment.content[:5]
    if segment.protocol == "TCP":
        if start[:2] == b"\x16\x03" and len(start) == 5 and start[2] <= 4:
            return "TLS"
        return "SSH" if start.startswith(b"SSH-") else ""
    if segment.protocol == "UDP":
        # WHY: Record format (RFC 9000, RFC 9369): a long QUIC header has the two upper bits set and then a version.
        if 443 in (segment.source_port, segment.target_port) and start[:1] >= b"\xc0" and start[1:5] in (b"\0\0\0\1", b"\x6b\x33\x43\xcf"):
            return "QUIC"
        # WHY: Record format (RFC 6347): DTLS 1.0 and 1.2 handshake records.
        return "DTLS" if start[:3] in (b"\x16\xfe\xff", b"\x16\xfe\xfd") else ""
    return "IPsec" if segment.protocol == "ESP" else ""


class _Capture:
    """What the packets of one file add up to."""

    def __init__(self) -> None:
        self.packets = 0
        self.kept_bytes = 0
        self.first: int | None = None
        self.last: int | None = None
        self.protocols: Counter[str] = Counter()
        self.not_decoded: Counter[str] = Counter()
        self.damaged = 0
        self.shortened = 0
        self.unlisted = 0
        self.conversations: dict[tuple[object, ...], _Conversation] = {}
        self.dns: dict[tuple[str, str, str, str], _DnsQuery] = {}
        self.dns_left_out = 0

    def add(self, packet: Packet) -> None:
        self.packets += 1
        self.kept_bytes += len(packet.data)
        self.shortened += len(packet.data) < packet.length
        if packet.time is not None:
            self.first = packet.time if self.first is None else min(self.first, packet.time)
            self.last = packet.time if self.last is None else max(self.last, packet.time)
        try:
            segment = decode_frame(packet.link_type, packet.data)
        except NotDecoded as exc:
            self.not_decoded[str(exc)] += 1
            return
        except (struct.error, IndexError, ValueError):
            self.damaged += 1
            return
        self.protocols[segment.protocol] += 1
        conversation = self._conversation(segment)
        if conversation is None:
            self.unlisted += 1
        else:
            self._add_to(conversation, segment, packet)
        if 53 in (segment.source_port, segment.target_port) and segment.protocol == "UDP":
            self._add_dns(segment, packet.time)

    def _conversation(self, segment: Segment) -> _Conversation | None:
        source, target = (segment.source, segment.source_port), (segment.target, segment.target_port)
        key = (segment.protocol, *(source + target if (segment.source, segment.source_port or 0) <= (segment.target, segment.target_port or 0) else target + source))
        found = self.conversations.get(key)
        if found is None and len(self.conversations) < MAX_CONVERSATIONS:
            answers, asks = segment.source_port in _SERVICES, segment.target_port in _SERVICES
            if segment.flags & SYN:
                answer = bool(segment.flags & ACK)
            elif answers != asks:
                answer = answers
            else:
                answer = (segment.source_port or _WELL_KNOWN_PORTS) < _WELL_KNOWN_PORTS <= (segment.target_port or 0)
            client, server = (target, source) if answer else (source, target)
            named_port = segment.source_port if answers else segment.target_port
            found = self.conversations[key] = _Conversation(
                segment.protocol, client, server, self.packets, bool(segment.flags & SYN) or (answers != asks and (named_port or 0) < _WELL_KNOWN_PORTS)
            )
        return found

    def _add_to(self, conversation: _Conversation, segment: Segment, packet: Packet) -> None:
        if packet.time is not None:
            conversation.first = packet.time if conversation.first is None else min(conversation.first, packet.time)
            conversation.last = packet.time if conversation.last is None else max(conversation.last, packet.time)
        side = (segment.source, segment.source_port)
        total = conversation.sent if side == conversation.client else conversation.received
        total[0] += 1
        total[1] += packet.length
        conversation.encryption = conversation.encryption or _encryption(segment)
        conversation.has_content = conversation.has_content or bool(segment.content or segment.missing)
        if segment.protocol != "TCP" or conversation.encryption or (conversation.client_known and side != conversation.client):
            return
        stream = conversation.streams.get(side)
        if stream is None:
            stream = conversation.streams[side] = RequestStream()
        if segment.flags & SYN:
            stream.restart((segment.sequence + 1) & 0xFFFFFFFF)
        elif segment.content or segment.missing:
            stream.feed(segment.sequence, segment.content, segment.missing, self.packets, packet.time)

    def _add_dns(self, segment: Segment, time: int | None) -> None:
        try:
            message = parse_dns(segment.content)
        except (ValueError, IndexError, struct.error):
            return
        client, server = (segment.target, segment.source) if message.is_answer else (segment.source, segment.target)
        key = (client, server, message.name.lower(), message.type)
        query = self.dns.get(key)
        if query is None:
            if len(self.dns) >= MAX_DNS_ROWS:
                self.dns_left_out += 1
                return
            query = self.dns[key] = _DnsQuery(self.packets, time)
        query.last = time if query.last is None else max(query.last, time or 0)
        if message.is_answer:
            query.code = message.code
            query.answers.update(dict.fromkeys(message.answers))
        else:
            query.count += 1

    def requests(self) -> list[tuple[HttpRequest, tuple[str, int | None], tuple[str, int | None]]]:
        """HTTP requests with the side that sent them and the other one, in captured order."""
        found = [
            (request, side, conversation.server if side == conversation.client else conversation.client)
            for conversation in self.conversations.values()
            for side, stream in conversation.streams.items()
            for request in stream.finish()
        ]
        return sorted(found, key=lambda item: item[0].packet)


def _seconds(first: int | None, last: int | None) -> float | None:
    return None if first is None or last is None else round((last - first) / 1_000_000_000, 6)


def _endpoint(side: tuple[str, int | None]) -> str:
    address, port = side
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _is_address(text: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, text)
            return True
        except (OSError, ValueError):
            continue
    return False


class NetworkCaptureProvider:
    name = "network-capture-artifacts"
    collector_kind = KIND
    description = "Packet captures (pcap, pcapng): period, conversations, DNS queries and unencrypted HTTP requests"
    target_platform = "any"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        formats: dict[Path, str] = {}
        paths = sorted_evidence_files(root)
        for path, head in read_ahead(paths, _head):
            if found := capture_format(head):
                formats[path] = found
        yield from isolated_files(self.name, formats, lambda path: self._file_rows(path, formats[path]), subject_ko="네트워크 캡처를")

    def _record(self, kind: str, path: Path, details: dict[str, object]) -> ArtifactRecord:
        base = {"source_path": str(path.absolute()), "parser": PARSER, "parser_version": PARSER_VERSION}
        return ArtifactRecord(provider=self.name, artifact_type=kind, path=str(path.absolute()), supported=True, details={**base, **details})

    def _file_rows(self, path: Path, format_name: str) -> Iterator[ArtifactRecord]:
        if format_name not in ("pcap", "pcapng"):
            note = f"{format_name} 형식의 네트워크 캡처입니다. 이 형식은 읽지 않습니다. Wireshark에서 pcapng로 바꾸어 다시 분석하세요."
            self.collection_notes.append(f"네트워크 캡처 {path.name}: {note}")
            yield self._record("network-capture-file", path, {"display_name": path.name, "capture_format": format_name, "read_status": "not-read", "reading_note_ko": note})
            return
        capture = _Capture()
        with collection_index.open_content(path) as stream:
            reader = CaptureReader(stream, format_name)
            stopped = False
            for packet in reader.packets():
                if capture.packets >= MAX_PACKETS:
                    stopped = True
                    break
                capture.add(packet)
                if capture.packets % _PROGRESS_PACKETS == 0:
                    report_provider_progress(CountMessage(f"네트워크 캡처 {path.name} 읽는 중 ·", capture.packets, None, detail=" 패킷"))
            source = {"source_hashes": {"sha256": reader.sha256()}}
        requests = capture.requests()
        conversations = sorted(capture.conversations.values(), key=lambda item: item.sent[1] + item.received[1], reverse=True)
        limits = _limits(capture, reader, len(requests), len(conversations), stopped=stopped)
        yield self._record("network-capture-file", path, {**source, **_file_details(path, format_name, capture, reader, requests), "limits_ko": limits})
        self.collection_notes += [f"네트워크 캡처 {path.name}: {limit}" for limit in limits]
        if stopped:
            yield truncated_source_record(self.name, path, limits[0], rows_read=capture.packets, **source)
        for conversation in sorted(conversations[:MAX_CONVERSATION_ROWS], key=lambda item: item.packet):
            yield self._record("network-conversation", path, {**source, **_conversation_details(conversation)})
        for (client, server, name, kind), query in capture.dns.items():
            yield self._record("network-dns-query", path, {
                **source, "display_name": name, "query_name": name, "query_type": kind, "client_address": client, "server_address": server,
                "first_seen_at": unix_ns_to_iso(query.first), "last_seen_at": unix_ns_to_iso(query.last), "query_count": query.count,
                "answers": list(query.answers), "response_code_ko": query.code, "packet_number": query.packet,
            })
        for request, sender, receiver in requests[:MAX_HTTP_ROWS]:
            yield self._record("network-http-request", path, {**source, **_request_details(request, sender, receiver)})


def _head(path: Path) -> bytes:
    try:
        return collection_index.read_head(path, HEAD_BYTES)
    except collection_index.ChangedDuringCollectionError:
        # WHY: a capture that changed since the run began is still listed, and reading its rows refuses it with the reason.
        # Only the built-in open() shows the new bytes; the path of a run refuses them.
        with contextlib.suppress(OSError), open(path, "rb") as handle:
            return handle.read(HEAD_BYTES)
    except OSError:
        # WHY: evidence completeness: the signature check of windows-filesystem counts and names the files that cannot be opened.
        pass
    return b""


def _limits(capture: _Capture, reader: CaptureReader, requests: int, conversations: int, *, stopped: bool) -> list[str]:
    limits = []
    if stopped:
        limits.append(f"패킷 {MAX_PACKETS:,}개까지만 읽었습니다. 그 뒤의 통신은 목록에 없습니다.")
    if reader.damaged_places:
        limits.append(f"손상된 곳이 {reader.damaged_places:,}군데 있어 {reader.skipped_bytes:,}바이트를 건너뛰었습니다. 그 자리의 패킷은 빠졌습니다.")
    if reader.cut_short:
        limits.append("파일이 패킷 중간에서 끝납니다. 캡처가 중단되었거나 파일 뒷부분이 없을 수 있습니다.")
    if capture.damaged:
        limits.append(f"패킷 {capture.damaged:,}개는 내용이 손상되어 주소를 읽지 못했습니다.")
    if capture.shortened:
        limits.append(f"패킷 {capture.shortened:,}개는 캡처할 때 앞부분만 저장되었습니다. 요청의 일부가 빠졌을 수 있습니다.")
    if capture.unlisted:
        limits.append(f"통신 상대가 {MAX_CONVERSATIONS:,}쌍을 넘어 패킷 {capture.unlisted:,}개는 어느 통신인지 적지 않았고, 그 안의 HTTP 요청도 읽지 않았습니다.")
    if bundled := capture.not_decoded[BUNDLED]:
        limits.append(f"{BUNDLED} {bundled:,}개는 풀지 않았습니다. 그 안의 통신과 HTTP 요청이 빠졌습니다.")
    if conversations > MAX_CONVERSATION_ROWS:
        limits.append(f"통신 {conversations:,}건 가운데 주고받은 양이 많은 {MAX_CONVERSATION_ROWS:,}건만 목록에 넣었습니다.")
    if capture.dns_left_out:
        limits.append(f"DNS 질의는 {MAX_DNS_ROWS:,}건까지만 목록에 넣었습니다. 패킷 {capture.dns_left_out:,}개의 질의가 빠졌습니다.")
    if requests > MAX_HTTP_ROWS:
        limits.append(f"HTTP 요청 {requests:,}건 가운데 앞의 {MAX_HTTP_ROWS:,}건만 목록에 넣었습니다.")
    return limits


def _file_details(path: Path, format_name: str, capture: _Capture, reader: CaptureReader, requests: list) -> dict[str, object]:
    hosts = Counter(host for request, _sender, receiver in requests if (host := _host(request, receiver)))
    encrypted = sum(bool(item.encryption) for item in capture.conversations.values())
    return {
        "display_name": path.name,
        "capture_format": format_name,
        "read_status": "read",
        "first_packet_at": unix_ns_to_iso(capture.first),
        "last_packet_at": unix_ns_to_iso(capture.last),
        "duration_seconds": _seconds(capture.first, capture.last),
        "packet_count": capture.packets,
        "captured_bytes": capture.kept_bytes,
        "link_types": [LINK_NAMES.get(link, f"링크 종류 {link}") for link in reader.link_types],
        "protocol_counts": dict(capture.protocols.most_common()),
        "not_decoded_counts": dict(capture.not_decoded.most_common(20)),
        "conversation_count": len(capture.conversations),
        "encrypted_conversation_count": encrypted,
        "dns_query_count": len(capture.dns),
        "http_request_count": len(requests),
        "http_hosts": [f"{host} ({count:,})" for host, count in hosts.most_common(_SHOWN_HOSTS)],
        "user_agents": list(dict.fromkeys(request.headers["user-agent"][:_MAX_TEXT] for request, *_sides in requests if request.headers.get("user-agent")))[:_SHOWN_HOSTS],
        "damaged_packet_count": capture.damaged,
        "damaged_place_count": reader.damaged_places,
        "skipped_bytes": reader.skipped_bytes,
        "reading_note_ko": READING_NOTE,
    }


def _conversation_details(item: _Conversation) -> dict[str, object]:
    ports = {item.client[1], item.server[1]}
    service = _SERVICES.get(item.server[1] or 0) or _SERVICES.get(item.client[1] or 0) or ""
    is_http = any(stream.requests for stream in item.streams.values())
    note = ""
    if item.encryption:
        note = _ENCRYPTED_NOTE.format(item.encryption)
    elif item.has_content and not is_http and item.protocol == "TCP" and ports & (_TLS_PORTS.keys() | {22}):
        note = _MAYBE_ENCRYPTED_NOTE
    elif item.has_content and not is_http and 53 not in ports:
        note = _CONTENT_UNREAD_NOTE
    return {
        "display_name": f"{_endpoint(item.client)} → {_endpoint(item.server)} ({item.protocol})",
        "protocol": item.protocol,
        "client_address": item.client[0],
        "client_port": item.client[1],
        "server_address": item.server[0],
        "server_port": item.server[1],
        "service_by_port": service,
        "first_seen_at": unix_ns_to_iso(item.first),
        "last_seen_at": unix_ns_to_iso(item.last),
        "duration_seconds": _seconds(item.first, item.last),
        "packets_sent": item.sent[0],
        "bytes_sent": item.sent[1],
        "packets_received": item.received[0],
        "bytes_received": item.received[1],
        "encryption": item.encryption,
        "content_note_ko": note,
        "packet_number": item.packet,
    }


def _host(request: HttpRequest, receiver: tuple[str, int | None]) -> str:
    return request.headers.get("host", "")[:_MAX_TEXT] or receiver[0]


def _request_details(request: HttpRequest, sender: tuple[str, int | None], receiver: tuple[str, int | None]) -> dict[str, object]:
    host, target, headers = _host(request, receiver), request.target[:_MAX_TEXT], request.headers
    if "://" in target or request.method == "CONNECT":
        url = target
    else:
        port = f":{receiver[1]}" if receiver[1] not in (None, 80) and ":" not in host.rpartition("]")[2] and _is_address(receiver[0]) else ""
        url = f"http://{host}{port}{target}"
    details: dict[str, object] = {
        "timestamp": unix_ns_to_iso(request.time),
        "method": request.method,
        "host": host,
        "path": target.partition("?")[0],
        "url": url,
        "user_agent": headers.get("user-agent", "")[:_MAX_TEXT],
        "referer": headers.get("referer", "")[:_MAX_TEXT],
        "cookie_present": "cookie" in headers,
        "authorization_present": "authorization" in headers or "proxy-authorization" in headers,
        "content_type": headers.get("content-type", "")[:_MAX_TEXT],
        "content_length": headers.get("content-length", "")[:32],
        "client_hints": {name: value[:_MAX_TEXT] for name, value in headers.items() if name.startswith(("ua-", "sec-ch-ua"))},
        "header_complete": request.complete,
        "client_address": sender[0],
        "client_port": sender[1],
        "server_address": receiver[0],
        "server_port": receiver[1],
        "packet_number": request.packet,
    }
    return redact_url_fields(details, ["url", "referer"])
