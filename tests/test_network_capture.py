"""Packet captures: what the ``network-capture`` collector reads, also from damaged files."""

from __future__ import annotations

import json
import random
import socket
import struct
import tempfile
import unittest
from collections.abc import Iterable
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.network_capture import NetworkCaptureProvider, provider
from rapidtriage.core.artifacts import run_artifact_collection

CLIENT, SERVER, RESOLVER = "10.0.0.5", "203.0.113.9", "10.0.0.1"
START = 1_700_000_000_000_000
SYN, ACK = 2, 16
REQUEST = (
    b"GET /shop/list?item=3&token=SECRETTOKEN HTTP/1.1\r\nHost: shop.example.com\r\nUser-Agent: Probe/1.0 (Test OS)\r\n"
    b"Cookie: sid=SECRETCOOKIE\r\nReferer: http://ref.example.com/a\r\n\r\n"
)


def ip4(source: str, target: str, protocol: int, content: bytes) -> bytes:
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(content), 1, 0, 64, protocol, 0)
    return head + socket.inet_aton(source) + socket.inet_aton(target) + content


def ether(content: bytes, kind: int = 0x0800) -> bytes:
    return bytes(12) + struct.pack(">H", kind) + content


def tcp(content: bytes, sequence: int, *, flags: int = ACK, back: bool = False, port: int = 80, client_port: int = 50000) -> bytes:
    ports = (port, client_port) if back else (client_port, port)
    segment = struct.pack(">HHIIBBHHH", *ports, sequence & 0xFFFFFFFF, 0, 5 << 4, flags, 1000, 0, 0) + content
    return ether(ip4(*((SERVER, CLIENT) if back else (CLIENT, SERVER)), 6, segment))


def udp(source: str, target: str, source_port: int, target_port: int, content: bytes) -> bytes:
    return ether(ip4(source, target, 17, struct.pack(">HHHH", source_port, target_port, 8 + len(content), 0) + content))


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def dns(name: str, address: str = "") -> bytes:
    question = dns_name(name) + struct.pack(">HH", 1, 1)
    if not address:
        return struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + question
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    return struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + question + answer


def pcap(frames: Iterable[bytes], *, order: str = "<", link: int = 1, keep: int = 65535) -> bytes:
    records = [
        struct.pack(f"{order}IIII", *divmod(START + index * 1000, 1_000_000), len(frame[:keep]), len(frame)) + frame[:keep]
        for index, frame in enumerate(frames)
    ]
    return struct.pack(f"{order}IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, keep, link) + b"".join(records)


def block(kind: int, body: bytes) -> bytes:
    body += bytes(-len(body) % 4)
    return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)


def pcapng(frames: Iterable[bytes]) -> bytes:
    nanoseconds = struct.pack("<HHB3xHH", 9, 1, 9, 0, 0)
    blocks = [block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)), block(1, struct.pack("<HHI", 1, 0, 0) + nanoseconds)]
    for index, frame in enumerate(frames):
        time = (START + index * 1000) * 1000
        blocks.append(block(6, struct.pack("<IIIII", 0, time >> 32, time & 0xFFFFFFFF, len(frame), len(frame)) + frame))
    return b"".join(blocks)


FRAMES = [
    udp(CLIENT, RESOLVER, 40000, 53, dns("shop.example.com")),
    udp(RESOLVER, CLIENT, 53, 40000, dns("shop.example.com", SERVER)),
    tcp(b"", 99, flags=SYN),
    tcp(b"", 499, flags=SYN | ACK, back=True),
    tcp(REQUEST, 100),
    tcp(b"HTTP/1.1 200 OK\r\n\r\n", 500, back=True),
    tcp(b"\x16\x03\x01\x02\x00\x01", 1, port=443, client_port=50001),
]


class NetworkCaptureTests(unittest.TestCase):
    def rows(self, data: bytes, name: str = "sniffed") -> dict[str, list[dict[str, object]]]:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / name).write_bytes(data)
            (Path(folder) / "note.txt").write_text("no capture", encoding="utf-8")
            self.collector = NetworkCaptureProvider()
            rows: dict[str, list[dict[str, object]]] = {}
            for record in self.collector.collect(Path(folder)):
                self.assertEqual(Path(record.path).name, name)
                rows.setdefault(record.artifact_type, []).append(record.details)
            return rows

    def urls(self, frames: list[bytes], **options: object) -> list[object]:
        return [row["url"] for row in self.rows(pcap(frames, **options)).get("network-http-request", [])]

    def test_both_formats_give_period_conversations_names_and_requests(self) -> None:
        for name, data in {"little": pcap(FRAMES), "big": pcap(FRAMES, order=">"), "pcapng": pcapng(FRAMES)}.items():
            with self.subTest(name):
                rows = self.rows(data)
                [file] = rows["network-capture-file"]
                self.assertEqual((file["first_packet_at"], file["last_packet_at"]), ("2023-11-14T22:13:20+00:00", "2023-11-14T22:13:20.006000+00:00"))
                self.assertEqual((file["packet_count"], file["http_hosts"], file["limits_ko"]), (7, ["shop.example.com (1)"], []))
                self.assertIn("읽지 못", file["reading_note_ko"])
                [query] = rows["network-dns-query"]
                self.assertEqual((query["query_name"], query["query_count"], query["answers"]), ("shop.example.com", 1, [SERVER]))
                [request] = rows["network-http-request"]
                self.assertEqual((request["method"], request["host"], request["path"]), ("GET", "shop.example.com", "/shop/list"))
                self.assertEqual((request["user_agent"], request["packet_number"]), ("Probe/1.0 (Test OS)", 5))
                self.assertTrue(request["cookie_present"] and request["header_complete"])
                self.assertFalse(request["authorization_present"])
                web, tls = (next(row for row in rows["network-conversation"] if row["server_port"] == port) for port in (80, 443))
                self.assertEqual((web["client_address"], web["client_port"], web["server_address"]), (CLIENT, 50000, SERVER))
                self.assertEqual((web["packets_sent"], web["packets_received"], web["encryption"]), (2, 2, ""))
                self.assertEqual(tls["encryption"], "TLS")
                self.assertIn("암호화되어", tls["content_note_ko"])
                self.assertNotIn("SECRET", json.dumps(rows))

    def test_a_request_is_put_together_from_its_segments(self) -> None:
        first, second, third = REQUEST[:3], REQUEST[3:60], REQUEST[60:]
        parts = [tcp(b"", 99, flags=SYN), tcp(first, 100), tcp(third, 160), tcp(first + second[:10], 100), tcp(second, 103)]
        self.assertEqual(len(self.urls(parts)), 1)
        post = b"POST /up HTTP/1.1\r\nHost: a.example\r\nContent-Length: 14\r\n\r\nGET /fake HTTP"
        self.assertEqual(self.urls([tcp(post + b"GET /next HTTP/1.1\r\nHost: a.example\r\n\r\n", 1)]), ["http://a.example/up", "http://a.example/next"])
        wrapped = [tcp(REQUEST[:20], 0xFFFFFFF6), tcp(REQUEST[20:], 10)]
        self.assertEqual(len(self.urls(wrapped)), 1)

    def test_a_lost_or_shortened_segment_leaves_a_marked_request(self) -> None:
        lost = self.rows(pcap([tcp(REQUEST[:80], 100), tcp(REQUEST, 5000)]))["network-http-request"]
        self.assertEqual([row["header_complete"] for row in lost], [False, True])
        rows = self.rows(pcap([tcp(REQUEST, 100)], keep=120))
        self.assertEqual([row["header_complete"] for row in rows["network-http-request"]], [False])
        self.assertIn("앞부분만 저장", rows["network-capture-file"][0]["limits_ko"][0])

    def test_damage_costs_only_the_packets_in_it(self) -> None:
        many = [tcp(REQUEST, 100, client_port=1000 + index) for index in range(20)]
        for name, whole in {"pcap": pcap(many), "pcapng": pcapng(many)}.items():
            with self.subTest(name):
                middle = len(whole) // 2
                rows = self.rows(whole[:middle] + b"\xff" * 300 + whole[middle + 300 :])
                file = rows["network-capture-file"][0]
                self.assertGreaterEqual(len(rows["network-http-request"]), 16)
                self.assertIn("손상된 곳", " ".join(file["limits_ko"]))
                self.assertTrue(any("손상된 곳" in note for note in self.collector.collection_notes))
                cut = self.rows(whole[:-30])
                self.assertEqual(len(cut["network-http-request"]), 19)
                self.assertIn("중간에서 끝납니다", cut["network-capture-file"][0]["limits_ko"][0])

    def test_lost_bytes_cost_only_the_packet_they_were_in(self) -> None:
        many = [tcp(REQUEST, 100, client_port=1000 + index) for index in range(8)]
        for name, build in {"pcap": pcap, "pcapng": pcapng}.items():
            whole = build(many)
            size = (len(whole) - len(build([]))) // 8
            for packet in (3, 6, 7):
                with self.subTest(name, packet=packet):
                    at = len(whole) - (8 - packet) * size + 60
                    rows = self.rows(whole[:at] + whole[at + 30 :])
                    ports = {row["client_port"] for row in rows["network-http-request"] if row["header_complete"]}
                    self.assertLessEqual({1000 + index for index in range(8)} - {1000 + packet}, ports)
                    self.assertTrue(rows["network-capture-file"][0]["limits_ko"])
                    self.assertEqual("손상된 곳" in rows["network-capture-file"][0]["limits_ko"][0], packet < 7)

    def test_a_capture_inside_a_packet_is_no_packet(self) -> None:
        inner = [tcp(REQUEST, 100, client_port=6000 + index) for index in range(8)]
        for name, build in {"pcap": pcap, "pcapng": pcapng}.items():
            before, carrier, after = tcp(b"x" * 40, 1, port=8000), tcp(build(inner), 41, port=8000), tcp(b"y" * 40, 9000, port=8000)
            whole = build([before, carrier, after])
            tail = len(build([after])) - len(build([]))
            damaged = bytearray(whole)
            damaged[len(whole) - tail - 4 : len(whole) - tail + 16] = b"\xff" * 20
            for case, data, packets in (
                ("cut", whole[: len(whole) - tail - 30], 1), ("next one damaged", bytes(damaged), None), ("junk behind", whole[: len(whole) - tail] + b"\xff" * 50, 2),
            ):
                with self.subTest(name, case=case):
                    rows = self.rows(data)
                    self.assertEqual([row["client_port"] for row in rows["network-conversation"]], [50000])
                    self.assertNotIn("network-http-request", rows)
                    if packets:
                        self.assertEqual(rows["network-capture-file"][0]["packet_count"], packets)
                    if case == "cut":
                        self.assertIn("중간에서 끝납니다", rows["network-capture-file"][0]["limits_ko"][0])

    def test_a_broken_block_length_costs_no_other_packet(self) -> None:
        """The packet length inside the block and the length behind it still tell where it ends."""
        many = [tcp(REQUEST, 100, client_port=1000 + index) for index in range(12)]
        whole = pcapng(many)
        size = (len(whole) - len(pcapng([]))) // 12
        for length in (0x00FFFFF0, 0x00FFFFF1, 0xFFFFFFFF, 8 * size, 16):
            with self.subTest(length=length):
                data = bytearray(whole)
                struct.pack_into("<I", data, len(pcapng([])) + 2 * size + 4, length)
                rows = self.rows(bytes(data))
                self.assertEqual({row["client_port"] for row in rows["network-http-request"]}, {1000 + index for index in range(12)})
                self.assertIn("손상된 곳", rows["network-capture-file"][0]["limits_ko"][0])

    def test_a_broken_block_length_does_not_open_the_capture_inside(self) -> None:
        inner = [tcp(REQUEST, 100, client_port=6000 + index) for index in range(8)]
        frames = [tcp(b"x" * 40, 1, port=8000), tcp(pcapng(inner), 41, port=8000), tcp(b"y" * 40, 9000, port=8000)]
        whole, at = pcapng(frames), len(pcapng(frames[:1]))
        for length in (0x00FFFFF0, 0x00FFFFF1, 0xFFFFFFFF, 16):
            for end in (len(whole), len(whole) - 200):
                with self.subTest(length=length, end=end):
                    data = bytearray(whole[:end])
                    struct.pack_into("<I", data, at + 4, length)
                    rows = self.rows(bytes(data))
                    self.assertEqual([row["client_port"] for row in rows["network-conversation"]], [50000])
                    self.assertNotIn("network-http-request", rows)

    def test_a_low_client_port_does_not_hide_the_request(self) -> None:
        for port in (8080, 8000, 81, 80):
            with self.subTest(port=port):
                self.assertEqual(len(self.urls([tcp(REQUEST, 100, client_port=1000, port=port)])), 1)

    def test_a_body_is_no_request(self) -> None:
        fake = b"GET /fake HTTP/1.1\r\nHost: fake.example\r\n\r\n"
        answer = [tcp(b"", 99, flags=SYN), tcp(REQUEST, 100), tcp(b"HTTP/1.1 200 OK\r\n\r\nabc", 1, back=True), tcp(fake, 23, back=True)]
        self.assertEqual(len(self.urls(answer)), 1)
        self.assertEqual(len(self.urls(answer[1:])), 1)
        proxy = [tcp(REQUEST, 100, port=8080), tcp(b"HTTP/1.1 200 OK\r\n\r\nabc", 1, back=True, port=8080), tcp(fake, 23, back=True, port=8080)]
        self.assertEqual(len(self.urls(proxy)), 1)
        head = b"POST /up HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n"
        sent = [head + b"4\r\nabcd\r\n%x\r\n" % (len(fake) + 3), fake, b"xyz\r\n0\r\n", b"\r\n", fake.replace(b"fake", b"next")]
        frames, sequence = [], 100
        for part in sent:
            frames.append(tcp(part, sequence))
            sequence += len(part)
        self.assertEqual(self.urls(frames), ["http://a.example/up", "http://next.example/next"])
        self.assertEqual(self.urls([*frames[:1], *frames[2:]]), ["http://a.example/up", "http://next.example/next"])
        self.assertEqual(self.urls([tcp(b"".join(sent), 100)]), ["http://a.example/up", "http://next.example/next"])

    def test_the_first_segments_in_the_wrong_order_give_the_request(self) -> None:
        self.assertEqual(len(self.urls([tcp(REQUEST[60:], 160), tcp(REQUEST[:60], 100)])), 1)
        self.assertEqual(len(self.urls([tcp(REQUEST[3:], 103), tcp(REQUEST[:3], 100)])), 1)

    def test_random_damage_never_stops_the_collector(self) -> None:
        chance = random.Random(7)
        for whole in (pcap(FRAMES * 3), pcapng(FRAMES * 3), pcap([frame[14:] for frame in FRAMES], link=101), pcap(FRAMES, link=127), pcap(FRAMES, link=105)):
            for _round in range(60):
                data = bytearray(whole)
                for _change in range(chance.randrange(1, 12)):
                    data[chance.randrange(12, len(data))] = chance.randrange(256)
                rows = self.rows(bytes(data[: chance.randrange(24, len(data) + 1)]))
                self.assertEqual(set(rows) - {"network-capture-file", "network-conversation", "network-dns-query", "network-http-request"}, set())

    def test_other_links_and_addresses(self) -> None:
        inner = tcp(REQUEST, 1)[14:]
        snap = b"\xaa\xaa\x03\0\0\0\x08\0"
        frames = {
            1: ether(b"\0\x05\x08\0" + inner, 0x8100), 101: inner, 113: bytes(14) + b"\x08\0" + inner,
            105: b"\x08\x01" + bytes(22) + snap + inner, 127: b"\0\0\x08\0" + bytes(4) + b"\x88\x01" + bytes(24) + snap + inner,
        }
        for link, frame in frames.items():
            with self.subTest(link=link):
                self.assertEqual(len(self.urls([frame], link=link)), 1)
        content = tcp(REQUEST, 1)[34:]
        six = struct.pack(">IHBB", 6 << 28, len(content), 6, 64) + socket.inet_pton(socket.AF_INET6, "2001:db8::5") + socket.inet_pton(socket.AF_INET6, "2001:db8::9")
        [talk] = self.rows(pcap([ether(six + content, 0x86DD)]))["network-conversation"]
        self.assertEqual(talk["display_name"], "[2001:db8::5]:50000 → [2001:db8::9]:80 (TCP)")
        padded = b"\0\0\x09\0\x02\0\0\0\x20" + b"\x88\x01" + bytes(24) + bytes(2) + snap + inner
        self.assertEqual(len(self.urls([padded], link=127)), 1)
        bundled = b"\0\0\x08\0" + bytes(4) + b"\x88\x01" + bytes(22) + b"\x80\0" + bytes(14) + snap + inner
        file = self.rows(pcap([bundled], link=127))["network-capture-file"][0]
        self.assertIn("A-MSDU", " ".join(file["limits_ko"]))
        protected = self.rows(pcap([b"\x08\x41" + bytes(60)], link=105))["network-capture-file"][0]
        self.assertEqual(protected["not_decoded_counts"], {"암호화된 무선랜 프레임": 1})

    def test_limits_and_unread_formats_are_said(self) -> None:
        frames = [tcp(REQUEST, 100, client_port=1000 + index) for index in range(5)]
        with patch.object(provider, "MAX_HTTP_ROWS", 2), patch.object(provider, "MAX_CONVERSATION_ROWS", 3):
            rows = self.rows(pcap(frames))
        self.assertEqual((len(rows["network-http-request"]), len(rows["network-conversation"])), (2, 3))
        self.assertEqual(len(rows["network-capture-file"][0]["limits_ko"]), 2)
        with patch.object(provider, "MAX_CONVERSATIONS", 2):
            self.assertIn("HTTP 요청", self.rows(pcap(frames))["network-capture-file"][0]["limits_ko"][0])
        with patch.object(provider, "MAX_PACKETS", 3):
            rows = self.rows(pcap(frames))
        self.assertEqual((rows["network-capture-file"][0]["packet_count"], rows["collection-error"][0]["truncated"]), (3, True))
        [file] = self.rows(b"GMBU" + bytes(60))["network-capture-file"]
        self.assertEqual(file["read_status"], "not-read")
        self.assertTrue(self.collector.collection_notes)

    def test_the_collector_is_registered(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.pcap").write_bytes(pcap(FRAMES))
            payload = run_artifact_collection(Path(folder), kind="network-capture")
        self.assertEqual(len(payload["artifacts"]), 6)


if __name__ == "__main__":
    unittest.main()
