"""Chromium cache records field by field, and damaged ones.

Layouts: net/disk_cache/simple/simple_entry_format.h, net/disk_cache/blockfile/{addr.h,disk_format.h},
net/http/http_response_info.cc and content/browser/cache_storage/cache_storage.proto of the Chromium source.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.browser_cache import (
    CacheBudget,
    CacheEntryError,
    body_signature,
    content_disposition_filename,
    decode_blockfile_directory,
    decode_simple_entry,
    file_name_from_url,
    parse_cache_storage_metadata,
    parse_raw_headers,
    parse_response_info_pickle,
    webkit_time,
)
from tests.browser_cache_fixtures import (
    SIMPLE_FINAL_MAGIC,
    entry_store,
    raw_headers,
    response_info_pickle,
    simple_entry,
    webkit_micros,
)

URL = "https://www.example.com/a.html"
REQUESTED = dt.datetime(2024, 1, 1, 0, 0, 1, tzinfo=dt.timezone.utc)
RESPONDED = dt.datetime(2024, 1, 1, 0, 0, 3, tzinfo=dt.timezone.utc)
HEADERS = [("Content-Type", "text/html"), ("Content-Length", "5"), ("ETag", '"abc:1"'), ("Content-Type", "ignored/second")]
META = response_info_pickle(raw_headers(200, HEADERS), REQUESTED, RESPONDED)
BLOCK_HEADER = 8192


class HeaderTests(unittest.TestCase):
    def test_webkit_time_is_microseconds_since_1601(self) -> None:
        self.assertEqual(webkit_time(13_348_540_800_000_001), "2024-01-01T00:00:00.000001+00:00")
        for value in (None, 0, -1, 1_704_067_200_000_000, 2**63 - 1):  # WHY: the fourth is a Unix timestamp in microseconds
            with self.subTest(value=value):
                self.assertIsNone(webkit_time(value))

    def test_response_info_times_and_flags(self) -> None:
        """Flags bit 31 = a second flag word follows; bit 12 = response truncated; low byte = version."""
        plain = response_info_pickle(raw_headers(200, HEADERS), REQUESTED, RESPONDED, extra_flags=False)
        for name, blob, original in (("extra flags", META, "2024-01-01T00:00:03+00:00"), ("without", plain, None)):
            info = parse_response_info_pickle(blob)
            with self.subTest(name=name):
                self.assertEqual((info["request_time"], info["response_time"]), ("2024-01-01T00:00:01+00:00", "2024-01-01T00:00:03+00:00"))
                self.assertEqual((info["original_response_time"], info["response_info_version"], info["response_truncated"]), (original, 3, False))
                self.assertEqual((info["content_type"], info["content_length"], info["etag"]), ("text/html", 5, '"abc:1"'))
        cut_short = bytearray(META)
        struct.pack_into("<I", cut_short, 4, struct.unpack_from("<I", META, 4)[0] | 1 << 12)
        self.assertTrue(parse_response_info_pickle(bytes(cut_short))["response_truncated"])

    def test_header_string_length_ends_the_headers(self) -> None:
        """Pickled data after the header string (vary data, host) must not become a header."""
        headers = raw_headers(404, [("Server", "x")])
        blob = response_info_pickle(headers, REQUESTED, RESPONDED) + b"Location: https://not-a-header.example/\x00"
        info = parse_response_info_pickle(struct.pack("<I", len(blob) - 4) + blob[4:])
        self.assertEqual((info["http_status"], info["location"], info["response_header_names"]), (404, "", ["server"]))

    def test_damaged_response_info(self) -> None:
        damaged = {
            "short": META[:11],
            "size past the data": struct.pack("<I", len(META)) + META[4:],
            "size below its fields": struct.pack("<I", 4) + META[4:],
            "no status line": META.replace(b"HTTP/", b"XXXX/"),
        }
        for name, blob in damaged.items():
            with self.subTest(name=name), self.assertRaises(CacheEntryError):
                parse_response_info_pickle(blob)
        self.assertEqual(parse_response_info_pickle(META[:-12], truncated=True)["http_status"], 200)

    def test_status_line_forms(self) -> None:
        parsed = parse_raw_headers("HTTP/1.1 206 Partial Content\r\nX-A: b:c\r\nbroken line\r\n\r\n")
        self.assertEqual((parsed["http_status"], parsed["http_version"], parsed["header_names"]), (206, "HTTP/1.1", ["x-a"]))
        self.assertIsNone(parse_raw_headers("HTTP/1.1")["http_status"])

    def test_content_disposition_names(self) -> None:
        """RFC 6266 §4.3 and §5: the extended parameter wins over the plain one; RFC 5987 §3.2: it names its character set."""
        cases = {
            "Attachment; filename=example.html": "example.html",
            'INLINE; FILENAME= "an example.html"': "an example.html",
            "attachment; filename*= UTF-8''%e2%82%ac%20rates": "\u20ac rates",
            "attachment; filename=\"EURO rates\"; filename*=utf-8''%e2%82%ac%20rates": "\u20ac rates",
            "attachment; filename*=iso-8859-1'en'%A3%20rates": "\u00a3 rates",
            "attachment; filename*=EUC-KR''%B0%E8%BE%E0.pdf": "계약.pdf",
            "attachment; filename=plain.txt; filename*=x-unknown''%A3.txt": "plain.txt",
            "attachment; filename*=x-unknown''%A3.txt": "%A3.txt",
            "inline": "",
            "": "",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(content_disposition_filename(value), expected)

    def test_file_name_in_a_url_query(self) -> None:
        cases = {
            "https://x.example/get?id=1&fileName=%EA%B3%84%EC%95%BD+2024.pdf": "계약 2024.pdf",
            "https://x.example/get?filename=nodot&title=b.txt": "b.txt",
            "https://x.example/files/c.zip?id=1": "",
            "https://[broken/get?filename=a.txt": "",
        }
        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(file_name_from_url(url, path_segment=False), expected)

    def test_body_labels_from_published_magic_numbers(self) -> None:
        cases = {
            "png": bytes.fromhex("89504e470d0a1a0a"),
            "jpeg": bytes.fromhex("ffd8ffe0"),
            "gzip": bytes.fromhex("1f8b08"),
            "zstd": bytes.fromhex("28b52ffd"),
            "ole": bytes.fromhex("d0cf11e0a1b11ae1"),
            "webp": b"RIFF\x24\x00\x00\x00WEBPVP8 ",
            "binary": b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x02\x00",
            "mp4": b"\x00\x00\x00\x20ftypisom",
            "html": b"\xef\xbb\xbf\r\n<!DOCTYPE HTML><html>",
            "xml": b"<svg xmlns=",
            "json-like": b' {"a": 1}',
            "text": b"key=value; plain text",
            "empty": b"",
        }
        for label, head in cases.items():
            with self.subTest(label=label):
                self.assertEqual(body_signature(head), label)

    def test_utf8_text_is_text_wherever_the_head_is_cut(self) -> None:
        """RFC 3629 §3: every byte after the first of a multi-byte character is 0x80-0xBF."""
        text = ("한글 텍스트 본문\r\n" * 20).encode()
        for size in (256, 255, 254, 25):
            with self.subTest(size=size):
                self.assertEqual(body_signature(text[:size]), "text")
        for size in (256, 255, 24):
            with self.subTest(encoding="cp949", size=size):
                self.assertEqual(body_signature(("한글 텍스트 본문\r\n" * 20).encode("cp949")[:size]), "text")
        self.assertEqual(body_signature("똠방각하".encode("cp949")), "text")
        for fill in (b"\xb0", b"\xa1", b"\x8f\x90"):
            with self.subTest(fill=fill):
                self.assertEqual(body_signature(fill * 128), "binary")
        self.assertEqual(body_signature("한글".encode("cp949") + bytes(range(20))), "binary")
        self.assertEqual(body_signature(b"\x80\x81\x82\x83" * 64), "binary")
        self.assertEqual(body_signature("한글".encode() + bytes(20)), "binary")


def field(number: int, wire: int, payload: bytes) -> bytes:
    assert number < 16
    return bytes([number << 3 | wire]) + payload


def text_field(number: int, value: bytes) -> bytes:
    assert len(value) < 128
    return field(number, 2, bytes([len(value)]) + value)


def varint(value: int) -> bytes:
    out = b""
    while value > 0x7F:
        out += bytes([value & 0x7F | 0x80])
        value >>= 7
    return out + bytes([value])


class CacheStorageTests(unittest.TestCase):
    """cache_storage.proto: CacheMetadata{request=1, response=2, entry_time=3}."""

    def response(self, *extra: bytes) -> bytes:
        head = field(1, 0, varint(404)) + text_field(2, b"Not Found") + field(3, 0, b"\x04")
        return head + field(6, 0, varint(webkit_micros(RESPONDED))) + b"".join(extra)

    def metadata(self, response: bytes, *extra: bytes) -> bytes:
        body = field(2, 2, varint(len(response)) + response)
        return text_field(1, text_field(1, b"PUT")) + body + field(3, 0, varint(webkit_micros(REQUESTED))) + b"".join(extra)

    def test_fields_and_mime_type_fallback(self) -> None:
        """mime_type = 13 names the type when no Content-Type header is stored; url_list = 8 keeps redirects in order."""
        response = self.response(text_field(8, b"https://a.example/"), text_field(8, b"https://b.example/"), text_field(13, b"image/avif"))
        parsed = parse_cache_storage_metadata(self.metadata(response))
        names = ("request_method", "http_status", "status_line", "content_type", "response_time", "entry_time", "url_list")
        self.assertEqual(
            tuple(parsed[name] for name in names),
            ("PUT", 404, "404 Not Found", "image/avif", "2024-01-01T00:00:03+00:00", "2024-01-01T00:00:01+00:00", ["https://a.example/", "https://b.example/"]),
        )
        header = text_field(4, text_field(1, b"Content-Type") + text_field(2, b"text/css"))
        self.assertEqual(parse_cache_storage_metadata(self.metadata(self.response(header, text_field(13, b"image/avif"))))["content_type"], "text/css")

    def test_unknown_fixed_width_fields_are_stepped_over(self) -> None:
        """Protocol Buffers encoding: wire type 1 is 8 bytes, wire type 5 is 4 bytes."""
        extra = field(14, 1, b"\x18" * 8) + field(15, 5, b"\x18" * 4)
        blob = extra + self.metadata(self.response())
        self.assertEqual((parse_cache_storage_metadata(blob)["http_status"], parse_cache_storage_metadata(blob)["request_method"]), (404, "PUT"))

    def test_truncated_messages_are_refused(self) -> None:
        blob = self.metadata(self.response())
        for name, damaged in (("inside the response", blob[:20]), ("inside a varint", blob[:-1]), ("group wire type", b"\x0b" + blob)):
            with self.subTest(name=name), self.assertRaises(CacheEntryError):
                parse_cache_storage_metadata(damaged)


class SimpleEntryTests(unittest.TestCase):
    def decode(self, blob: bytes) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "0123456789abcdef_0"
            path.write_bytes(blob)
            return decode_simple_entry(path)

    def test_body_span_with_and_without_the_key_digest(self) -> None:
        """Order: header, key, stream 1, EOF, stream 0, [SHA-256 of the key], EOF."""
        for key_sha256 in (True, False):
            entry = self.decode(simple_entry(URL, META, b"hello", key_sha256=key_sha256))
            with self.subTest(key_sha256=key_sha256):
                self.assertEqual((entry["url"], entry["http_status"], entry["body_size"]), (URL, 200, 5))
                self.assertEqual(entry["body_sha256"], hashlib.sha256(b"hello").hexdigest())
                self.assertEqual(entry["body_source_offset"], 24 + len(URL))

    def test_entry_without_metadata_or_body(self) -> None:
        entry = self.decode(simple_entry(URL, b"", b""))
        names = ("headers_status", "body_status", "body_hash_scope", "body_sha256")
        self.assertEqual(tuple(entry[name] for name in names), ("no-stream0", "empty", "empty", None))

    def test_unreadable_metadata_keeps_the_url_and_the_body_hash(self) -> None:
        entry = self.decode(simple_entry(URL, b"\x00" * 40, b"hello"))
        self.assertTrue(str(entry["headers_status"]).startswith("unparsed:"), entry["headers_status"])
        self.assertEqual((entry["url"], entry["body_sha256"]), (URL, hashlib.sha256(b"hello").hexdigest()))
        self.assertNotIn("http_status", entry)

    def test_inconsistent_lengths_are_refused(self) -> None:
        good = simple_entry(URL, META, b"hello")
        first_eof = good.index(struct.pack("<Q", SIMPLE_FINAL_MAGIC))
        size_field = len(good) - 24 + 16
        cases = {
            "key longer than the file": (12, struct.pack("<I", len(good))),
            "empty key": (12, struct.pack("<I", 0)),
            "metadata longer than the file": (size_field, struct.pack("<i", len(good))),
            "negative metadata size": (size_field, struct.pack("<i", -1)),
            "metadata size off by one": (size_field, struct.pack("<i", len(META) - 1)),
            "first EOF record": (first_eof, b"\x00"),
        }
        for name, (offset, patch) in cases.items():
            damaged = bytearray(good)
            damaged[offset : offset + len(patch)] = patch
            with self.subTest(name=name), self.assertRaises(CacheEntryError):
                self.decode(bytes(damaged))


class BlockfileTests(unittest.TestCase):
    """CacheAddr: bit 31 initialized, 28-30 file type, 24-25 blocks - 1, 16-23 file number, 0-15 first block."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.files: dict[int, bytearray] = {}

    def add(self, number: int, block_size: int, file_type: int, data: bytes, *, skip: int = 0) -> int:
        """Append ``data`` to ``data_<number>`` after ``skip`` filler blocks; returns its address."""
        if number not in self.files:
            header = bytearray(BLOCK_HEADER)
            struct.pack_into("<IIhhi", header, 0, 0xC104CAC3, 0x20000, number, 0, block_size)
            self.files[number] = header
        image = self.files[number]
        image += b"\xee" * (skip * block_size)
        start = (len(image) - BLOCK_HEADER) // block_size
        blocks = -(-len(data) // block_size)
        image += data.ljust(blocks * block_size, b"\x00")
        return 0x80000000 | file_type << 28 | (blocks - 1) << 24 | number << 16 | start

    def decode(self, *table: int, table_length: int = 0) -> tuple[list[dict[str, object]], object]:
        index = bytearray(368)
        struct.pack_into("<IIi", index, 0, 0xC103CAC3, 0x30000, len(table))
        struct.pack_into("<i", index, 28, table_length or len(table))
        struct.pack_into("<Q", index, 40, webkit_micros(REQUESTED))
        (self.directory / "index").write_bytes(bytes(index) + struct.pack(f"<{len(table)}I", *table))
        for number, image in self.files.items():
            (self.directory / f"data_{number}").write_bytes(bytes(image))
        result = decode_blockfile_directory(self.directory, CacheBudget())
        return result.entries, result

    def entry(self, *, key: str = URL, meta: int = 0, body: int = 0, body_size: int = 0, rankings: int = 0, next_addr: int = 0) -> bytearray:
        sizes = [len(META) if meta else 0, body_size, 0, 0]
        return bytearray(entry_store(key=key, next_addr=next_addr, rankings=rankings, created=REQUESTED, sizes=sizes, addrs=[meta, body, 0, 0], entry_hash=0xABCD))

    def test_every_address_field_selects_the_right_bytes(self) -> None:
        used = REQUESTED + dt.timedelta(hours=5)
        rankings = self.add(0, 36, 1, struct.pack("<QQ5I", webkit_micros(used), webkit_micros(RESPONDED), 0, 0, 0, 0, 0), skip=3)
        meta = self.add(2, 1024, 3, META, skip=2)
        body = bytes(range(256)) * 10
        body_addr = self.add(2, 1024, 3, body)
        store = self.entry(meta=meta, body=body_addr, body_size=len(body), rankings=rankings)
        struct.pack_into("<iii", store, 12, 4, 2, 1)  # WHY: disk cache format: reuse 4, refetch 2, state 1 (evicted)
        (entry,), result = self.decode(0, self.add(1, 256, 2, bytes(store), skip=1))
        self.assertEqual(result.error_count, 0, result.error_samples)
        names = ("url", "http_status", "body_sha256", "entry_state", "reuse_count", "refetch_count", "created_at", "last_used_at", "last_modified_at")
        self.assertEqual(
            tuple(entry[name] for name in names),
            (
                URL,
                200,
                hashlib.sha256(body).hexdigest(),
                "evicted",
                4,
                2,
                "2024-01-01T00:00:01+00:00",
                "2024-01-01T05:00:01+00:00",
                "2024-01-01T00:00:03+00:00",
            ),
        )
        self.assertEqual((entry["body_file"], entry["body_source_offset"]), ("data_2", BLOCK_HEADER + 3 * 1024))

    def test_long_key_in_an_external_file(self) -> None:
        """EntryStore.long_key holds the address of a key that does not fit in four blocks; type 0 is ``f_<6 hex>``."""
        url = "https://long.example.com/" + "k" * 1200
        (self.directory / "f_0000ab").write_bytes(url.encode() + b"\x00stale")
        store = self.entry(meta=self.add(2, 1024, 3, META))
        struct.pack_into("<iI", store, 32, len(url), 0x80000000 | 0xAB)
        (entry,), _result = self.decode(self.add(1, 256, 2, bytes(store)))
        self.assertEqual((entry["url"], entry["key_length"]), (url, len(url)))

    def test_missing_external_body_keeps_the_entry(self) -> None:
        store = self.entry(meta=self.add(2, 1024, 3, META), body=0x80000000 | 0x12, body_size=50_000)
        (entry,), result = self.decode(self.add(1, 256, 2, bytes(store)))
        self.assertEqual((entry["body_status"], entry["body_size"], entry["body_sha256"]), ("missing-file:f_000012", 50_000, None))
        self.assertEqual((entry["http_status"], result.error_count), (200, 0))

    def test_sparse_entries_are_not_hashed_as_a_whole_body(self) -> None:
        """Entry flags: 1 = PARENT_ENTRY, 2 = CHILD_ENTRY (a range of a sparse body)."""
        for flag in (1, 2):
            body = self.add(1, 256, 2, b"range data")
            store = self.entry(body=body, body_size=10)
            struct.pack_into("<I", store, 72, flag)
            (entry,), _result = self.decode(self.add(1, 256, 2, bytes(store)))
            with self.subTest(flag=flag):
                self.assertEqual((entry["sparse_entry"], entry["body_status"], entry["body_sha256"]), (True, "sparse-entry-not-hashed", None))

    def test_dangling_addresses_are_errors_not_other_entries(self) -> None:
        good = self.add(1, 256, 2, bytes(self.entry()))
        table = {
            "beyond the file": good + 500,
            "wrong file type": good & ~(7 << 28) | 3 << 28,
            "absent file": good & ~(0xFF << 16) | 9 << 16,
            "not initialized": good & 0x7FFFFFFF,
        }
        entries, result = self.decode(*table.values(), good)
        self.assertEqual(([entry["url"] for entry in entries], result.error_count), ([URL], len(table)))

    def test_hash_chain_loop_lists_each_entry_once(self) -> None:
        first = self.add(1, 256, 2, bytes(self.entry(key="https://a.example/")))
        second = self.add(1, 256, 2, bytes(self.entry(key="https://b.example/", next_addr=first)))
        struct.pack_into("<I", self.files[1], BLOCK_HEADER + 4, second)
        entries, _result = self.decode(first, second)
        self.assertEqual([entry["url"] for entry in entries], ["https://a.example/", "https://b.example/"])

    def test_cut_index_table_is_disclosed(self) -> None:
        (entry,), _result = self.decode(self.add(1, 256, 2, bytes(self.entry())), table_length=1024)
        self.assertEqual((entry["index_table_length"], entry["index_table_truncated"], entry["index_version"]), (1024, True, "3.0"))


if __name__ == "__main__":
    unittest.main()
