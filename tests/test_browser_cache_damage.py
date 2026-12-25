"""Cache, WebCacheV01 and web-storage decoding when parts are external, missing or damaged.

Layouts: Chromium net/disk_cache/simple/simple_entry_format.h, net/disk_cache/blockfile/disk_format.h and addr.h,
net/http/http_response_info.cc, content/browser/cache_storage/cache_storage.proto,
components/services/storage/dom_storage/local_storage_impl.cc; FILETIME from [MS-DTYP] 2.3.3.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import browser_cache as cache
from rapidtriage.artifacts.windows import browser_webcache as webcache
from rapidtriage.artifacts.windows import browser_webstorage as storage
from rapidtriage.artifacts.windows.browser.webcache import collect_webcachev01_artifacts
from tests import browser_cache_fixtures as cfx
from tests import messenger_fixtures as mfx
from tests.test_windows_edb_rows import sealed

MOMENT = dt.datetime(2023, 11, 14, 22, 13, 20, tzinfo=dt.timezone.utc)
INSTANT = "2023-11-14T22:13:20+00:00"
LOCAL_INSTANT, LOCAL_NEXT_SECOND = "2023-11-14T22:13:20", "2023-11-14T22:13:21"
WEBKIT_US = 13_344_473_600_000_000
FILETIME = WEBKIT_US * 10
URL = "https://files.example.test/report.bin"


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


def pickle(*times: int, raw: bytes = b"HTTP/1.1 206 Partial\x00content-type:text/plain\x00\x00", flags: int = 3) -> bytes:
    body = struct.pack("<I", flags) + b"".join(struct.pack("<q", value) for value in times)
    body += struct.pack("<I", len(raw)) + raw
    body += bytes(-len(body) % 4)
    return struct.pack("<I", len(body)) + body


class ResponseInfoTests(unittest.TestCase):
    def test_time_order_and_flags(self) -> None:
        """http_response_info.cc ``Persist``: request time, response time, then (newer versions) the original
        response time; bit 12 of the flags is RESPONSE_INFO_TRUNCATED."""
        old = cache.parse_response_info_pickle(pickle(WEBKIT_US, WEBKIT_US + 1_500_000, flags=3 | 1 << 12))
        self.assertEqual((old["request_time"], old["response_time"]), (INSTANT, "2023-11-14T22:13:21.500000+00:00"))
        self.assertEqual((old["original_response_time"], old["http_status"], old["response_truncated"]), (None, 206, True))
        new = cache.parse_response_info_pickle(pickle(WEBKIT_US, WEBKIT_US + 1, WEBKIT_US + 2))
        self.assertEqual((new["original_response_time"], new["response_truncated"]), ("2023-11-14T22:13:20.000002+00:00", False))

    def test_headers_behind_unknown_fields_are_still_found(self) -> None:
        """A later version may put more fields before the headers; the first two times keep their meaning and
        the header block ends at its own double NUL, not at the end of the pickle."""
        blob = pickle(WEBKIT_US, WEBKIT_US + 1_000_000, 0, 0, 0, 0) + b"\x01\x02trailing:binary"
        blob = struct.pack("<I", len(blob) - 4) + blob[4:]
        result = cache.parse_response_info_pickle(blob)
        self.assertEqual((result["request_time"], result["response_time"]), (INSTANT, "2023-11-14T22:13:21+00:00"))
        self.assertEqual((result["http_status"], result["content_type"]), (206, "text/plain"))
        self.assertEqual(result["response_header_names"], ["content-type"])

    def test_damaged_pickles_are_refused(self) -> None:
        good = pickle(WEBKIT_US, WEBKIT_US)
        for name, blob in {
            "short": good[:11],
            "payload longer than the stream": struct.pack("<I", len(good)) + good[4:],
            "no header block": good.replace(b"HTTP/", b"XXXX/"),
        }.items():
            with self.subTest(name), self.assertRaises(cache.CacheEntryError):
                cache.parse_response_info_pickle(blob)
        self.assertIsNone(cache.parse_response_info_pickle(pickle(0, 1))["response_time"])

    def test_content_disposition_and_urls_name_the_file(self) -> None:
        """RFC 6266 4.3: ``filename*`` (RFC 5987, percent-encoded UTF-8) wins over ``filename``."""
        self.assertEqual(cache.content_disposition_filename("attachment; filename=\"x.bin\"; filename*=UTF-8''%EB%B3%B4%EA%B3%A0.pdf"), "보고.pdf")
        self.assertEqual(cache.content_disposition_filename("attachment; filename=plain.txt; size=3"), "plain.txt")
        self.assertEqual(cache.content_disposition_filename("inline"), "")
        named = "https://up.example.test/u?token=a.b&filename=%EB%B3%B4%EA%B3%A0+1.pdf"
        self.assertEqual(cache.file_name_from_url(named, path_segment=False), "보고 1.pdf")
        self.assertEqual(cache.file_name_from_url("https://up.example.test/a.pdf?name=nodot", path_segment=False), "")
        self.assertEqual(cache.file_name_from_url("http://[bad/?filename=a.pdf", path_segment=False), "")


class CacheStorageMetadataTests(unittest.TestCase):
    def test_mime_type_is_used_only_without_a_content_type_header(self) -> None:
        """cache_storage.proto: CacheResponse.mime_type = 13, response_time = 6 (us since 1601); unknown
        fixed32/fixed64 fields (Protocol Buffers wire types 5 and 1) are skipped by their width."""
        response = cfx._pb_int(1, 200) + b"\x65" + b"\x0a\x0a\x0a\x0a" + b"\x69" + b"\x12" * 8
        response += cfx._pb_int(6, WEBKIT_US) + cfx._pb_bytes(13, b"image/png")
        request = cfx._pb_bytes(1, cfx._pb_bytes(1, b"POST"))
        parsed = cache.parse_cache_storage_metadata(request + cfx._pb_bytes(2, response))
        self.assertEqual((parsed["request_method"], parsed["http_status"], parsed["content_type"], parsed["response_time"]), ("POST", 200, "image/png", INSTANT))
        header = cfx._pb_bytes(4, cfx._pb_bytes(1, b"Content-Type") + cfx._pb_bytes(2, b"text/css"))
        self.assertEqual(cache.parse_cache_storage_metadata(request + cfx._pb_bytes(2, response + header))["content_type"], "text/css")

    def test_cut_messages_are_errors(self) -> None:
        """Encoding guide: a length past the end, an unterminated varint and group wire types are malformed."""
        for blob in (b"\x0a\x05ab", b"\x08\xff\xff", b"\x0b", b"\x08" + b"\xff" * 11):
            with self.subTest(blob=blob), self.assertRaises(cache.CacheEntryError):
                list(cache.iter_protobuf(blob))


class SimpleEntryDamageTests(_Temp):
    def decode(self, data: bytes):
        (self.root / "0000000000000001_0").write_bytes(data)
        return cache.decode_simple_cache_directory(self.root, cache.CacheBudget(), cache_format="chromium-simple")

    def test_unreadable_metadata_keeps_the_url_and_the_body_hash(self) -> None:
        """Stream 0 (metadata) and stream 1 (body) are separate records: losing one must not lose the other."""
        for stream0, status in ((b"\x99" * 40, "unparsed"), (b"", "no-stream0")):
            with self.subTest(status=status):
                (entry,) = self.decode(cfx.simple_entry(URL, stream0, b"body")).entries
                self.assertTrue(str(entry["headers_status"]).startswith(status))
                self.assertEqual((entry["url"], entry["body_size"], entry["body_sha256"]), (URL, 4, hashlib.sha256(b"body").hexdigest()))
                self.assertNotIn("http_status", entry)

    def test_a_wrong_record_boundary_is_an_error_not_a_body(self) -> None:
        """simple_entry_format.h: both SimpleFileEOF records start with the final magic; when the size in the
        last one does not lead to the other, any hash would cover the wrong bytes."""
        good = cfx.simple_entry(URL, pickle(WEBKIT_US, WEBKIT_US), b"body", key_sha256=False)
        for name, offset, value in (
            ("stream 0 size off by one", len(good) - 8, struct.unpack_from("<i", good, len(good) - 8)[0] - 1),
            ("stream 0 size negative", len(good) - 8, -1),
            ("stream 0 size past the key", len(good) - 8, len(good)),
            ("key length past the file", 12, len(good)),
        ):
            with self.subTest(name):
                damaged = bytearray(good)
                struct.pack_into("<i", damaged, offset, value)
                result = self.decode(bytes(damaged))
                self.assertEqual((len(result.entries), result.error_count), (0, 1))
        self.assertEqual(len(self.decode(good).entries), 1)


class BlockfileDamageTests(_Temp):
    """Two entries in one hash bucket; ``head`` is edited per test and points at ``tail``."""

    def build(self, *, edit=None, table: int | None = None) -> None:
        data0, data1, data2 = cfx._BlockFile(0, 36), cfx._BlockFile(1, 256), cfx._BlockFile(2, 1024)
        rankings = data0.add(struct.pack("<QQ", WEBKIT_US + 1_000_000, WEBKIT_US) + bytes(20), 1)
        meta = pickle(WEBKIT_US, WEBKIT_US)
        meta_addr = data2.add(meta, 3)
        body = data1.add(b"tail body", 2)
        common = {"rankings": rankings, "created": MOMENT}
        tail = data1.add(cfx.entry_store(key="https://tail.example.test/", next_addr=0, sizes=[len(meta), 9, 0, 0], addrs=[meta_addr, body, 0, 0], entry_hash=2, **common), 2)
        head = bytearray(cfx.entry_store(key=URL, next_addr=tail, sizes=[len(meta), 9, 0, 0], addrs=[meta_addr, body, 0, 0], entry_hash=1, **common))
        if edit:
            edit(head)
        head_addr = data1.add(bytes(head), 2)
        index = bytearray(368)
        struct.pack_into("<IIi", index, 0, cfx.INDEX_MAGIC, 0x30000, 2)
        struct.pack_into("<i", index, 28, 4)
        struct.pack_into("<Q", index, 40, WEBKIT_US)
        (self.root / "index").write_bytes(bytes(index) + struct.pack("<4I", 0, head_addr, 0, 0)[:table])
        for block in (data0, data1, data2):
            (self.root / f"data_{block.selector}").write_bytes(block.image())

    def entries(self):
        result = cache.decode_blockfile_directory(self.root, cache.CacheBudget())
        return {entry["url"]: entry for entry in result.entries}, result

    def test_long_key_and_external_metadata(self) -> None:
        """disk_format.h: ``long_key`` holds the address of a key too long for the entry; addr.h: file type 0
        is ``f_%06x`` with a 28-bit number."""
        long_url = "https://files.example.test/" + "k" * 1200
        (self.root / "f_012345").write_bytes(long_url.encode() + b"/slack")
        meta = pickle(WEBKIT_US, WEBKIT_US + 1_000_000)
        (self.root / "f_0100ab").write_bytes(meta + b"slack behind the stream")

        def edit(entry: bytearray) -> None:
            struct.pack_into("<iI", entry, 32, len(long_url), cfx.ADDR_INITIALIZED | 0x12345)
            struct.pack_into("<i", entry, 40, len(meta))
            struct.pack_into("<I", entry, 56, cfx.ADDR_INITIALIZED | 0x100AB)

        self.build(edit=edit)
        entries, result = self.entries()
        self.assertEqual(result.error_count, 0, result.error_samples)
        entry = entries[long_url]
        self.assertEqual((entry["key_length"], entry["http_status"], entry["response_time"]), (len(long_url), 206, "2023-11-14T22:13:21+00:00"))
        self.assertEqual((entry["created_at"], entry["last_used_at"], entry["last_modified_at"]), (INSTANT, "2023-11-14T22:13:21+00:00", INSTANT))
        # WHY: the byte scan used when the index is lost must find the same long key.
        (self.root / "index").write_bytes(b"")
        self.assertEqual(set(self.entries()[0]), {long_url, "https://tail.example.test/"})

    def test_missing_parts_are_named_and_never_hashed(self) -> None:
        """An address whose file was not collected, and a sparse child entry (flags bit 1), have no body bytes."""

        def missing(entry: bytearray) -> None:
            struct.pack_into("<I", entry, 8, cfx.ADDR_INITIALIZED | (1 << 28) | 900)  # WHY: rankings offset past data_0
            struct.pack_into("<2I", entry, 56, cfx.ADDR_INITIALIZED | 0x77, cfx.ADDR_INITIALIZED | 0x78)

        self.build(edit=missing)
        entry = self.entries()[0][URL]
        self.assertEqual((entry["headers_status"], entry["body_status"]), ("missing-file:f_000077", "missing-file:f_000078"))
        self.assertEqual((entry["body_size"], entry["body_sha256"], entry["body_hash_scope"]), (9, None, "unavailable"))
        self.assertNotIn("last_used_at", entry)

        self.build(edit=lambda entry: struct.pack_into("<I", entry, 72, 2))
        sparse = self.entries()[0][URL]
        self.assertEqual((sparse["sparse_entry"], sparse["body_size"], sparse["body_sha256"]), (True, 9, None))
        self.build(edit=lambda entry: struct.pack_into("<2i", entry, 40, 0, 0))
        empty = self.entries()[0][URL]
        self.assertEqual((empty["headers_status"], empty["body_status"], empty["body_sha256"], empty["body_size"]), ("no-stream0", "empty", None, 0))

    def test_damaged_chain_head_does_not_hide_the_entries_behind_it(self) -> None:
        """EntryStore.next is at offset 4: an implausible state (offset 20) loses this entry only."""
        self.build(edit=lambda entry: struct.pack_into("<i", entry, 20, 77))
        entries, result = self.entries()
        self.assertEqual((set(entries), result.error_count), ({"https://tail.example.test/"}, 1))

        def bad_next(entry: bytearray) -> None:
            struct.pack_into("<i", entry, 20, 77)
            struct.pack_into("<I", entry, 4, cfx.ADDR_INITIALIZED | (2 << 28) | (1 << 16) | 0xFFF0)

        self.build(edit=bad_next)
        entries, result = self.entries()
        self.assertEqual((entries, result.error_count), ({}, 1))

    def test_key_cannot_run_out_of_its_blocks(self) -> None:
        self.build(edit=lambda entry: struct.pack_into("<i", entry, 32, 200))
        entries, result = self.entries()
        self.assertEqual((set(entries), result.error_count), ({"https://tail.example.test/"}, 1))

    def test_cut_index_reports_its_missing_buckets(self) -> None:
        """The table has ``table_len`` slots; a cut file keeps the slots it has and says the rest is gone."""
        self.build(table=8)
        entries, _result = self.entries()
        self.assertEqual({(e["index_table_length"], e["index_table_truncated"], e["index_created_at"]) for e in entries.values()}, {(4, True, INSTANT)})

    def test_wrong_block_file_is_an_error(self) -> None:
        """addr.h: type 3 blocks are 1024 bytes. If data_2 says otherwise every offset in it is wrong."""
        self.build()
        path = self.root / "data_2"
        image = bytearray(path.read_bytes())
        struct.pack_into("<i", image, 12, 256)
        path.write_bytes(bytes(image))
        self.assertTrue(str(self.entries()[0][URL]["headers_status"]).startswith("unparsed:"))
        struct.pack_into("<i", image, 12, 777)
        path.write_bytes(bytes(image))
        self.assertTrue(str(self.entries()[0][URL]["headers_status"]).startswith("unparsed:"))


class BodySignatureTests(unittest.TestCase):
    def test_container_magics(self) -> None:
        """RIFF/WEBP container spec, ISO 14496-12 4.3 (ftyp at offset 4), RFC 8878 zstd magic, SVG as XML."""
        for head, label in (
            (b"RIFF\x10\x00\x00\x00WEBPVP8 ", "webp"),
            (b"RIFF\x10\x00\x00\x00WAVEfmt ", "binary"),
            (b"\x00\x00\x00\x18ftypisom", "mp4"),
            (b"\x28\xb5\x2f\xfd\x00", "zstd"),
            (b"\xef\xbb\xbf  <!DOCTYPE HTML>", "html"),
            (b"\n<svg xmlns='x'>", "xml"),
            (b'  [{"a":1}]', "json-like"),
            (b"", "empty"),
        ):
            with self.subTest(label=label, head=head):
                self.assertEqual(cache.body_signature(head), label)


class WebCacheRowTests(_Temp):
    def test_filetime_is_100ns_since_1601(self) -> None:
        self.assertEqual(webcache.filetime_iso(FILETIME + 19), "2023-11-14T22:13:20.000001+00:00")
        for value in (0, None, True, FILETIME // 10, 2**63 - 1, str(FILETIME)):
            with self.subTest(value=value):
                self.assertIsNone(webcache.filetime_iso(value))

    def test_user_prefix_is_split_from_the_address(self) -> None:
        """MSIE cache naming (libyal msiecf documentation): ``Visited: user@url``, ``:from-to: user@url`` and
        ``Cookie:user@host``; an ``@`` inside a plain URL is user info, not a Windows account."""
        for raw, expected in (
            ("Visited: alice@https://a.example/x@y", ("alice", "https://a.example/x@y")),
            (":2023111320231120: alice@https://a.example/", ("alice", "https://a.example/")),
            ("Cookie:alice@a.example/", ("alice", "a.example/")),
            ("https://bob@a.example/", ("", "https://bob@a.example/")),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(webcache.split_user_url(raw), expected)

    def database(self, containers: list[dict], rows: dict) -> Path:
        path = self.root / "WebCacheV01.dat"
        path.write_bytes(cfx.webcache_database(containers, rows))
        return path

    def test_period_history_time_kinds_and_row_cap(self) -> None:
        """``MSHist01…`` containers are period history; the modification time of a weekly one is the last visit in local
        time and its access time is the creation of the period (libmsiecf, "MSIE Cache File (index.dat) format", table
        "Type of MSIECF file"). In the CFReDS 2015 "Data Leakage Case" PC image all rows of the weekly container
        MSHist012015031620150323 share one access time, a day after the last of these visits. A capped decode says it is incomplete and still counts every record."""
        rows = [
            {"EntryId": 1, "AccessCount": 2, "AccessedTime": FILETIME, "ModifiedTime": FILETIME + 10_000_000, "Url": ":2023111320231120: alice@https://A.example:8080/"},
            {"EntryId": 2, "ModifiedTime": FILETIME, "Url": ":2023111320231120: alice@https://b.example/"},
            {"EntryId": 3, "Url": ":2023111320231120: alice@https://c.example/"},
        ]
        path = self.database([{"ContainerId": 9, "Name": "MSHist012023111320231120"}, {"ContainerId": 10, "Name": "History"}], {9: rows})
        decoded = webcache.decode_webcache(path)
        self.assertEqual(
            [(kind, stamp, basis, fields["domain"], fields["row_kind"], row_id) for kind, stamp, basis, fields, _table, row_id in decoded.rows],
            [
                ("browser-history", LOCAL_NEXT_SECOND, "last-visited", "a.example", "webcache-history-period", 1),
                ("browser-history", LOCAL_INSTANT, "last-visited", "b.example", "webcache-history-period", 2),
                ("browser-history", None, "last-visited", "c.example", "webcache-history-period", 3),
            ],
        )
        first = decoded.rows[0][3]
        self.assertEqual((first["history_created_at"], first["accessed_at"], first["modified_at"]), (INSTANT, None, None))
        self.assertEqual((first["last_visited_at"], first["timestamp_timezone"]), (LOCAL_NEXT_SECOND, "local-unknown"))
        capped = webcache.decode_webcache(path, max_rows=2)
        self.assertEqual((len(capped.rows), capped.truncated, capped.containers[0]["row_count"]), (2, True, 3))

    def test_searches_in_internet_explorer_have_rows_of_their_own(self) -> None:
        """Internet Explorer stores no search terms, so the result pages in its history are the record. In the CFReDS 2015
        "Data Leakage Case" (answer 16) half of the searches, "anti-forensic tools" among them, were made there."""
        result_page = "http://www.bing.com/search?q=anti-forensic+tools&qs=n&form=QBLH&pq=anti-forensic+tools"
        rows = [
            {"EntryId": 1, "ModifiedTime": FILETIME, "Url": "Visited: alice@" + result_page},
            {"EntryId": 2, "ModifiedTime": FILETIME, "Url": "Visited: alice@https://www.google.com/webhp?hl=en&q=first#hl=en&q=how+to%20delete"},
            {"EntryId": 3, "ModifiedTime": FILETIME, "Url": "Visited: alice@https://www.google.com/url?q=http://a.example/&sa=U"},
            {"EntryId": 4, "ModifiedTime": FILETIME, "Url": "Visited: alice@https://shop.example/list?q=lamp"},
        ]
        daily = [{"EntryId": 9, "AccessedTime": FILETIME, "ModifiedTime": FILETIME, "Url": ":2023111420231115: alice@" + result_page}]
        path = self.database(
            [{"ContainerId": 9, "Name": "MSHist012023111420231115"}, {"ContainerId": 10, "Name": "History"}], {9: daily, 10: rows}
        )
        searches = [row.details for row in collect_webcachev01_artifacts(path.parent) if row.artifact_type == "browser-search"]
        self.assertEqual(
            [(row["term"], row["timestamp"], row["search_engine_host"], row["source_row_id"]) for row in searches],
            [("anti-forensic tools", INSTANT, "www.bing.com", 1), ("how to delete", INSTANT, "www.google.com", 2)],
        )

    def test_daily_history_has_the_visit_in_utc_and_in_local_time(self) -> None:
        """libmsiecf, "MSIE Cache File (index.dat) format": History (daily) holds the last visit in UTC and in the local
        time zone. CFReDS 2015 PC image (UTC-4), MSHist012015032320150324, ":Host: www.wired.com": AccessedTime 20:45:22,
        ModifiedTime 16:45:22."""
        row = {"AccessCount": 1, "AccessedTime": FILETIME, "ModifiedTime": FILETIME - 4 * 3600 * 10_000_000, "Url": ":x: a@:Host: w.example"}
        _type, stamp, kind, fields = webcache.map_container_row(Path("a"), "browser-history", "MSHist012023111420231115", row, secure_dirs="")
        self.assertEqual((stamp, kind, fields["last_visited_at"], fields["accessed_at"]), (INSTANT, "last-visited", INSTANT, INSTANT))
        self.assertEqual((fields["last_visited_local_at"], fields["modified_at"]), ("2023-11-14T18:13:20", None))
        self.assertNotIn("timestamp_timezone", fields)

    def test_history_imported_from_an_older_internet_explorer_keeps_the_time_of_the_visit(self) -> None:
        """NIST CFReDS "Data Leakage Case", answers 15 and 44: Internet Explorer 8 opened ".../ie-8-welcome" at 11:09:22 and
        msn.com at 11:09:23 (UTC-4) on 2015-03-22. WebCacheV01.dat of the image: "History" has AccessedTime = SyncTime =
        15:24:23.647 (import by Internet Explorer 11) and ModifiedTime 15:09:21.295; the daily container has
        AccessedTime 15:24:23.335 and the local ModifiedTime 11:09:21.185."""

        def filetime(text: str) -> int:
            since = dt.datetime.fromisoformat(text) - dt.datetime(1601, 1, 1)
            return (since.days * 86_400 + since.seconds) * 10_000_000 + since.microseconds * 10

        def visit(container: str, accessed: str, modified: str) -> tuple[str | None, str, dict[str, object]]:
            row = {"AccessedTime": filetime(accessed), "SyncTime": filetime(accessed), "ModifiedTime": filetime(modified), "Url": "Visited: a@http://w.example/"}
            _type, stamp, kind, fields = webcache.map_container_row(Path("a"), "browser-history", container, row, secure_dirs="")
            return stamp, kind, fields

        stamp, kind, fields = visit("History", "2015-03-22T15:24:23.647455", "2015-03-22T15:09:21.295000")
        self.assertEqual((stamp, kind, fields["last_visited_at"]), ("2015-03-22T15:09:21.295000+00:00", "last-visited", stamp))
        self.assertEqual(fields["accessed_at"], "2015-03-22T15:24:23.647455+00:00")
        daily = "MSHist012015032220150323"
        stamp, kind, fields = visit(daily, "2015-03-22T15:24:23.335455", "2015-03-22T11:09:21.185000")
        self.assertEqual((stamp, kind, fields["last_visited_at"]), ("2015-03-22T11:09:21.185000", "last-visited", stamp))
        self.assertEqual((fields["timestamp_timezone"], fields["accessed_at"]), ("local-unknown", None))
        # WHY: time zone evidence: Nepal is UTC+5:45, and the two times of one visit are some milliseconds apart.
        stamp, _kind, fields = visit(daily, "2015-03-22T03:12:31.020048", "2015-03-22T08:57:31.004000")
        self.assertEqual((stamp, fields["last_visited_local_at"]), ("2015-03-22T03:12:31.020048+00:00", "2015-03-22T08:57:31.004000"))

    def test_download_strings_and_session_cookie(self) -> None:
        blob = b"\x07" * 9 + cfx.utf16z("https://dl.example/setup.exe") + b"\x01\x02" + cfx.utf16z("\\\\server\\share\\setup.exe")
        path = self.database(
            [{"ContainerId": 1, "Name": "iedownload"}, {"ContainerId": 2, "Name": "Cookies"}],
            {
                1: [{"EntryId": 1, "FileSize": 5, "AccessedTime": FILETIME, "Url": "iedownload:{guid}", "ResponseHeaders": blob}],
                2: [{"EntryId": 2, "CreationTime": FILETIME, "Url": "Cookie:alice@a.example/p"}, {"EntryId": 3, "AccessedTime": FILETIME, "ExpiryTime": FILETIME, "Url": "Cookie:alice@b.example/"}],
            },
        )
        download, first, second = (row[3] | {"stamp": row[1], "kind": row[2]} for row in webcache.decode_webcache(path).rows)
        self.assertEqual((download["source_url"], download["target_path"], download["total_bytes"], download["stamp"]), ("https://dl.example/setup.exe", "\\\\server\\share\\setup.exe", 5, INSTANT))
        self.assertEqual((first["host"], first["path"], first["session_cookie"], first["kind"]), ("a.example", "/p", True, "created"))
        self.assertEqual((second["host"], second["session_cookie"], second["expires_at"], second["kind"]), ("b.example", False, INSTANT, "last-accessed"))

    def test_user_name_with_spaces(self) -> None:
        """libmsiecf, MSIE cache file format: ``Visited: <username>@<URI>``, ``:<date range>: <username>@<URI>`` and
        ``Cookie:<username>@<URI>``. Account names may hold spaces; ``/`` is not allowed in them (lmaccess.h, USER_INFO_1)."""
        for raw, expected in (
            ("Visited: John Doe@https://a.example/", ("John Doe", "https://a.example/")),
            (":2023111320231120: 홍 길동@:Host: a.example", ("홍 길동", ":Host: a.example")),
            ("Cookie:john doe@a.example/p", ("john doe", "a.example/p")),
            ("Visited: alice@mailto:bob@b.example", ("alice", "mailto:bob@b.example")),
            ("https://a.example/x y@z", ("", "https://a.example/x y@z")),
            ("mailto:big bob@b.example", ("", "mailto:big bob@b.example")),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(webcache.split_user_url(raw), expected)

    def test_download_strings_beyond_ascii(self) -> None:
        """Windows paths are UTF-16LE and end with a NUL. A name is kept whole or, when no terminator follows, up to
        the last ASCII character, so bytes of the next field never become part of a path. The last case takes
        minutes when a text without a terminator is read again from each of its parts."""
        source, target = "https://f.example/자료?q=1", "C:\\Users\\kim\\Downloads\\보고서 😀.pdf"
        for blob, expected in (
            (b"\x07" * 9 + cfx.utf16z(source) + b"\x01\x02" + cfx.utf16z(target), [source, target]),
            (b"\x05" + cfx.utf16z("C:\\보고서.pdf") + cfx.utf16z("\\\\서버\\가.pdf") + cfx.utf16z("C:\\a"), ["C:\\보고서.pdf", "\\\\서버\\가.pdf"]),
            (target.encode("utf-16-le"), [target]),
            ("C:\\a dir\\".encode("utf-16-le") + b"\x34\x12\x05\x00\x00\x00" + cfx.utf16z(source), ["C:\\a dir\\", source]),
            ("C:\\a dir\\".encode("utf-16-le") + b"\x00\xd8\x41\x00\x00\x00", ["C:\\a dir\\"]),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(webcache.utf16_strings(blob), expected)
        row = webcache.map_container_row(
            Path("a/b/c"), "browser-download", "iedownload", {"Url": "iedownload:x", "ResponseHeaders": cfx.utf16z(source) + cfx.utf16z(target)}, secure_dirs=""
        )
        self.assertEqual((row[3]["source_url"], row[3]["target_path"]), (source, target))
        blob = ("abcdef가" * 200_000).encode("utf-16-le") + b"\x05\x00"
        self.assertEqual(webcache.utf16_strings(blob, limit=10**9), ["abcdef"] * 200_000)

    def test_unreadable_and_unchecked_pages_are_told(self) -> None:
        """A page of the older format has no checksum, so nothing tells whether other data was written over it."""
        path = self.database([{"ContainerId": 1, "Name": "History"}], {1: [{"EntryId": 1, "Url": ":1: a@https://a.example/"}]})
        whole = path.read_bytes()
        path.write_bytes(sealed(whole))
        self.assertFalse(any("checksum" in text for text in webcache.decode_webcache(path).limitations))
        path.write_bytes(whole)
        self.assertTrue(any(text.startswith("3 pages have no checksum") for text in webcache.decode_webcache(path).limitations))
        for replaced in ((b"Containers", b"Kontainers"), (b"", b"")):
            path.write_bytes(sealed(whole).replace(*replaced, 1)[: -cfx.PAGE_SIZE])
            decoded = webcache.decode_webcache(path)
            self.assertTrue(any("wrong checksum: rows may be missing" in text for text in decoded.limitations), decoded.limitations)

    def test_a_database_no_page_was_written_to_is_no_error(self) -> None:
        path = self.database([], {})
        path.write_bytes(sealed(path.read_bytes()).replace(b"Containers", b"MSysXXXXXX", 1))
        path.write_bytes(sealed(path.read_bytes()))
        decoded = webcache.decode_webcache(path)
        self.assertEqual([], decoded.errors)
        self.assertTrue(any("wrote nothing here yet" in text for text in decoded.limitations), decoded.limitations)

    def test_unusable_databases_say_why(self) -> None:
        path = self.database([{"ContainerId": 1, "Name": "History"}], {1: []})
        image = path.read_bytes().replace(b"Containers", b"Kontainers", 1)
        path.write_bytes(image)
        self.assertEqual(webcache.decode_webcache(path).errors, ["containers-table-missing"])
        with patch.object(webcache, "MAX_WEBCACHE_BYTES", 10):
            self.assertTrue(webcache.decode_webcache(path).errors[0].startswith("file-over-cap:"))
        self.assertTrue(webcache.decode_webcache(self.root / "gone.dat").errors[0].startswith("unreadable:"))
        self.assertEqual(webcache.decode_webcache(self.root / "gone.dat").summary()["decode_status"], "not-decoded")


class WebStorageDamageTests(_Temp):
    def decode(self, name: str, data: bytes, kind: str = storage.LOCAL_STORAGE, cap: int = 100):
        (self.root / name).write_bytes(data)
        return storage.decode_web_storage_directory(self.root, kind, storage.WebStorageBudget(cap))

    def test_scan_recovers_both_key_encodings_but_never_a_value(self) -> None:
        """local_storage_impl.cc: ``_<origin>\\0`` then 0x00 + UTF-16LE or 0x01 + Latin-1. Without LevelDB framing
        the end of the value is unknown, so the row carries a key and says that the value was not recovered."""
        data = b"\x13\x37" * 40
        first = len(data)
        data += b"_https://a.example\x00\x00" + "draft".encode("utf-16-le") + b"\x05\x05"
        data += b"_https://b.example\x00\x01caf\xe9\x07"
        data += b"_https://c.example\x00\x02nokey" + b"_https://unterminated.example"
        result = self.decode("000005.ldb", data)
        self.assertEqual([(e["origin"], e["storage_key"], e["storage_key_encoding"]) for e in result.entries],
                         [("https://a.example", "draft", "utf-16le"), ("https://b.example", "café", "latin-1")])
        self.assertEqual({(e["recovery_method"], e["value_present"], e["value_sha256"]) for e in result.entries}, {("string-scan", False, "")})
        self.assertEqual(result.entries[0]["source_offset"], first)
        self.assertEqual(result.error_count, 1)

    def test_scan_obeys_the_run_cap(self) -> None:
        data = b"\x00" * 60 + b"".join(b"_https://a.example\x00\x01key%d\x00" % n for n in range(5))
        result = self.decode("000005.ldb", data, cap=2)
        self.assertEqual(len(result.entries), 2)
        self.assertIn("entry-cap-reached", result.notes)

    def test_namespace_written_after_its_map_and_damaged_index_rows(self) -> None:
        """session_storage_metadata.cc: ``namespace-<guid>-<origin>`` → map id (ASCII digits); values are UTF-16LE."""
        guid = b"01234567-89ab-cdef-0123-456789abcdef"
        batch = mfx.write_batch(1, [
            (b"map-7-k", "값".encode("utf-16-le")),
            (b"map-8-k", b"odd"),
            (b"namespace-" + guid + b"-https://a.example/", b"7"),
            (b"namespace-" + guid + b"-https://\xff.example/", b"8"),
            (b"namespace-" + guid + b"-https://b.example/", b"not a number"),
            (b"next-map-id", b"9"),
        ])
        result = self.decode("000003.log", mfx.leveldb_log([batch]), storage.SESSION_STORAGE)
        self.assertEqual(
            [(e["session_storage_map_id"], e["origin"], e["origin_source"], e["value_text"], e["value_encoding"]) for e in result.entries],
            [("7", "https://a.example/", "session-storage-namespace", "값", "utf-16le"), ("8", "", "unresolved-namespace", "", "invalid-utf-16le")],
        )

    def test_indexeddb_value_encodings(self) -> None:
        """A V8 value starts with 0xFF (value-serializer.cc version tag); other values are kept only as text or
        as a hash of the bytes, never as decoded garbage."""
        directory = self.root / "https_mail.example.test_8443.indexeddb.leveldb"
        directory.mkdir()
        batch = mfx.write_batch(5, [(b"\x00\x01", mfx.v8_serialize({"subject": "제목"})), (b"\x00\x02", "평문".encode()), (b"\x00\x03", b"\x80\x81\x82")])
        (directory / "000003.log").write_bytes(mfx.leveldb_log([batch]))
        result = storage.decode_web_storage_directory(directory, storage.INDEXEDDB, storage.WebStorageBudget(10))
        self.assertEqual({e["origin"] for e in result.entries}, {"https://mail.example.test:8443"})
        self.assertEqual([(e["value_text"], e["value_encoding"], e["leveldb_sequence"]) for e in result.entries],
                         [("subject 제목", "v8-string-scan", 5), ("평문", "utf-8", 6), ("", "binary", 7)])
        self.assertEqual(result.entries[2]["value_sha256"], hashlib.sha256(b"\x80\x81\x82").hexdigest())

    def test_skipped_files_are_reported(self) -> None:
        with patch.object(storage, "MAX_WEB_STORAGE_FILE_BYTES", 4):
            result = self.decode("000003.log", b"12345")
        self.assertEqual((result.entries, result.files_read, result.error_count), ([], 0, 1))
        self.assertIn("file-byte-cap-reached", result.notes)


if __name__ == "__main__":
    unittest.main()
