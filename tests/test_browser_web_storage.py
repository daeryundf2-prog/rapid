"""Browser web storage (Local Storage / Session Storage / IndexedDB) key-value candidates.

Synthetic LevelDB fixtures only (``tests/messenger_fixtures.py`` writes the
tables / logs). Covers origin attribution from the three documented places, the
key/value candidates, corrupt input producing no rows, the caps and their
``*_truncated`` flags, and that secret-looking values never reach a row.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.browser import (
    BrowserRowContext,
    WindowsBrowserArtifactsProvider,
    collect_chromium_web_storage_rows,
    web_storage_value_fields,
)
from rapidtriage.artifacts.windows.browser_cache import EntryBudget
from rapidtriage.artifacts.windows.browser_webstorage import (
    INDEXEDDB,
    LOCAL_STORAGE,
    MAX_WEB_STORAGE_ENTRIES,
    MAX_WEB_STORAGE_V8_STRINGS,
    MAX_WEB_STORAGE_VALUE_CHARS,
    SESSION_STORAGE,
    decode_web_storage_directory,
    origin_from_identifier,
    origin_from_indexeddb_directory,
    parse_local_storage_key,
    web_storage_directories,
)
from rapidtriage.core.link_safe_walk import RootLinkGuard
from rapidtriage.core.triage_rules.catalog import load_catalog
from tests import messenger_fixtures as fx

CHROME = ("AppData", "Local", "Google", "Chrome", "User Data", "Default")
NAMESPACE = "01234567-89ab-cdef-0123-456789abcdef"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX2hlcmU"


def ls_key(origin: str, key: str) -> bytes:
    """``_<origin>\\x00`` + the key as a Latin-1 string (format marker ``0x01``)."""

    return b"_" + origin.encode("ascii") + b"\x00\x01" + key.encode("latin-1")


def ls_value(text: str) -> bytes:
    return b"\x01" + text.encode("latin-1")


def ls_value_utf16(text: str) -> bytes:
    return b"\x00" + text.encode("utf-16-le")


def table(records: list[tuple[bytes, int, bytes | None]]) -> bytes:
    return fx.leveldb_table(sorted(records, key=lambda item: item[0]))


def local_storage_store(profile: Path, records: list[tuple[bytes, int, bytes | None]]) -> Path:
    directory = profile / "Local Storage" / "leveldb"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "000003.ldb").write_bytes(table(records))
    return directory


def indexeddb_store(profile: Path, name: str, records: list[tuple[bytes, int, bytes | None]]) -> Path:
    directory = profile / "IndexedDB" / name
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "000005.ldb").write_bytes(table(records))
    return directory


def session_storage_store(profile: Path, records: list[tuple[bytes, int, bytes | None]]) -> Path:
    directory = profile / "Session Storage"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "000003.ldb").write_bytes(table(records))
    return directory


def decode(directory: Path, store_kind: str, cap: int = 1000):
    return decode_web_storage_directory(directory, store_kind, EntryBudget(cap))


def entries_by_key(result) -> dict[str, dict[str, object]]:
    return {str(entry["storage_key"]): entry for entry in result.entries}


class OriginParsingTests(unittest.TestCase):
    def test_indexeddb_directory_name_is_a_serialized_origin(self) -> None:
        self.assertEqual(
            origin_from_indexeddb_directory("https_mail.google.com_0.indexeddb.leveldb"),
            "https://mail.google.com",
        )
        self.assertEqual(
            origin_from_indexeddb_directory("http_localhost_8080.indexeddb.leveldb"),
            "http://localhost:8080",
        )
        self.assertEqual(origin_from_indexeddb_directory("file__0.indexeddb.leveldb"), "file://")
        self.assertEqual(
            origin_from_indexeddb_directory("chrome-extension_abcdefghijklmnop_0.indexeddb.leveldb"),
            "chrome-extension://abcdefghijklmnop",
        )

    def test_unparsable_directory_names_yield_no_origin(self) -> None:
        for name in ("Default.indexeddb.leveldb", "https_mail.google.com_0", "_0.indexeddb.leveldb", ""):
            self.assertEqual(origin_from_indexeddb_directory(name), "", name)
        self.assertEqual(origin_from_identifier("not an identifier"), "")

    def test_local_storage_key_carries_the_origin(self) -> None:
        parsed = parse_local_storage_key(ls_key("https://mail.google.com", "user_id"))
        self.assertIsNotNone(parsed)
        assert parsed is not None
        origin, key_bytes = parsed
        self.assertEqual(origin, "https://mail.google.com")
        self.assertEqual(key_bytes, b"\x01user_id")

    def test_keys_without_the_documented_shape_are_rejected(self) -> None:
        for key in (b"VERSION", b"META:https://a.example", b"_https://a.example", b"_no-scheme\x00k", b""):
            self.assertIsNone(parse_local_storage_key(key), key)


class LocalStorageDecodeTests(unittest.TestCase):
    def test_entries_carry_origin_key_value_and_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            directory = local_storage_store(
                profile,
                [
                    (b"VERSION", 1, b"1"),
                    (b"META:https://mail.google.com", 2, b"\x08\x01"),
                    (ls_key("https://mail.google.com", "user_id"), 3, ls_value("1029384756")),
                    (ls_key("https://chat.example.com", "draft"), 4, ls_value_utf16("회의 초안입니다")),
                ],
            )
            result = decode(directory, LOCAL_STORAGE)
        entries = entries_by_key(result)
        # VERSION / META: rows are schema bookkeeping, not web-app key-value pairs.
        self.assertEqual(sorted(entries), ["draft", "user_id"])
        self.assertEqual(entries["user_id"]["origin"], "https://mail.google.com")
        self.assertEqual(entries["user_id"]["origin_source"], "leveldb-key-prefix")
        self.assertEqual(entries["user_id"]["value_text"], "1029384756")
        self.assertEqual(entries["user_id"]["value_encoding"], "latin-1")
        self.assertEqual(entries["user_id"]["recovery_method"], "leveldb-record")
        self.assertEqual(entries["draft"]["origin"], "https://chat.example.com")
        self.assertEqual(entries["draft"]["value_text"], "회의 초안입니다")
        self.assertEqual(entries["draft"]["value_encoding"], "utf-16le")
        self.assertIsInstance(entries["draft"]["source_offset"], int)
        self.assertIsInstance(entries["draft"]["entry_offset"], int)
        self.assertEqual(entries["draft"]["source_format"], "leveldb-table")

    def test_origin_summaries_count_entries_and_sample_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = local_storage_store(
                Path(tmp),
                [
                    (ls_key("https://a.example", "one"), 1, ls_value("x")),
                    (ls_key("https://a.example", "two"), 2, ls_value("yy")),
                    (ls_key("https://b.example", "three"), 3, ls_value("zzz")),
                ],
            )
            result = decode(directory, LOCAL_STORAGE)
        summaries = {str(row["origin"]): row for row in result.origins}
        self.assertEqual(sorted(summaries), ["https://a.example", "https://b.example"])
        self.assertEqual(summaries["https://a.example"]["entry_count"], 2)
        self.assertEqual(sorted(summaries["https://a.example"]["key_samples"]), ["one", "two"])
        self.assertEqual(summaries["https://b.example"]["value_bytes_total"], 4)

    def test_log_records_and_tombstones(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "leveldb"
            directory.mkdir(parents=True)
            batch = fx.write_batch(
                10,
                [
                    (ls_key("https://log.example", "kept"), ls_value("still here")),
                    (ls_key("https://log.example", "removed"), None),
                ],
            )
            (directory / "000006.log").write_bytes(fx.leveldb_log([batch]))
            result = decode(directory, LOCAL_STORAGE)
        entries = entries_by_key(result)
        self.assertEqual(entries["kept"]["deleted"], False)
        self.assertEqual(entries["kept"]["source_format"], "leveldb-log")
        self.assertEqual(entries["removed"]["deleted"], True)
        self.assertEqual(entries["removed"]["value_present"], False)
        self.assertEqual(result.origins[0]["deleted_count"], 1)


class IndexedDbDecodeTests(unittest.TestCase):
    def test_origin_comes_from_the_directory_and_bodies_from_v8_strings(self) -> None:
        body = fx.v8_serialize({"body": "비밀 회의는 3시입니다", "from": "a@b.example"})
        with tempfile.TemporaryDirectory() as tmp:
            directory = indexeddb_store(
                Path(tmp), "https_mail.google.com_0.indexeddb.leveldb", [(b"\x00\x01\x02mail", 9, body)]
            )
            result = decode(directory, INDEXEDDB)
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertEqual(entry["origin"], "https://mail.google.com")
        self.assertEqual(entry["origin_source"], "directory-name")
        # The binary IndexedDB key is not decoded: it is kept as hex.
        self.assertEqual(entry["storage_key"], "")
        self.assertEqual(entry["storage_key_hex"], b"\x00\x01\x02mail".hex())
        self.assertEqual(entry["value_encoding"], "v8-string-scan")
        self.assertIn("비밀 회의는 3시입니다", str(entry["value_text"]))

    def test_header_bytes_of_a_value_are_not_read_as_string_tags(self) -> None:
        """leveldb_coding_scheme.md: a record value is a VarInt version and the serialized value; 0x22, 0x53 and 0x63 are
        also V8 string tags. trailer_reader.cc: 0xFE, a 64-bit offset and a 32-bit size may follow the Blink version."""
        text = "Jim Cloudy," * 300
        body = fx.v8_serialize({"data": text})
        trailer = b"\xfe" + (0x22).to_bytes(8, "big") + (0x53).to_bytes(4, "big")
        for head in (b"\x22\xff\x12", b"\x53\xff\x12", b"\x63\xff\x12", b"\xa2\x22\xff\x12", b"\x01\xff\x15" + trailer):
            with self.subTest(head=head.hex()), tempfile.TemporaryDirectory() as tmp:
                directory = indexeddb_store(Path(tmp), "https_drive.google.com_0.indexeddb.leveldb", [(b"\x00\x01", 1, head + body)])
                entry, = decode(directory, INDEXEDDB).entries
                self.assertEqual((entry["value_text"], entry["value_encoding"]), (f"data {text}", "v8-string-scan"))

    def test_strings_beyond_the_scan_limit_are_reported_as_truncated(self) -> None:
        """The module promises a flag for every cap; Google Docs keeps font lists of several hundred strings in one value."""
        for count, cut in ((MAX_WEB_STORAGE_V8_STRINGS // 2, False), (MAX_WEB_STORAGE_V8_STRINGS // 2 + 1, True)):
            body = fx.v8_serialize({f"k{index}": f"v{index}" for index in range(count)})
            with self.subTest(count=count), tempfile.TemporaryDirectory() as tmp:
                directory = indexeddb_store(Path(tmp), "https_docs.google.com_0.indexeddb.leveldb", [(b"\x00\x01", 1, body)])
                entry, = decode(directory, INDEXEDDB).entries
                self.assertEqual(entry["value_text_truncated"], cut)
                self.assertEqual(len(str(entry["value_text"]).split()), min(2 * count, MAX_WEB_STORAGE_V8_STRINGS))

    def test_unparsable_store_directory_keeps_the_rows_as_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = indexeddb_store(Path(tmp), "Strange.indexeddb.leveldb", [(b"k", 1, b"\x01value")])
            result = decode(directory, INDEXEDDB)
        self.assertEqual(result.entries[0]["origin"], "")
        self.assertEqual(result.entries[0]["origin_source"], "unparsed")
        self.assertIn("indexeddb-directory-origin-unparsed", result.notes)

    def test_profile_discovery_lists_every_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            local_storage_store(profile, [(ls_key("https://a.example", "k"), 1, ls_value("v"))])
            session_storage_store(profile, [(b"namespace-", 1, b"")])
            indexeddb_store(profile, "https_a.example_0.indexeddb.leveldb", [(b"k", 1, b"v")])
            (profile / "IndexedDB" / "not-a-store").mkdir()
            found = web_storage_directories(profile)
        self.assertEqual([kind for kind, _ in found], [LOCAL_STORAGE, SESSION_STORAGE, INDEXEDDB])


class SessionStorageDecodeTests(unittest.TestCase):
    def test_malformed_value_does_not_corrupt_a_valid_utf8_key(self) -> None:
        key = "\x01색"
        with tempfile.TemporaryDirectory() as tmp:
            store = session_storage_store(Path(tmp), [(b"map-7-" + key.encode(), 1, b"\x01ab")])
            entry, = decode(store, SESSION_STORAGE).entries
        self.assertEqual(entry["storage_key"], key)
        self.assertEqual(entry["storage_key_encoding"], "utf-8")
        self.assertEqual(entry["value_encoding"], "invalid-utf-16le")

    def test_invalid_utf8_key_reports_truncated_hex(self) -> None:
        key = b"\xff" * 80
        with tempfile.TemporaryDirectory() as tmp:
            store = session_storage_store(Path(tmp), [(b"map-7-" + key, 1, b"")])
            entry, = decode(store, SESSION_STORAGE).entries
        self.assertEqual(entry["storage_key_encoding"], "invalid-utf-8")
        self.assertEqual(entry["storage_key_hex"], key[:64].hex())
        self.assertTrue(entry["storage_key_truncated"])

    def test_marked_ascii_candidate_preserves_source_and_value_masking(self) -> None:
        raw = b"\x01" + b"a" * 70
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            session_storage_store(profile, [(b"map-7-\x01draft", 1, raw), (b"map-7-\x01password", 2, raw)])
            context = BrowserRowContext(provider="p", user="demo", browser="chrome", profile="Default")
            entries = {
                row.details["storage_key"]: row.details
                for row in collect_chromium_web_storage_rows(context, profile, EntryBudget(5))
                if row.artifact_type == "browser-web-storage-entry"
            }
        candidate = entries["draft"]
        self.assertEqual(candidate["storage_key_utf8"], "\x01draft")
        self.assertEqual(candidate["storage_key_hex"], b"\x01draft".hex())
        self.assertEqual(candidate["source_value_hex"], raw[:64].hex())
        self.assertTrue(candidate["source_value_hex_truncated"])
        self.assertTrue(entries["password"]["value_masked"])
        self.assertNotIn("source_value_hex", entries["password"])

    def test_namespace_index_resolves_the_origin_of_map_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = session_storage_store(
                Path(tmp),
                [
                    (f"namespace-{NAMESPACE}-https://news.example.org".encode(), 1, b"7"),
                    (b"map-7-\x01draft", 2, ls_value("tab draft text")),
                    (b"next-map-id", 3, b"8"),
                ],
            )
            result = decode(directory, SESSION_STORAGE)
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertEqual(entry["origin"], "https://news.example.org")
        self.assertEqual(entry["origin_source"], "session-storage-namespace")
        self.assertEqual(entry["session_storage_map_id"], "7")
        self.assertEqual(entry["storage_key"], "draft")
        self.assertEqual(entry["value_text"], "tab draft text")

    def test_namespace_guid_with_underscores_and_reference_counts(self) -> None:
        """Chromium session_storage_metadata.cc: "Example area key: namespace-dabc53e1_8291_4de5_824f_dab8aa69c846-origin2";
        session_storage_database.cc (56.0.2915.0): "map-1- | 2 (refcount, start of map-1-* keys)"."""
        with tempfile.TemporaryDirectory() as tmp:
            directory = session_storage_store(
                Path(tmp),
                [
                    (b"namespace-dabc53e1_8291_4de5_824f_dab8aa69c846-", 1, b""),
                    (b"namespace-dabc53e1_8291_4de5_824f_dab8aa69c846-https://weather.example/", 2, b"104"),
                    (b"map-104-", 3, b"12"),
                    (b"map-104-trc_cache", 4, "값".encode("utf-16-le")),
                    (b"map-105-", 5, "빈 키".encode("utf-16-le")),
                ],
            )
            result = decode(directory, SESSION_STORAGE)
        self.assertEqual(
            [(e["session_storage_map_id"], e["origin"], e["storage_key"], e["value_text"]) for e in result.entries],
            [("104", "https://weather.example/", "trc_cache", "값"), ("105", "", "", "빈 키")],
        )

    def test_map_rows_without_a_namespace_stay_unresolved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = session_storage_store(Path(tmp), [(b"map-9-\x01orphan", 1, ls_value("text"))])
            result = decode(directory, SESSION_STORAGE)
        self.assertEqual(result.entries[0]["origin"], "")
        self.assertEqual(result.entries[0]["origin_source"], "unresolved-namespace")


class CorruptInputTests(unittest.TestCase):
    def test_random_bytes_produce_errors_and_no_entry_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for kind in (LOCAL_STORAGE, SESSION_STORAGE, INDEXEDDB):
                directory = Path(tmp) / kind
                directory.mkdir()
                (directory / "000004.ldb").write_bytes(fx.pseudo_random(9000, seed=3))
                (directory / "000005.log").write_bytes(fx.pseudo_random(60_000, seed=5))
                result = decode(directory, kind)
                self.assertEqual(result.entries, [], kind)
                self.assertEqual(result.origins, [], kind)
                self.assertGreater(result.error_count, 0, kind)
                self.assertTrue(result.error_samples)

    def test_truncated_table_falls_back_to_a_marked_string_scan(self) -> None:
        records = [
            (ls_key("https://scan.example", "session_id"), 1, ls_value("abc123")),
            (ls_key("https://scan.example", "zz_last"), 2, ls_value("tail")),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "leveldb"
            directory.mkdir()
            data = table(records)
            (directory / "000006.ldb").write_bytes(data[: len(data) // 2])
            result = decode(directory, LOCAL_STORAGE)
        self.assertTrue(result.entries)
        for entry in result.entries:
            self.assertEqual(entry["recovery_method"], "string-scan")
            self.assertEqual(entry["origin"], "https://scan.example")
            self.assertEqual(entry["origin_source"], "string-scan-key-prefix")
            # Without the framing the value bytes cannot be delimited: the row says so.
            self.assertEqual(entry["value_present"], False)
            self.assertEqual(entry["value_status"], "not-recovered-string-scan")
        self.assertIn("string-scan-fallback-used", result.notes)
        self.assertEqual(result.origins[0]["string_scan_entry_count"], len(result.entries))

    def test_string_scan_does_not_fire_on_corrupt_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "leveldb"
            directory.mkdir()
            (directory / "000006.ldb").write_bytes(fx.pseudo_random(20_000, seed=11))
            result = decode(directory, LOCAL_STORAGE)
        self.assertEqual(result.entries, [])
        self.assertNotIn("string-scan-fallback-used", result.notes)

    def test_checksum_mismatched_log_records_are_skipped(self) -> None:
        batch = fx.write_batch(1, [(ls_key("https://crc.example", "k"), ls_value("v"))])
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "leveldb"
            directory.mkdir()
            damaged = bytearray(fx.leveldb_log([batch]))
            damaged[0] ^= 0xFF  # break the fragment CRC32C
            (directory / "000007.log").write_bytes(bytes(damaged))
            result = decode(directory, LOCAL_STORAGE)
        self.assertEqual(result.entries, [])
        self.assertIn("checksum-mismatch-records-skipped", result.notes)


class CapTests(unittest.TestCase):
    def test_entry_cap_sets_the_note_and_the_row_flag(self) -> None:
        records = [(ls_key("https://cap.example", f"key{index:04d}"), index + 1, ls_value("x" * 10)) for index in range(50)]
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            local_storage_store(profile, records)
            budget = EntryBudget(10)
            context = BrowserRowContext(provider="p", user="analyst", browser="chrome", profile="Default")
            rows = [record.to_dict() for record in collect_chromium_web_storage_rows(context, profile, budget)]
        self.assertTrue(budget.capped)
        entries = [row for row in rows if row["artifact_type"] == "browser-web-storage-entry"]
        origins = [row for row in rows if row["artifact_type"] == "browser-web-storage-origin"]
        errors = [row for row in rows if row["artifact_type"] == "browser-parse-error"]
        self.assertEqual(len(entries), 10)
        self.assertTrue(origins[0]["details"]["entries_truncated"])
        self.assertIn("entry-cap-reached", origins[0]["details"]["notes"])
        self.assertEqual(errors[0]["details"]["reason"], "web-storage-entry-cap-reached")
        self.assertEqual(errors[0]["details"]["entry_cap"], 10)

    def test_origin_key_samples_are_capped(self) -> None:
        records = [(ls_key("https://keys.example", f"key{index:04d}"), index + 1, ls_value("v")) for index in range(40)]
        with tempfile.TemporaryDirectory() as tmp:
            directory = local_storage_store(Path(tmp), records)
            result = decode(directory, LOCAL_STORAGE)
        self.assertEqual(result.origins[0]["entry_count"], 40)
        self.assertEqual(len(result.origins[0]["key_samples"]), 20)
        self.assertTrue(result.origins[0]["key_samples_truncated"])

    def test_long_values_are_truncated_with_the_full_length_and_hash_kept(self) -> None:
        body = "본문" * MAX_WEB_STORAGE_VALUE_CHARS
        with tempfile.TemporaryDirectory() as tmp:
            directory = local_storage_store(Path(tmp), [(ls_key("https://long.example", "body"), 1, ls_value_utf16(body))])
            result = decode(directory, LOCAL_STORAGE)
        entry = result.entries[0]
        self.assertEqual(len(str(entry["value_text"])), MAX_WEB_STORAGE_VALUE_CHARS)
        self.assertTrue(entry["value_text_truncated"])
        self.assertEqual(entry["value_length"], len(body))
        fields = web_storage_value_fields(entry)
        self.assertTrue(fields["value_truncated"])
        self.assertEqual(fields["value_length"], len(body))
        self.assertEqual(fields["value_sha256"], entry["value_sha256"])
        self.assertEqual(len(str(fields["value_preview"])), MAX_WEB_STORAGE_VALUE_CHARS)

    def test_store_file_cap_is_reported_on_the_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            directory = profile / "Local Storage" / "leveldb"
            directory.mkdir(parents=True)
            payload = table([(ls_key("https://files.example", "k"), 1, ls_value("v"))])
            for index in range(405):
                (directory / f"{index:06d}.ldb").write_bytes(payload)
            context = BrowserRowContext(provider="p", user="analyst", browser="chrome", profile="Default")
            rows = [record.to_dict() for record in collect_chromium_web_storage_rows(context, profile, EntryBudget(MAX_WEB_STORAGE_ENTRIES))]
        origins = [row for row in rows if row["artifact_type"] == "browser-web-storage-origin"]
        errors = [row for row in rows if row["artifact_type"] == "browser-parse-error"]
        self.assertTrue(origins[0]["details"]["files_truncated"])
        self.assertEqual(origins[0]["details"]["files_read"], 400)
        self.assertIn("store-file-cap-reached", origins[0]["details"]["notes"])
        self.assertEqual(errors[0]["details"]["reason"], "web-storage-files-truncated")


class SecretHandlingTests(unittest.TestCase):
    def test_secret_key_names_mask_the_whole_value(self) -> None:
        entry = {"storage_key": "access_token", "value_text": JWT, "value_length": len(JWT), "value_sha256": "a" * 64}
        fields = web_storage_value_fields(entry)
        self.assertTrue(fields["value_masked"])
        self.assertEqual(fields["mask_reason"], "secret-field-name")
        self.assertNotIn(JWT, str(fields["value_preview"]))
        self.assertEqual(fields["value_length"], len(JWT))
        self.assertEqual(fields["value_sha256"], "a" * 64)

    def test_tokens_inside_a_kept_value_are_redacted(self) -> None:
        text = f'{{"user":"bob","jwt":"{JWT}"}}'
        fields = web_storage_value_fields(
            {"storage_key": "session_state", "value_text": text, "value_length": len(text), "value_sha256": ""}
        )
        self.assertFalse(fields["value_masked"])
        self.assertTrue(fields["value_redacted"])
        self.assertEqual(fields["mask_reason"], "secret-pattern-redacted")
        self.assertNotIn(JWT, str(fields["value_preview"]))
        self.assertIn("bob", str(fields["value_preview"]))

    def test_personal_looking_values_are_masked(self) -> None:
        fields = web_storage_value_fields(
            {"storage_key": "last_contact", "value_text": "010-1234-5678", "value_length": 13, "value_sha256": ""}
        )
        self.assertTrue(fields["value_masked"])
        self.assertNotIn("010-1234-5678", str(fields["value_preview"]))

    def test_ordinary_bodies_are_kept_whole(self) -> None:
        text = "오늘 회의록: 결론은 내일 발표"
        fields = web_storage_value_fields(
            {"storage_key": "draft", "value_text": text, "value_length": len(text), "value_sha256": ""}
        )
        self.assertFalse(fields["value_masked"])
        self.assertFalse(fields["value_redacted"])
        self.assertEqual(fields["value_preview"], text)

    def test_secret_values_never_reach_a_collected_row(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp)
            local_storage_store(
                profile,
                [
                    (ls_key("https://mail.google.com", "access_token"), 1, ls_value(JWT)),
                    (ls_key("https://mail.google.com", "note"), 2, ls_value(f"bearer {JWT}")),
                ],
            )
            context = BrowserRowContext(provider="p", user="analyst", browser="chrome", profile="Default")
            rows = [record.to_dict() for record in collect_chromium_web_storage_rows(context, profile, EntryBudget(MAX_WEB_STORAGE_ENTRIES))]
        entries = [row for row in rows if row["artifact_type"] == "browser-web-storage-entry"]
        self.assertEqual(len(entries), 2)
        for row in entries:
            self.assertNotIn(JWT, repr(row))


class ProviderIntegrationTests(unittest.TestCase):
    def build(self, root: Path) -> Path:
        profile = root.joinpath("Users", "analyst", *CHROME)
        local_storage_store(
            profile,
            [
                (ls_key("https://mail.google.com", "user_id"), 1, ls_value("1029384756")),
                (ls_key("https://mail.google.com", "access_token"), 2, ls_value(JWT)),
            ],
        )
        indexeddb_store(
            profile,
            "https_mail.google.com_0.indexeddb.leveldb",
            [(b"\x00\x01\x02mail", 9, fx.v8_serialize({"body": "회의는 3시입니다"}))],
        )
        session_storage_store(
            profile,
            [
                (f"namespace-{NAMESPACE}-https://news.example.org".encode(), 1, b"7"),
                (b"map-7-\x01draft", 2, ls_value("tab draft")),
            ],
        )
        return profile

    def test_provider_emits_entry_and_origin_rows_with_profile_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.build(root)
            rows = [record.to_dict() for record in WindowsBrowserArtifactsProvider().collect(root)]
        entries = [row for row in rows if row["artifact_type"] == "browser-web-storage-entry"]
        origins = [row for row in rows if row["artifact_type"] == "browser-web-storage-origin"]
        self.assertEqual({row["details"]["store_kind"] for row in entries}, {LOCAL_STORAGE, SESSION_STORAGE, INDEXEDDB})
        self.assertEqual(
            {str(row["details"]["origin"]) for row in origins},
            {"https://mail.google.com", "https://news.example.org"},
        )
        for row in entries + origins:
            details = row["details"]
            self.assertEqual(details["browser"], "chrome")
            self.assertEqual(details["profile"], "Default")
            self.assertEqual(details["user"], "analyst")
            self.assertEqual(details["parser"], "chromium-web-storage")
            self.assertEqual(details["timestamp_kind"], "source-file-modified")
            self.assertTrue(details["timestamp"])
        hosts = {str(row["details"]["host"]) for row in origins}
        self.assertEqual(hosts, {"mail.google.com", "news.example.org"})

    def test_session_storage_decodes_utf8_keys_and_raw_utf16_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = session_storage_store(
                Path(tmp),
                [
                    (b"map-7-" + key.encode(), index, value.encode("utf-16le"))
                    for index, (key, value) in enumerate([("색", "초안"), ("\x01색", "ā")], start=1)
                ],
            )
            entries = entries_by_key(decode(directory, SESSION_STORAGE))
        self.assertEqual(set(entries), {"색", "\x01색"})
        self.assertEqual(entries["색"]["value_text"], "초안")
        self.assertEqual(entries["\x01색"]["value_text"], "ā")
        self.assertEqual(entries["색"]["storage_key_encoding"], "utf-8")
        self.assertEqual(entries["색"]["value_encoding"], "utf-16le")

    def test_web_storage_entry_timestamp_belongs_to_its_source_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = local_storage_store(
                root.joinpath("Users", "demo", *CHROME), [(ls_key("https://test.example", "note"), 1, ls_value("abc"))]
            )
            (store / "CURRENT").touch()
            os.utime(store / "CURRENT", (1577836800,) * 2)
            os.utime(store / "000003.ldb", (946684800,) * 2)
            rows = {r.artifact_type: r.details for r in WindowsBrowserArtifactsProvider().collect(root)}
        entry = rows["browser-web-storage-entry"]
        self.assertEqual(entry["source_file_name"], "000003.ldb")
        self.assertTrue(entry["source_file_modified_at"].startswith("2000-01-01"))
        self.assertEqual(entry["timestamp"], entry["source_file_modified_at"])
        self.assertTrue(rows["browser-web-storage-origin"]["timestamp"].startswith("2020-01-01"))

    def test_web_storage_respects_collection_root_guard_on_directories_and_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root.joinpath("Users", "demo", *CHROME)
            local = local_storage_store(profile, [(ls_key("https://test.example", "keep"), 1, ls_value("abc"))])
            refused_file = local / "000004.ldb"
            refused_file.write_bytes(table([(ls_key("https://test.example", "omit"), 2, ls_value("abc"))]))
            refused_dir = session_storage_store(profile, [(b"map-7-skip", 1, "text".encode("utf-16le"))])
            consulted = set()

            def allows(guard, path):
                if Path(guard._root) == root:
                    consulted.add(Path(path))
                    return Path(path) not in {refused_dir, refused_file}
                return True

            with patch.object(RootLinkGuard, "allows", new=allows):
                rows = list(WindowsBrowserArtifactsProvider().collect(root))
        self.assertTrue({local, refused_dir, refused_file}.issubset(consulted))
        keys = [r.details["storage_key"] for r in rows if r.artifact_type == "browser-web-storage-entry"]
        self.assertEqual(keys, ["keep"])

    def test_profiles_without_web_storage_emit_no_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.joinpath("Users", "analyst", *CHROME).mkdir(parents=True)
            rows = [record.to_dict() for record in WindowsBrowserArtifactsProvider().collect(root)]
        self.assertEqual([row for row in rows if "web-storage" in str(row["artifact_type"])], [])


class CatalogTests(unittest.TestCase):
    def test_both_row_types_have_a_catalogue_family(self) -> None:
        catalog = load_catalog()
        self.assertEqual(catalog.family_for("browser-web-storage-entry"), "browser-web-storage-entry")
        self.assertEqual(catalog.family_for("browser-web-storage-origin"), "browser-web-storage-origin")
        family = next(item for item in catalog.families if item["id"] == "browser-web-storage-entry")
        keys = {column["key"] for column in family["core_columns"]} | {
            column["key"] for column in family.get("aux_columns") or ()
        }
        for expected in ("origin", "storage_key", "value_preview", "value_length", "source_file", "source_offset"):
            self.assertIn(expected, keys)


if __name__ == "__main__":
    unittest.main()
