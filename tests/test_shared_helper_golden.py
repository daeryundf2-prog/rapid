"""Golden outputs for helpers that several modules used to define as byte-identical copies.

Every former copy location is still checked: after the copies were merged into one
definition each module re-exports it, and these values must not move.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib
import importlib.util
import json
import re
import tempfile
import unittest
from collections import Counter
from pathlib import Path, PurePosixPath

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None

UNICODE_TEXT = "증거 é \u00e9\u0301 \U0001f600 \ud800 end"
BINARY = bytes(range(256)) + "증거".encode("utf-16le") + b"\x00\x00ASCIIrun\x01ab\x7fLONGER-ASCII"


def helpers(name: str, modules: list[str]) -> list[tuple[str, object]]:
    return [(module, getattr(importlib.import_module(module), name)) for module in modules]


class ArtifactHelperGoldenTests(unittest.TestCase):
    def test_file_hashes(self) -> None:
        modules = [
            "rapidtriage.artifacts.macos",
            "rapidtriage.artifacts.windows.execution",
            "rapidtriage.artifacts.windows.registry",
            "rapidtriage.artifacts.windows.search_index",
            "rapidtriage.artifacts.windows.recent_files",
            "rapidtriage.artifacts.windows.eventlog",
            "rapidtriage.artifacts.windows.os_account",
        ]
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY * 5000)
            for module, file_hashes in helpers("file_hashes", modules):
                with self.subTest(module):
                    self.assertEqual(
                        file_hashes(path),
                        {"sha256": "1c17f7246007c61b85a0ec2c74974c8bebf6eacac58da1f88e7307e6e8048c47"},
                    )
                    self.assertEqual(file_hashes(Path(tmp_dir) / "missing"), {})

    def test_read_prefix(self) -> None:
        modules = [
            "rapidtriage.artifacts.generic",
            "rapidtriage.artifacts.email",
            "rapidtriage.artifacts.windows.system",
            "rapidtriage.artifacts.windows.thumbcache",
            "rapidtriage.artifacts.windows.eventlog",
            "rapidtriage.artifacts.windows.ese",
            "rapidtriage.artifacts.windows.system_extras",
            "rapidtriage.artifacts.windows.superfetch",
        ]
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY)
            for module, read_prefix in helpers("read_prefix", modules):
                with self.subTest(module):
                    self.assertEqual(read_prefix(path, 4), b"\x00\x01\x02\x03")
                    self.assertEqual(read_prefix(path, 10_000), BINARY)
                    self.assertEqual(read_prefix(path, 0), b"")
                    self.assertEqual(read_prefix(Path(tmp_dir) / "missing", 4), b"")

    def test_sha256_text_replaces_lone_surrogates(self) -> None:
        modules = [
            "rapidtriage.artifacts.generic",
            "rapidtriage.artifacts.email",
            "rapidtriage.artifacts.mobile.helpers",
            "rapidtriage.artifacts.windows.registry",
            "rapidtriage.artifacts.windows.eventlog",
        ]
        for module, sha256_text in helpers("sha256_text", modules):
            with self.subTest(module):
                self.assertEqual(
                    sha256_text(UNICODE_TEXT),
                    hashlib.sha256(UNICODE_TEXT.encode("utf-8", errors="replace")).hexdigest(),
                )
                self.assertEqual(
                    sha256_text(UNICODE_TEXT), "82b35a44c9c0ee7a663444bfce0dcecb420a28cee6fdc3d3d97ca152413fc2be"
                )

    def test_little_endian_readers_and_counter_items(self) -> None:
        modules = ["rapidtriage.artifacts.windows.registry", "rapidtriage.artifacts.windows.eventlog"]
        blob = bytes(range(1, 17))
        for module in modules:
            with self.subTest(module):
                loaded = importlib.import_module(module)
                self.assertEqual(loaded.read_u16(blob, 0), 0x0201)
                self.assertEqual(loaded.read_u32(blob, 12), 0x100F0E0D)
                self.assertEqual(loaded.read_u64(blob, 8), 0x100F0E0D0C0B0A09)
                for reader, width in ((loaded.read_u16, 2), (loaded.read_u32, 4), (loaded.read_u64, 8)):
                    self.assertEqual(reader(blob, len(blob) - width + 1), 0)
                    self.assertEqual(reader(blob, -1), 0)
                self.assertEqual(loaded.decode_utf16le_string("\x00 증거\r\n".encode("utf-16le") + b"\xff"), "증거")
                counter = Counter({"b": 2, "a": 2, "c": 5, "": 1})
                self.assertEqual(
                    loaded.counter_items(counter, limit=3),
                    [{"value": "c", "count": 5}, {"value": "b", "count": 2}, {"value": "a", "count": 2}],
                )

    def test_parse_hex_bytes(self) -> None:
        modules = ["rapidtriage.artifacts.windows.execution", "rapidtriage.artifacts.windows.os_account"]
        for module, parse_hex_bytes in helpers("parse_hex_bytes", modules):
            with self.subTest(module):
                self.assertEqual(parse_hex_bytes("01,ff,\\\n 0a,,"), b"\x01\xff\x0a")
                self.assertEqual(parse_hex_bytes("01,zz"), b"")
                self.assertEqual(parse_hex_bytes(""), b"")


class HashedSnapshotTests(unittest.TestCase):
    def test_large_input_spills_to_a_private_copy_hashed_while_copying(self) -> None:
        from rapidtriage.artifacts._shared import hashed_snapshot

        data = BINARY * 50
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.zip"
            path.write_bytes(data)
            with hashed_snapshot(path, memory_limit=1024) as snapshot:
                copy = snapshot.local_path()
                self.assertEqual(copy.name, path.name)
                self.assertFalse(copy.is_relative_to(Path(tmp_dir)))
                path.write_bytes(b"replaced after the snapshot")
                with snapshot.open() as stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(snapshot.size, len(data))
                self.assertEqual(
                    snapshot.hashes,
                    {name: hashlib.new(name, data).hexdigest() for name in ("md5", "sha1", "sha256")},
                )
            self.assertFalse(copy.exists())

    def test_retained_prefix_keeps_the_whole_file_digest(self) -> None:
        from rapidtriage.artifacts._shared import read_hashed_source

        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY)
            prefix, hashes = read_hashed_source(path, algorithms=("sha256",), retain=4)
            self.assertEqual(prefix, BINARY[:4])
            self.assertEqual(hashes, {"sha256": hashlib.sha256(BINARY).hexdigest()})

    def test_without_a_scratch_directory_large_input_stays_in_memory_up_to_the_cap(self) -> None:
        import errno
        from unittest import mock

        from rapidtriage.artifacts import _shared, android

        data = BINARY * 50
        with tempfile.TemporaryDirectory() as tmp_dir, mock.patch.object(_shared.collection_index.lookup, "scratch_directory", return_value=None):
            path = Path(tmp_dir) / "evidence.apk"
            path.write_bytes(data)
            with _shared.hashed_snapshot(path, memory_limit=1024) as snapshot:
                self.assertEqual(snapshot.read(), data)
                self.assertEqual(snapshot.hashes["sha256"], hashlib.sha256(data).hexdigest())
            with mock.patch.object(_shared, "SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT", 2048):
                with self.assertRaises(OSError) as raised, _shared.hashed_snapshot(path, memory_limit=1024):
                    pass
                self.assertEqual(raised.exception.errno, errno.ENOSPC)

                def small_snapshot(source: Path, **options: object):
                    return _shared.hashed_snapshot(source, **{"memory_limit": 1024, **options})

                with mock.patch.object(android.records, "hashed_snapshot", small_snapshot):
                    record = android.build_apk_record(path)
            self.assertEqual(record.details["hashes"]["sha256"], hashlib.sha256(data).hexdigest())

    def test_no_scratch_space_never_buffers_a_zero_memory_limit_snapshot(self) -> None:
        import errno
        from unittest import mock

        from rapidtriage.artifacts import _shared

        self.assertEqual(_shared.SNAPSHOT_NO_SCRATCH_MEMORY_LIMIT, 64 * 1024 * 1024)
        with tempfile.TemporaryDirectory() as tmp_dir, mock.patch.object(_shared.collection_index.lookup, "scratch_directory", return_value=None):
            path = Path(tmp_dir) / "evidence.png"
            path.write_bytes(BINARY)
            with self.assertRaises(_shared.SnapshotScratchError) as raised, _shared.hashed_snapshot(path, memory_limit=0):
                pass
            self.assertEqual(raised.exception.errno, errno.ENOSPC)
            refusal = _shared.hashed_source_or_refusal("synthetic", path, memory_limit=0)
            self.assertEqual(refusal.artifact_type, "collection-error")
            self.assertEqual(refusal.details["reason"], "no-scratch-space")
            self.assertEqual(refusal.details["errno"], errno.ENOSPC)

    def test_spill_write_failure_is_reported_as_no_scratch_space(self) -> None:
        from unittest import mock

        from rapidtriage.artifacts import _shared

        with tempfile.TemporaryDirectory() as tmp_dir, tempfile.TemporaryDirectory() as scratch_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY * 50)
            with (
                mock.patch.object(_shared.collection_index.lookup, "scratch_directory", return_value=Path(scratch_dir)),
                mock.patch.object(_shared.tempfile, "mkdtemp", side_effect=PermissionError(13, "denied")),
            ):
                refusal = _shared.hashed_source_or_refusal("bin", path, memory_limit=1024)
        self.assertEqual(refusal.details["reason"], "no-scratch-space")
        self.assertEqual(refusal.details["errno"], 13)

    def test_in_memory_snapshot_read_and_open_share_one_buffer(self) -> None:
        from rapidtriage.artifacts._shared import hashed_snapshot

        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY * 8)
            with hashed_snapshot(path) as snapshot:
                first = snapshot.read()
                self.assertIs(first, snapshot.read())
                with snapshot.open() as stream:
                    self.assertIs(stream.read(), first)

    def test_unreadable_apk_yields_a_refusal_and_the_provider_continues(self) -> None:
        import errno
        import zipfile
        from unittest import mock

        from rapidtriage.artifacts import _shared
        from rapidtriage.artifacts.android import AndroidApkProvider

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            blocked = root / "a.apk"
            blocked.write_bytes(b"PK\x03\x04 synthetic")
            with zipfile.ZipFile(root / "b.apk", "w") as archive:
                archive.writestr("AndroidManifest.xml", '<manifest package="com.example.synthetic"/>')
                archive.writestr("classes.dex", b"dex\n035\x00")
            export = root / "data" / "data" / "com.example.notes" / "files" / "note.txt"
            export.parent.mkdir(parents=True)
            export.write_text("synthetic note", encoding="utf-8")
            open_content = _shared.collection_index.open_content

            # WHY: chmod 000 does not stop reads on Windows; deny the evidence read itself on every platform.
            def deny(path: Path):
                if Path(path).resolve() == blocked:
                    raise PermissionError(errno.EACCES, "synthetic access denied", str(path))
                return open_content(path)

            with mock.patch.object(_shared.collection_index, "open_content", deny):
                records = list(AndroidApkProvider().collect(root))
        by_type: dict[str, list[object]] = {}
        for record in records:
            by_type.setdefault(record.artifact_type, []).append(record)
        refusals = by_type.get("collection-error", [])
        self.assertEqual([Path(record.path).name for record in refusals], ["a.apk"])
        self.assertEqual(refusals[0].details["reason"], "unreadable")
        self.assertNotIn("hashes", refusals[0].details)
        self.assertEqual([Path(record.path).name for record in by_type.get("android-apk", [])], ["b.apk"])
        self.assertEqual(len(by_type.get("android-app-data", [])), 1)


class KakaoTalkHelperGoldenTests(unittest.TestCase):
    MODULES = ("rapidtriage.core.kakaotalk", "rapidtriage.artifacts.kakaotalk_windows")

    def test_user_id_shapes(self) -> None:
        values = [
            "123",
            '"12345678901234567890"',
            "123456789012345678901",
            "hex:00112233",
            "abcdEFGH",
            "abc.def:ghi",
            "0123456789abcdef0123456789abcdef",
            "550e8400-e29b-41d4-a716-446655440000",
            "short",
            "a" * 161,
            "증거증거증거증거",
            "",
        ]
        for module in self.MODULES:
            with self.subTest(module):
                loaded = importlib.import_module(module)
                self.assertEqual(
                    [loaded.looks_like_kakaotalk_user_id(value) for value in values],
                    [True, True, True, False, True, True, True, True, False, False, False, False],
                )
                self.assertEqual(
                    [loaded.classify_user_id_shape(value) for value in values],
                    [
                        "numeric-id",
                        "numeric-id",
                        "opaque-token",
                        "structured-token",
                        "opaque-token",
                        "structured-token",
                        "uuid-like",
                        "uuid-like",
                        "unknown",
                        "unknown",
                        "unknown",
                        "unknown",
                    ],
                )

    def test_decode_vk_value_at_name_offset_rejects_bad_cells(self) -> None:
        blob = b"\x00" * 8 + (-0x2000).to_bytes(4, "little", signed=True) + b"vk" + b"\x00" * 40
        for module in self.MODULES:
            with self.subTest(module):
                decode = importlib.import_module(module).decode_vk_value_at_name_offset
                self.assertIsNone(decode(blob, 2))
                self.assertIsNone(decode(blob, 32))
                self.assertIsNone(decode(blob, 12 + 20))

    def test_read_registry_export_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            utf16 = Path(tmp_dir) / "utf16.reg"
            utf16.write_text("Windows Registry Editor\r\n증거\r\n", encoding="utf-16", newline="")
            utf8 = Path(tmp_dir) / "utf8.reg"
            utf8.write_bytes(b"\xef\xbb\xbfplain\nline")
            for module in self.MODULES:
                with self.subTest(module):
                    read_lines = importlib.import_module(module).read_registry_export_lines
                    self.assertEqual(read_lines(utf16), ["Windows Registry Editor", "증거"])
                    self.assertEqual(read_lines(utf8), ["plain", "line"])
                    self.assertEqual(read_lines(Path(tmp_dir) / "missing.reg"), [])


class CoreHelperGoldenTests(unittest.TestCase):
    def test_iter_jsonl_rows(self) -> None:
        modules = ["rapidtriage.core.search_index.build", "rapidtriage.core.triage_rules.records"]
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "rows.jsonl"
            path.write_bytes(b'{"a": 1}\n\n  {"b": "\xec\xa6\x9d"}\n[1]\n{bad\n{"c": [1]}\n')
            for module, iter_jsonl_rows in helpers("iter_jsonl_rows", modules):
                with self.subTest(module):
                    self.assertEqual(
                        list(iter_jsonl_rows(path)), [(0, {"a": 1}), (1, {"b": "증"}), (2, None), (3, {"c": [1]})]
                    )
                    self.assertEqual(list(iter_jsonl_rows(path, limit=2)), [(0, {"a": 1}), (1, {"b": "증"})])

    def test_extract_pdf_literal_strings(self) -> None:
        blob = b"BT (Hello\\) \\(world\\)) Tj (  ) (line\\nnext\\\\end) (\xe9\xff) ET"
        for module, extract in helpers("_extract_pdf_literal_strings", ["rapidtriage.core.docs.pdf_rtf_text", "rapidtriage.core.rules"]):
            with self.subTest(module):
                self.assertEqual(extract(blob), ["Hello) (world)", "line\nnext\\end", "\xe9\xff"])

    def test_stable_payload_sha256(self) -> None:
        modules = ["rapidtriage.core.compare", "rapidtriage.core.case_db.helpers"]
        if HAS_FASTAPI:
            modules.append("rapidtriage.api.app.helpers")
        payload = {
            "a": [1, 2.5, None, True],
            "when": dt.datetime(2024, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc),
            "path": PurePosixPath("/evidence/증거"),
            "nested": {"b": set(), "a": b"bytes", "text": "é \u00e9\u0301 \U0001f600"},
        }
        for module, stable_payload_sha256 in helpers("stable_payload_sha256", modules):
            with self.subTest(module):
                self.assertEqual(
                    stable_payload_sha256(payload), "dd3e60ca6091b69dd9da7a3973d0d010daa60c4b95e206b2d1b9fc66f3e5063f"
                )
                # WHY: RFC 8259 section 7 writes a lone surrogate as an escape; the digest covers those bytes of the evidence row.
                text = json.dumps({"z": UNICODE_TEXT}, ensure_ascii=False, separators=(",", ":")).replace("\ud800", "\\ud800")
                self.assertEqual(stable_payload_sha256({"z": UNICODE_TEXT}), hashlib.sha256(text.encode()).hexdigest())

    def test_sha256_file_copies_match_artifact_store(self) -> None:
        locations = [
            ("rapidtriage.core.commercial_readiness.mac_first", "sha256_file"),
            ("rapidtriage.core.macos_live_smoke", "sha256_file"),
            ("rapidtriage.core.forensic_validation_plan.assessment", "file_sha256"),
            ("rapidtriage.core.sqlite_wal", "file_sha256"),
            ("rapidtriage.core.artifact_store", "sha256_file"),
        ]
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "evidence.bin"
            path.write_bytes(BINARY * 5000)
            for module, name in locations:
                with self.subTest(module):
                    function = getattr(importlib.import_module(module), name)
                    self.assertEqual(function(path), "1c17f7246007c61b85a0ec2c74974c8bebf6eacac58da1f88e7307e6e8048c47")
                    with self.assertRaises(OSError):
                        function(Path(tmp_dir) / "missing")


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for the analysis API module")
class OwnerRecordGoldenTests(unittest.TestCase):
    def test_run_plan_and_analyses_share_owner_helpers(self) -> None:
        import os

        for module in ["rapidtriage.core.run.plan", "rapidtriage.api.app.analyses"]:
            with self.subTest(module):
                loaded = importlib.import_module(module)
                self.assertRegex(loaded.utc_now(), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?\+00:00$")
                self.assertTrue(loaded.pid_alive(os.getpid()))
                self.assertFalse(loaded.pid_alive(0))
                self.assertFalse(loaded.pid_alive(-5))
                record = loaded.owner_record()
                self.assertEqual(sorted(record), ["boot_id", "heartbeat_at", "pid"])
                self.assertEqual(record["pid"], os.getpid())
                self.assertLessEqual(abs(record["boot_id"] - loaded.boot_id()), 2)
                self.assertTrue(re.fullmatch(r"\d+", str(loaded.boot_id())))


if __name__ == "__main__":
    unittest.main()
