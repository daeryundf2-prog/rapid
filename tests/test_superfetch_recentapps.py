"""SuperFetch (``Ag*.db``) candidate scan and RecentApps registry rows.

Alternative execution evidence for hosts where Prefetch is off or wiped. Every input is
synthetic: the SuperFetch bodies are built here and compressed with the test XPRESS Huffman
encoder (``tests.xpress_huffman_encoder``), the NTUSER hive with the minimal regf writer
(``tests.registry_depth_fixtures.recent_apps_ntuser_hive``).
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import superfetch as sf
from rapidtriage.artifacts.windows.prefetch import WindowsPrefetchProvider
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.artifacts.windows.registry_depth import RECENT_APPS_ARTIFACT_TYPES
from rapidtriage.core.artifact_domains import artifact_type_domain
from rapidtriage.core.artifact_taxonomy import KNOWN_DYNAMIC_ARTIFACT_TYPES
from rapidtriage.core.timeline import TIMELINE_FIELD_MAP
from rapidtriage.core.triage_rules import load_catalog
from tests import registry_depth_fixtures as fx
from tests.test_parser_quality_registry import write_hive
from tests.xpress_huffman_encoder import compress as huffman_compress
from tests.xpress_huffman_encoder import mam

VOLUME_DEVICE = r"\DEVICE\HARDDISKVOLUME2"
CMD_PATH = r"\WINDOWS\SYSTEM32\CMD.EXE"
KOREAN_PATH = r"\USERS\홍길동\DOWNLOADS\악성코드.EXE"
VERACRYPT_PATH = r"\PROGRAM FILES\VERACRYPT\VERACRYPT.EXE"


def utf16z(text: str) -> bytes:
    return text.encode("utf-16-le") + b"\x00\x00"


def superfetch_body(extra_paths: list[str] | None = None) -> bytes:
    """An uncompressed SuperFetch DB body: header, UTF-16LE paths, ASCII executable names."""
    blob = bytearray(struct.pack("<II", sf.UNCOMPRESSED_DB_SIGNATURE, 4096))
    for path in (VOLUME_DEVICE, CMD_PATH, KOREAN_PATH, VERACRYPT_PATH, *(extra_paths or [])):
        blob += utf16z(path) + b"\x00" * 8
    # Source information entry "Executable filename": ASCII, at most 15 characters.
    blob += b"CMD.EXE\x00" + b"\x00" * 8 + b"NOTEPAD.EXE\x00"
    return bytes(blob)


def mem0(body: bytes) -> bytes:
    """Windows 7 ``MEM0`` container: header then ``(u32 compressed size, block)`` pairs."""
    blocks = [huffman_compress(body[start : start + 65536]) for start in range(0, len(body), 65536)]
    header = b"MEM0" + struct.pack("<I", len(body))
    return header + b"".join(struct.pack("<I", len(block)) + block for block in blocks)


def write_prefetch_dir(base: Path, files: dict[str, bytes]) -> Path:
    root = base / "Windows" / "Prefetch"
    root.mkdir(parents=True, exist_ok=True)
    for name, blob in files.items():
        (root / name).write_bytes(blob)
    return root


def rows(records: list, artifact_type: str) -> list[dict]:
    return [record.details for record in records if record.artifact_type == artifact_type]


class SuperfetchContainerTests(unittest.TestCase):
    """The three documented containers reach the same candidates (forensics.wiki/libagdb)."""

    def test_uncompressed_mam_and_mem0_yield_the_same_path_candidates(self) -> None:
        body = superfetch_body()
        containers = {
            "AgGlGlobalHistory.db": (body, "uncompressed", "raw-scan"),
            "AgGlFgAppHistory.db": (mam(body), "mam", "mam-decompressed"),
            "AgRobust.db": (mem0(body), "mem0", "mem0-decompressed"),
        }
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {name: blob for name, (blob, _, _) in containers.items()})
            for name, (_, container, status) in containers.items():
                records = list(sf.superfetch_records(root / name))
                database = records[0].details
                self.assertEqual(records[0].artifact_type, "superfetch-db")
                self.assertEqual(database["container_format"], container, name)
                self.assertEqual(database["decompression_status"], status, name)
                candidates = [row["path_candidate"] for row in rows(records, "superfetch-path-candidate")]
                self.assertEqual(candidates, [CMD_PATH, KOREAN_PATH, VERACRYPT_PATH], name)
                self.assertEqual(database["volume_device_candidates"], [VOLUME_DEVICE], name)
                self.assertEqual(database["executable_name_candidates"], ["CMD.EXE", "NOTEPAD.EXE"], name)

    def test_memo_lznt1_container_is_disclosed_not_claimed(self) -> None:
        body = superfetch_body()
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgAppLaunch.db": b"MEMO" + struct.pack("<I", len(body)) + body})
            database = list(sf.superfetch_records(root / "AgAppLaunch.db"))[0].details
        self.assertEqual(database["container_format"], "memo")
        self.assertEqual(database["decompression_status"], "memo-lznt1-not-implemented")
        self.assertFalse(database["superfetch_native_capabilities"]["memo_lznt1_decompression"])

    def test_unreadable_container_is_scanned_raw_and_says_so(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgCx_SC1.db": b"\xff" * 64 + utf16z(CMD_PATH)})
            database = list(sf.superfetch_records(root / "AgCx_SC1.db"))[0].details
        self.assertEqual(database["container_format"], "unknown")
        self.assertEqual(database["decompression_detail"]["status"], "unrecognised-container")
        self.assertEqual(database["path_candidate_count"], 1)

    def test_corrupt_mam_stream_falls_back_to_a_raw_scan(self) -> None:
        broken = b"MAM\x04" + struct.pack("<I", 4096) + b"\x00" * 32 + utf16z(CMD_PATH)
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgGlFaultHistory.db": broken})
            database = list(sf.superfetch_records(root / "AgGlFaultHistory.db"))[0].details
        self.assertEqual(database["container_format"], "mam")
        self.assertTrue(database["decompression_status"].startswith("mam-not-decompressed:"))
        self.assertEqual(database["path_candidate_count"], 1)


class SuperfetchBoundaryTests(unittest.TestCase):
    def test_candidate_rows_are_capped_and_the_cap_is_disclosed(self) -> None:
        extra = [rf"\USERS\ALICE\APPDATA\LOCAL\TOOL{index:05d}.EXE" for index in range(sf.MAX_SUPERFETCH_PATH_ROWS)]
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgGlGlobalHistory.db": superfetch_body(extra)})
            records = list(sf.superfetch_records(root / "AgGlGlobalHistory.db"))
        database = records[0].details
        candidates = rows(records, "superfetch-path-candidate")
        self.assertEqual(len(candidates), sf.MAX_SUPERFETCH_PATH_ROWS)
        self.assertTrue(database["path_candidate_rows_truncated"])
        self.assertEqual(database["path_candidate_row_cap"], sf.MAX_SUPERFETCH_PATH_ROWS)
        self.assertGreater(database["path_candidate_count"], sf.MAX_SUPERFETCH_PATH_ROWS)
        self.assertLessEqual(len(database["path_candidate_sample"]), sf.MAX_SUPERFETCH_SAMPLES)

    def test_scan_byte_cap_marks_the_row_truncated(self) -> None:
        body = superfetch_body([rf"\USERS\BOB\TOOL{index:04d}.EXE" for index in range(200)])
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgGlGlobalHistory.db": body})
            with patch.object(sf, "MAX_SUPERFETCH_SCAN_BYTES", 512):
                database = list(sf.superfetch_records(root / "AgGlGlobalHistory.db"))[0].details
        self.assertTrue(database["scan_truncated"])
        self.assertEqual(database["scan_byte_cap"], 512)
        self.assertLessEqual(database["scanned_bytes"], 512)
        self.assertLess(database["path_candidate_count"], 200)

    def test_oversized_file_is_inventoried_without_a_scan(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = write_prefetch_dir(Path(temp), {"AgGlGlobalHistory.db": superfetch_body()})
            with patch.object(sf, "MAX_SUPERFETCH_FILE_BYTES", 8):
                records = list(sf.superfetch_records(root / "AgGlGlobalHistory.db"))
        database = records[0].details
        self.assertEqual(len(records), 1)
        self.assertEqual(database["decompression_status"], "file-size-exceeded")
        self.assertTrue(database["scan_truncated"])
        self.assertEqual(database["path_candidate_count"], 0)

    def test_mem0_declared_size_out_of_bounds_is_rejected(self) -> None:
        decoded, detail = sf.decompress_mem0(b"MEM0" + struct.pack("<I", 1 << 30))
        self.assertEqual(decoded, b"")
        self.assertEqual(detail["status"], "declared-size-out-of-bounds")

    def test_mem0_truncated_block_is_disclosed_and_decodes_nothing(self) -> None:
        """A cut block cannot be decompressed, so the walk stops and says ``truncated-block``."""
        decoded, detail = sf.decompress_mem0(mem0(superfetch_body())[:-8])
        self.assertEqual(detail["status"], "truncated-block")
        self.assertEqual(decoded, b"")
        self.assertEqual(detail["blocks_decompressed"], 0)


class SuperfetchDisclosureTests(unittest.TestCase):
    """Rows must say the format is undocumented and the values are candidates."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        write_prefetch_dir(base, {"AgGlGlobalHistory.db": superfetch_body()})
        # A Prefetch-less host still reaches the Ag*.db rows through the same provider.
        cls.records = list(WindowsPrefetchProvider().collect(base))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def test_provider_emits_the_rows_without_any_pf_file(self) -> None:
        self.assertEqual(len(rows(self.records, "superfetch-db")), 1)
        self.assertEqual(len(rows(self.records, "superfetch-path-candidate")), 3)
        self.assertEqual(rows(self.records, "prefetch-file"), [])

    def test_every_row_is_candidate_only_with_validation_guidance(self) -> None:
        for row in [*rows(self.records, "superfetch-db"), *rows(self.records, "superfetch-path-candidate")]:
            self.assertTrue(row["candidate_only"])
            self.assertTrue(row["validation_required"])
            self.assertIn("비공개 포맷", row["validation_guidance"])
            self.assertEqual(row["parser"], sf.PARSER)

    def test_database_row_never_claims_decoded_records(self) -> None:
        database = rows(self.records, "superfetch-db")[0]
        capabilities = database["superfetch_native_capabilities"]
        self.assertFalse(capabilities["native_database_record_decode"])
        self.assertFalse(capabilities["native_run_count_decode"])
        self.assertFalse(capabilities["native_timestamp_decode"])
        self.assertFalse(database["commercial_grade_ready"])
        self.assertIn("superfetch-database-record-decoding-not-implemented", database["commercial_grade_blockers"])
        self.assertEqual(database["timestamp_source"], "superfetch_db_modified_at")

    def test_candidate_rows_carry_no_execution_time(self) -> None:
        for row in rows(self.records, "superfetch-path-candidate"):
            self.assertEqual(row["timestamp"], "")
            self.assertEqual(row["timestamp_kind"], "")
            self.assertEqual(row["timestamp_source"], "unavailable_superfetch_record_not_decoded")
        korean = next(row for row in rows(self.records, "superfetch-path-candidate") if row["path_candidate"] == KOREAN_PATH)
        self.assertEqual(korean["executable_name"], "악성코드.EXE")

    def test_only_ag_named_databases_are_collected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            write_prefetch_dir(base, {"AgRobust.db": superfetch_body(), "Layout.ini": superfetch_body()})
            collected = list(sf.collect_superfetch_databases(base))
        self.assertEqual({Path(record.details["source_path"]).name for record in collected}, {"AgRobust.db"})


class RecentAppsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        base = Path(cls.temp.name)
        write_hive(base, "Users/alice/NTUSER.DAT", fx.recent_apps_ntuser_hive())
        cls.records = list(WindowsRegistryProvider().collect(base))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def test_program_row_has_run_count_last_run_and_app_identity(self) -> None:
        entries = rows(self.records, "recent-apps-entry")
        self.assertEqual(len(entries), 2)
        veracrypt = next(row for row in entries if row["app_guid"] == fx.RECENT_APP_GUID)
        self.assertEqual(veracrypt["executable_path"], fx.RECENT_APP_PATH)
        self.assertEqual(veracrypt["executable_name"], "VeraCrypt.exe")
        self.assertEqual(veracrypt["launch_count"], 7)
        self.assertEqual(veracrypt["last_run_at"], "2024-06-07T08:09:10+00:00")
        self.assertEqual(veracrypt["timestamp_kind"], "run")
        self.assertEqual(veracrypt["recent_item_count"], 1)
        self.assertFalse(veracrypt["recent_items_truncated"])
        self.assertEqual(veracrypt["user"], "alice")
        self.assertIn("1607", veracrypt["evidence_note"])

    def test_program_without_a_filetime_falls_back_to_the_key_last_write(self) -> None:
        explorer = next(row for row in rows(self.records, "recent-apps-entry") if row["app_guid"] == fx.RECENT_APP_SECOND_GUID)
        self.assertEqual(explorer["app_id"], "Microsoft.Windows.Explorer")
        self.assertEqual(explorer["launch_count"], 31)
        self.assertEqual(explorer["last_run_at"], "")
        self.assertEqual(explorer["timestamp_kind"], "last-written")
        self.assertEqual(explorer["timestamp"], explorer["key_last_written_at"])
        self.assertEqual(explorer["recent_item_count"], 0)

    def test_recent_item_row_has_path_display_name_and_access_time(self) -> None:
        items = rows(self.records, "recent-apps-item")
        self.assertEqual(len(items), 1)
        item = items[0]
        self.assertEqual(item["item_path"], fx.RECENT_ITEM_PATH)
        self.assertEqual(item["display_name"], "급여대장.xlsx")
        self.assertEqual(item["file_name"], "급여대장.xlsx")
        self.assertEqual(item["last_accessed_at"], "2024-06-07T08:30:00+00:00")
        self.assertEqual(item["timestamp_kind"], "last-accessed")
        self.assertEqual(item["item_guid"], fx.RECENT_ITEM_GUID)
        self.assertEqual(item["app_guid"], fx.RECENT_APP_GUID)

    def test_rows_keep_registry_provenance(self) -> None:
        for row in [*rows(self.records, "recent-apps-entry"), *rows(self.records, "recent-apps-item")]:
            self.assertEqual(row["recovery_method"], "parsed")
            self.assertIn("RecentApps", row["key_path"])
            self.assertEqual(row["source_kind"], "recent-apps")


class ExecutionGapRegistrationTests(unittest.TestCase):
    """Collected rows must also be reachable: taxonomy, domain, catalog family, timeline."""

    def test_types_are_registered_in_the_taxonomy_and_execution_domain(self) -> None:
        for artifact_type in RECENT_APPS_ARTIFACT_TYPES:
            self.assertIn(artifact_type, KNOWN_DYNAMIC_ARTIFACT_TYPES)
            self.assertEqual(artifact_type_domain("windows-registry", artifact_type), "execution")
        for artifact_type in ("superfetch-db", "superfetch-path-candidate"):
            self.assertEqual(artifact_type_domain("windows-prefetch", artifact_type), "execution")

    def test_catalog_families_and_timeline_fields(self) -> None:
        catalog = load_catalog()
        self.assertEqual(catalog.family_for("recent-apps-entry", "windows-registry"), "recent-apps")
        self.assertEqual(catalog.family_for("recent-apps-item", "windows-registry"), "recent-apps-item")
        self.assertEqual(catalog.family_for("superfetch-db", "windows-prefetch"), "superfetch")
        self.assertEqual(catalog.family_for("superfetch-path-candidate", "windows-prefetch"), "superfetch")
        for artifact_type in RECENT_APPS_ARTIFACT_TYPES:
            self.assertIn(artifact_type, TIMELINE_FIELD_MAP)


if __name__ == "__main__":
    unittest.main()
