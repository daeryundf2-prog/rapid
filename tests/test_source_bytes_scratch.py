"""Private copies of evidence never land in a temporary directory inside the evidence root, and a
fault of that scratch space is reported as such, never as unreadable or invalid evidence."""

import contextlib
import datetime
import errno
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import browser, filesystem, search_index
from rapidtriage.artifacts.windows.ese import ESE_SCAN_READ_SIZE
from rapidtriage.artifacts.windows.registry import collect_registry_hive
from rapidtriage.core import artifacts, collection_index, files, source_bytes
from rapidtriage.core.collection_index import ScratchSpaceError
from rapidtriage.core.source_bytes import read_source, source_copy
from rapidtriage.core.sqlite_snapshot import SqliteSnapshotError, open_sqlite_snapshot
from tests.windows_artifact_fixtures import (
    _minimal_ese_database_with_catalog,
    build_minimal_registry_hive,
)

REPO = Path(__file__).resolve().parents[1]
EDB = ("ProgramData", "Microsoft", "Search", "Data", "Applications", "Windows", "Windows.edb")
SRUDB = ("Windows", "System32", "sru", "SRUDB.dat")
WEBCACHE = ("Users", "alice", "AppData", "Local", "Microsoft", "Windows", "WebCache", "WebCacheV01.dat")


def windows_scratch_choice():
    """``scratch_directory`` evaluated as on Windows, which has no POSIX ``/tmp`` candidate."""
    real = collection_index.scratch_directory
    nt_os = types.SimpleNamespace(**{name: getattr(os, name) for name in dir(os) if not name.startswith("__")})
    nt_os.name = "nt"

    def choose(root, scratch_parent):
        with mock.patch.object(collection_index, "os", nt_os):
            return real(root, scratch_parent)

    return mock.patch.object(collection_index, "scratch_directory", choose)


class EvidenceScratchTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        base = Path(holder.name).resolve()
        self.root = base / "evidence"
        self.inside = self.root / "Windows" / "Temp"  # WHY: %TEMP% lies in the evidence on a live C:\ collection.
        self.inside.mkdir(parents=True)
        self.outside = base / "scratch"
        self.outside.mkdir()
        self.input = self.root / "input.bin"
        self.input.write_bytes(b"synthetic evidence")
        environment = {"TMPDIR": str(self.inside), "TEMP": str(self.inside), "TMP": str(self.inside)}
        for patcher in (mock.patch.dict(os.environ, environment), mock.patch.object(tempfile, "tempdir", str(self.inside))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def collect(self, **options):
        files.enable_evidence_path_cache(self.root, **options)
        self.addCleanup(files.disable_evidence_path_cache, self.root)

    def test_copies_and_spills_go_to_the_directory_chosen_outside_the_root(self):
        with mock.patch.object(collection_index, "scratch_directory", return_value=self.outside) as choose:
            self.collect()
        self.assertEqual(choose.call_args.args[0], self.root)
        with source_copy(self.input) as (staged, _hashes):
            self.assertTrue(staged.is_relative_to(self.outside), staged)
        spill = mock.Mock(wraps=tempfile.TemporaryFile)
        with mock.patch.object(source_bytes, "SPOOL_MEMORY_BYTES", 4), \
                mock.patch.object(tempfile, "TemporaryFile", spill), read_source(self.input) as source:
            self.assertEqual(source.read_bytes(), b"synthetic evidence")
        self.assertEqual(spill.call_args.kwargs["dir"], str(self.outside))
        self.assertEqual(list(self.inside.iterdir()), [])

    def test_the_real_choice_skips_temporary_directories_on_the_evidence(self):
        self.collect()
        chosen = collection_index.scratch_for(self.input)
        self.assertIsNotNone(chosen)
        self.assertFalse(Path(chosen).resolve().is_relative_to(self.root), chosen)

    def test_the_runs_scratch_parent_is_used_when_every_temporary_directory_lies_on_the_evidence(self):
        with windows_scratch_choice():
            self.collect(scratch_parent=self.outside)
        self.assertEqual(collection_index.scratch_for(self.input), str(self.outside))

    def test_without_a_directory_outside_the_root_nothing_is_written_inside(self):
        with mock.patch.object(collection_index, "scratch_directory", return_value=None):
            self.collect()
        with self.assertRaises(ScratchSpaceError), source_copy(self.input):
            pass
        with self.assertRaises(ScratchSpaceError) as raised, open_sqlite_snapshot(self.input):
            pass
        self.assertNotIn(str(self.root.parent), str(raised.exception))
        # WHY: An evidence input that fits the memory spool needs no scratch space at all.
        with read_source(self.input) as source:
            self.assertEqual(source.read_bytes(), b"synthetic evidence")
        self.assertEqual(list(self.inside.iterdir()), [])

    def test_an_untraversable_temporary_directory_is_skipped_not_fatal(self):
        if os.name != "posix" or os.geteuid() == 0:
            self.skipTest("needs POSIX permissions that apply to this user")
        locked = self.root.parent / "locked"
        (locked / "sub").mkdir(parents=True)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        unreachable = str(locked / "sub")
        environment = {"TMPDIR": unreachable, "TEMP": unreachable, "TMP": unreachable}
        with mock.patch.dict(os.environ, environment), mock.patch.object(tempfile, "tempdir", None):
            self.assertEqual(collection_index.scratch_directory(self.root, self.outside), self.outside)
            self.collect(scratch_parent=self.outside)
        self.assertEqual(collection_index.scratch_for(self.input), str(self.outside))


class WindowsLiveCollectionTests(unittest.TestCase):
    """A live C:\\ collection: %TEMP% lies inside the evidence root, the run writes to another drive."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        base = Path(holder.name).resolve()
        self.root = base / "evidence"
        self.inside = self.root / "Windows" / "Temp"
        self.inside.mkdir(parents=True)
        self.output_drive = base / "output-drive"
        self.output_drive.mkdir()
        self.created: list[Path] = []
        created = self.created

        class SpyTemporaryDirectory(tempfile.TemporaryDirectory):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                created.append(Path(self.name).resolve())

        environment = {"TMPDIR": str(self.inside), "TEMP": str(self.inside), "TMP": str(self.inside)}
        for patcher in (
            mock.patch.dict(os.environ, environment),
            mock.patch.object(tempfile, "tempdir", str(self.inside)),
            mock.patch.object(tempfile, "TemporaryDirectory", SpyTemporaryDirectory),
            windows_scratch_choice(),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def collect(self, kind: str) -> dict:
        # WHY: core.run passes the output drive as scratch parent for the evidence collection.
        files.enable_evidence_path_cache(self.root, scratch_parent=self.output_drive)
        try:
            return artifacts.run_artifact_collection(self.root, kind=kind, use_cache=False)
        finally:
            files.disable_evidence_path_cache(self.root)

    def assert_private_copies_on_the_output_drive(self, prefix: str):
        staged = [path for path in self.created if path.name.startswith(prefix)]
        self.assertTrue(staged, self.created)
        for path in self.created:
            self.assertFalse(path.is_relative_to(self.root), path)
        for path in staged:
            self.assertTrue(path.is_relative_to(self.output_drive), path)

    def test_sqlite_rows_are_decoded_from_a_snapshot_on_the_output_drive(self):
        notes = self.root / "Users" / "Alice" / "Packages" / "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe"
        notes.mkdir(parents=True)
        with contextlib.closing(sqlite3.connect(notes / "plum.sqlite")) as connection, connection:
            connection.execute("CREATE TABLE Note (Text TEXT, IsDeleted INTEGER, CreatedAt INTEGER, UpdatedAt INTEGER)")
            connection.execute("INSERT INTO Note VALUES ('synthetic sticky note', 0, 1710000000, 1710000060)")
        for index_enabled in ("0", "1"):
            self.created.clear()
            with self.subTest(collection_index=index_enabled), \
                    mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": index_enabled}):
                payload = self.collect("generic-documents")
                types_ = Counter(row["artifact_type"] for row in payload["artifacts"])
                self.assertEqual(types_["sticky-note"], 1, types_)
                self.assertNotIn("sticky-note-db-unreadable", types_)
                self.assert_private_copies_on_the_output_drive("rapidtriage-sqlite-")

    def test_archive_listing_copy_is_written_on_the_output_drive(self):
        image = self.root / "Users" / "a" / "Documents" / "sample.iso"
        image.parent.mkdir(parents=True)
        image.write_bytes(bytes(16 * 2048) + b"\x01CD001\x01" + bytes(2041))
        payload = self.collect("generic-documents")
        profiles = [row["details"].get("archive_inventory_profile") or {} for row in payload["artifacts"]]
        self.assertEqual([profile.get("analysis_status") for profile in profiles], ["iso9660-parsed"])
        self.assert_private_copies_on_the_output_drive("rapidtriage-document-")

    def test_filesystem_import_too_large_for_memory_spills_on_the_output_drive(self):
        padding = b"x" * (100 * 1024)
        rows = b"".join(b"%d,C:\\\\file-%d.txt,%s\n" % (index, index, padding) for index in range(12))
        (self.root / "MFT.csv").write_bytes(b"EntryNumber,FullPath,Padding\n" + rows)
        self.assertGreater((self.root / "MFT.csv").stat().st_size, filesystem.IMPORT_MEMORY_LIMIT)
        spill = mock.Mock(wraps=tempfile.TemporaryFile)
        with mock.patch.object(tempfile, "TemporaryFile", spill):
            payload = self.collect("windows-filesystem")
        imported = [row for row in payload["artifacts"] if row["details"].get("parser") == "windows-filesystem-import"]
        self.assertEqual(len(imported), 12)
        self.assertNotIn("collection-error", [row["artifact_type"] for row in payload["artifacts"]])
        self.assertTrue(spill.call_args_list)
        for call in spill.call_args_list:
            self.assertTrue(Path(call.kwargs["dir"]).resolve().is_relative_to(self.output_drive), call)

    def write_iso(self) -> Path:
        image = self.root / "Users" / "a" / "Documents" / "sample.iso"
        image.parent.mkdir(parents=True)
        image.write_bytes(bytes(16 * 2048) + b"\x01CD001\x01" + bytes(2041))
        return image

    def assert_iso_listed(self, payload: dict):
        profiles = [row["details"].get("archive_inventory_profile") or {} for row in payload["artifacts"]]
        self.assertEqual([profile.get("analysis_status") for profile in profiles], ["iso9660-parsed"])

    def test_plain_run_writes_private_copies_on_the_output_drive(self):
        from rapidtriage.core.run import run_triage_mode

        self.write_iso()
        for index_enabled in ("0", "1"):
            self.created.clear()
            output = self.output_drive / f"run-{index_enabled}"
            with self.subTest(collection_index=index_enabled), \
                    mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": index_enabled}):
                run_triage_mode(self.root, mode="seizure", output_dir=output, case_db=False)
                self.assert_private_copies_on_the_output_drive("rapidtriage-document-")

    def test_artifacts_command_writes_private_copies_beside_its_output(self):
        from rapidtriage.cli import main

        self.write_iso()
        output = self.output_drive / "generic.json"
        self.assertEqual(main(["artifacts", str(self.root), "--kind", "generic-documents", "--output", str(output)]), 0)
        self.assert_iso_listed(json.loads(output.read_text(encoding="utf-8")))
        self.assert_private_copies_on_the_output_drive("rapidtriage-document-")

    def test_library_collection_without_a_directory_outside_reports_a_scratch_fault(self):
        image = self.write_iso()
        payload = artifacts.run_artifact_collection(self.root, kind="generic-documents", use_cache=False)
        errors = [row for row in payload["artifacts"] if row["artifact_type"] == "collection-error"]
        self.assertEqual([(row["path"], row["details"]["scratch_error"]) for row in errors], [(str(image), True)])
        for path in self.created:
            self.assertFalse(path.is_relative_to(self.root), path)

    def test_run_on_a_live_volume_keeps_sqlite_rows_with_copies_in_its_own_output(self):
        """A live ``/`` collection: the temporary directory and the run's output both lie inside the
        evidence root, so nothing outside it exists. The run keeps its SQLite rows, its private copies
        stay in a private folder of its own output, and that folder is gone afterwards."""
        from rapidtriage.core.run import run_triage_mode

        notes = self.root / "Users" / "Alice" / "Packages" / "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe"
        notes.mkdir(parents=True)
        with contextlib.closing(sqlite3.connect(notes / "plum.sqlite")) as connection, connection:
            connection.execute("CREATE TABLE Note (Text TEXT, IsDeleted INTEGER, CreatedAt INTEGER, UpdatedAt INTEGER)")
            connection.execute("INSERT INTO Note VALUES ('synthetic sticky note', 0, 1710000000, 1710000060)")
        # WHY: an output folder that evidence walks do not prune makes a plain collection; a pruned one keeps the index.
        for index_enabled, name in (("0", "case-output"), ("1", "rapidtriage-run-case")):
            self.created.clear()
            output = self.root / "Users" / "Alice" / name
            with self.subTest(collection_index=index_enabled, output=name), \
                    mock.patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": index_enabled}):
                run_triage_mode(self.root, mode="seizure", output_dir=output, case_db=False)
                records = "".join(
                    path.read_text(encoding="utf-8", errors="replace")
                    for path in output.rglob("*generic-documents*") if path.is_file()
                )
                self.assertIn("synthetic sticky note", records)
                self.assertNotIn("sticky-note-db-unreadable", records)
                self.assertNotIn('"scratch_error": true', records)
                snapshots = [path for path in self.created if path.name.startswith("rapidtriage-sqlite-")]
                self.assertTrue(snapshots, self.created)
                for path in self.created:
                    self.assertTrue(path.is_relative_to(output), path)
                self.assertEqual(sorted(output.glob(f"{collection_index.PRIVATE_SCRATCH_PREFIX}*")), [])

    def test_sqlite_collectors_report_a_scratch_fault_when_no_directory_lies_outside(self):
        """No temporary directory outside the evidence root (a live volume, an unwritable output
        drive): each SQLite database whose snapshot cannot be written is one scratch-fault row,
        never unreadable evidence and never silently missing rows."""
        home = self.root / "Users" / "alice" / "Library"
        databases = {
            home / "Safari" / "History.db": (
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, title TEXT)",
                "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL)",
                "INSERT INTO history_items VALUES (1, 'https://chatgpt.com/c/1', 'chat')",
                "INSERT INTO history_visits VALUES (1, 1, 700000000)",
            ),
            home / "Preferences" / "com.apple.LaunchServices.QuarantineEventsV2": (
                "CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT,"
                " LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT)",
                "INSERT INTO LSQuarantineEvent VALUES (700000000, 'Safari', 'https://example.test/a.dmg', '', '')",
            ),
            home / "Application Support" / "com.apple.TCC" / "TCC.db": (
                "CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER)",
                "INSERT INTO access VALUES ('kTCCServiceCamera', 'com.example.app', 2)",
            ),
            self.root / "Users" / "alice" / "Packages" / "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe" / "plum.sqlite": (
                "CREATE TABLE Note (Text TEXT, IsDeleted INTEGER, CreatedAt INTEGER, UpdatedAt INTEGER)",
                "INSERT INTO Note VALUES ('synthetic sticky note', 0, 1710000000, 1710000060)",
            ),
        }
        for path, statements in databases.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            with contextlib.closing(sqlite3.connect(path)) as connection, connection:
                for statement in statements:
                    connection.execute(statement)
        files.enable_evidence_path_cache(self.root)
        try:
            rows = [
                row
                for kind in ("macos-system", "generic-documents")
                for row in artifacts.run_artifact_collection(self.root, kind=kind, use_cache=False)["artifacts"]
            ]
        finally:
            files.disable_evidence_path_cache(self.root)
        faults = {row["path"]: row["details"] for row in rows if row["details"].get("scratch_error")}
        self.assertEqual(sorted(faults), sorted(str(path) for path in databases))
        for details in faults.values():
            self.assertEqual(details["errno"], errno.ENOSPC)
            self.assertNotIn(str(self.root.parent), details["error"])
        types_ = {row["artifact_type"] for row in rows}
        self.assertNotIn("sticky-note-db-unreadable", types_)
        for path in self.created:
            self.assertFalse(path.is_relative_to(self.root), path)

    def write_security_log(self):
        from tests.test_parser_quality_eventlog import (
            BASE_TIME,
            EvtxWriter,
            filetime,
            logon_event,
            write_evtx,
        )

        writer = EvtxWriter()
        writer.build_chunk([logon_event(1, filetime(BASE_TIME), user="alice", logon_id=0x10)])
        write_evtx(self.root / "Windows" / "System32" / "winevt" / "Logs" / "Security.evtx", writer)

    def test_eventlog_detection_spool_is_written_on_the_output_drive(self):
        self.write_security_log()
        spool = mock.Mock(wraps=tempfile.TemporaryFile)
        with mock.patch.object(tempfile, "TemporaryFile", spool):
            payload = self.collect("eventlog")
        self.assertIn("eventlog-detection", [row["artifact_type"] for row in payload["artifacts"]])
        self.assertTrue(spool.call_args_list)
        for call in spool.call_args_list:
            self.assertTrue(Path(call.kwargs["dir"]).resolve().is_relative_to(self.output_drive), call)

    def test_eventlog_detections_are_kept_without_a_directory_outside_the_root(self):
        self.write_security_log()
        spool = mock.Mock(wraps=tempfile.TemporaryFile)
        with mock.patch.object(tempfile, "TemporaryFile", spool):
            payload = artifacts.run_artifact_collection(self.root, kind="eventlog", use_cache=False)
        self.assertIn("eventlog-detection", [row["artifact_type"] for row in payload["artifacts"]])
        for call in spool.call_args_list:
            directory = call.kwargs.get("dir")
            self.assertTrue(directory and not Path(directory).resolve().is_relative_to(self.root), call)


class ScratchFaultTests(unittest.TestCase):
    """A full scratch disk or a file-size limit is the analyst's fault, reported by an explicit row."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve() / "evidence"

    def write(self, parts: tuple[str, ...], data: bytes) -> Path:
        path = self.root.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    @contextlib.contextmanager
    def full_scratch_disk(self):
        real_open = Path.open

        def open_(path, mode="r", *args, **kwargs):
            if "w" in mode and "rapidtriage-source-" in str(path):
                raise OSError(errno.ENOSPC, "No space left on device", str(path))
            return real_open(path, mode, *args, **kwargs)

        with mock.patch.object(Path, "open", open_):
            yield

    def assert_scratch_fault_reported(self, payload: dict, path: Path):
        errors = [row for row in payload["artifacts"] if row["artifact_type"] == "collection-error"]
        self.assertEqual([(row["path"], row["details"]["errno"], row["details"]["scratch_error"]) for row in errors],
                         [(str(path.absolute()), errno.ENOSPC, True)])
        self.assertIn(str(path.absolute()), [entry["path"] for entry in payload["parser_errors"]])

    def test_windows_search_database_keeps_its_digest_when_its_copy_cannot_be_written(self):
        blob = _minimal_ese_database_with_catalog()
        path = self.write(EDB, blob)
        with self.full_scratch_disk():
            payload = artifacts.run_artifact_collection(self.root, kind="windows-search-index", use_cache=False)
        inventory = next(row["details"] for row in payload["artifacts"] if row["artifact_type"] == "windows-search-edb-file")
        self.assertEqual(inventory["source_hashes"], {"sha256": hashlib.sha256(blob).hexdigest()})
        self.assertEqual(inventory["size"], len(blob))
        self.assertEqual(inventory["ese_page_map"]["analysis_status"], "scratch-unavailable")
        self.assertEqual(inventory["ese_native_catalog"]["errors"], ["scratch-unavailable"])
        self.assertNotIn("source-unreadable", json.dumps(inventory))
        self.assert_scratch_fault_reported(payload, path)

    def test_srum_database_keeps_its_digest_when_its_copy_cannot_be_written(self):
        blob = _minimal_ese_database_with_catalog()
        path = self.write(SRUDB, blob)
        with self.full_scratch_disk():
            payload = artifacts.run_artifact_collection(self.root, kind="windows-execution", use_cache=False)
        inventory = next(row["details"] for row in payload["artifacts"] if row["artifact_type"] == "srum-database-file")
        self.assertEqual(inventory["source_hashes"], {"sha256": hashlib.sha256(blob).hexdigest()})
        self.assertEqual(inventory["size"], len(blob))
        self.assertEqual(inventory["native_ese_catalog"]["decode_status"], "scratch-unavailable")
        self.assert_scratch_fault_reported(payload, path)

    def test_webcache_keeps_its_single_read_digest_when_its_copy_cannot_be_written(self):
        blob = _minimal_ese_database_with_catalog()
        path = self.write(WEBCACHE, blob)
        second_open = mock.patch.object(browser, "safe_browser_file_hashes", side_effect=AssertionError("second open"))
        with self.full_scratch_disk(), second_open:
            rows = list(browser.collect_webcachev01_artifacts(self.root))
        inventory = next(row.details for row in rows if row.artifact_type == "webcachev01-ese-file")
        self.assertEqual(inventory["source_hashes"], {"sha256": hashlib.sha256(blob).hexdigest()})
        self.assertEqual(inventory["ese_page_map"]["analysis_status"], "scratch-unavailable")
        self.assertFalse(inventory["ese_header"]["header_readable"])
        errors = [row for row in rows if row.artifact_type == "collection-error"]
        self.assertEqual([(row.path, row.details["errno"], row.details["scratch_error"]) for row in errors],
                         [(str(path.absolute()), errno.ENOSPC, True)])

    def test_unreadable_webcache_cites_no_digest_from_a_second_open(self):
        path = self.write(WEBCACHE, _minimal_ese_database_with_catalog())
        real_open_content = collection_index.open_content

        def locked(target, *args, **kwargs):
            if Path(target).name == path.name:
                raise PermissionError(errno.EACCES, "locked by the browser", str(target))
            return real_open_content(target, *args, **kwargs)

        second_open = mock.patch.object(browser, "safe_browser_file_hashes", side_effect=AssertionError("second open"))
        with mock.patch.object(collection_index, "open_content", locked), second_open:
            rows = list(browser.collect_webcachev01_artifacts(self.root))
        inventory = next(row.details for row in rows if row.artifact_type == "webcachev01-ese-file")
        self.assertEqual((inventory["source_hashes"]["sha256"], inventory["source_hashes"]["hash_status"]), ("", "unavailable"))
        self.assertNotIn("collection-error", [row.artifact_type for row in rows])

    def test_archive_whose_listing_copy_cannot_be_written_is_not_called_damaged(self):
        image = bytes(16 * 2048) + b"\x01CD001\x01" + bytes(2041)
        path = self.write(("Users", "a", "Documents", "sample.iso"), image)
        real_write_bytes = Path.write_bytes

        def write_bytes(target, data):
            if "rapidtriage-document-" in str(target):
                raise OSError(errno.ENOSPC, "No space left on device", str(target))
            return real_write_bytes(target, data)

        with mock.patch.object(Path, "write_bytes", write_bytes):
            payload = artifacts.run_artifact_collection(self.root, kind="generic-documents", use_cache=False)
        inventory = next(row["details"] for row in payload["artifacts"] if row["artifact_type"] == "archive-file-inventory")
        self.assertEqual(inventory["source_hashes"]["sha256"], hashlib.sha256(image).hexdigest())
        self.assertEqual(inventory["archive_inventory_profile"]["analysis_status"], "scratch-unavailable")
        self.assertNotIn("archive-open-failed", inventory["risk_flags"])
        self.assert_scratch_fault_reported(payload, path)

    def test_large_windows_search_database_copies_only_the_probed_prefix(self):
        blob = _minimal_ese_database_with_catalog()
        whole = blob + bytes(64 * 1024)
        path = self.write(EDB, whole)
        spy = mock.Mock(wraps=search_index.build_edb_inventory_record)
        with mock.patch.object(search_index, "EDB_PROBE_BYTES", len(blob)), \
                mock.patch.object(search_index, "build_edb_inventory_record", spy):
            rows = search_index.build_edb_records(path)
        self.assertEqual(spy.call_args.args[1].copied, len(blob))
        inventory = rows[0].details
        self.assertEqual(inventory["source_hashes"], {"sha256": hashlib.sha256(whole).hexdigest()})
        self.assertEqual(inventory["size"], len(whole))
        page_map = inventory["ese_page_map"]
        self.assertEqual(page_map["file_size"], len(whole))
        self.assertEqual(page_map["page_count_total"], len(whole) // page_map["page_size"])
        self.assertTrue(inventory["ese_header"]["signature_valid"])

    def test_spill_failure_keeps_the_read_in_memory_up_to_the_fallback_bound(self):
        data = os.urandom(64 * 1024)
        path = self.write(("input.bin",), data)
        no_spill = mock.patch.object(tempfile, "TemporaryFile", side_effect=OSError(errno.ENOSPC, "No space left on device"))
        with mock.patch.object(source_bytes, "SPOOL_MEMORY_BYTES", 1024), no_spill:
            with read_source(path) as source:
                self.assertEqual((source.read_bytes(), source.sha256), (data, hashlib.sha256(data).hexdigest()))
            with mock.patch.object(source_bytes, "SCRATCH_FALLBACK_MEMORY_BYTES", 4096), \
                    self.assertRaises(ScratchSpaceError) as raised, read_source(path):
                pass
        self.assertEqual(raised.exception.errno, errno.ENOSPC)

    def test_hive_beyond_the_fallback_bound_is_reported_not_dropped(self):
        blob = build_minimal_registry_hive(datetime.datetime(2024, 1, 2), "SOFTWARE", ["Run"])
        path = self.write(("Windows", "System32", "config", "SOFTWARE"), blob + bytes(64 * 1024))
        no_spill = mock.patch.object(tempfile, "TemporaryFile", side_effect=OSError(errno.ENOSPC, "No space left on device"))
        with mock.patch.object(source_bytes, "SPOOL_MEMORY_BYTES", 1024), \
                mock.patch.object(source_bytes, "SCRATCH_FALLBACK_MEMORY_BYTES", 4096), no_spill:
            rows = list(collect_registry_hive(path))
        self.assertEqual([(row.artifact_type, row.details["errno"], row.details["scratch_error"]) for row in rows],
                         [("collection-error", errno.ENOSPC, True)])

    @unittest.skipUnless(os.name == "posix", "RLIMIT_FSIZE is POSIX")
    def test_file_size_limit_during_collection(self):
        """The reviewer's RLIMIT_FSIZE cases, in a child process: a spill cut short by the limit is
        recalled into memory (the hive's rows are those of an unlimited run), and a Windows.edb whose
        copy is cut short keeps its digest beside an explicit scratch-fault row."""
        script = textwrap.dedent(
            """
            import json, resource, signal, sys
            from collections import Counter
            from datetime import datetime, timezone
            from pathlib import Path
            from rapidtriage.core import artifacts, source_bytes
            from tests.windows_artifact_fixtures import _minimal_ese_database_with_catalog, build_minimal_registry_hive

            root = Path(sys.argv[1])
            hive = root / "hive" / "Windows" / "System32" / "config" / "SOFTWARE"
            hive.parent.mkdir(parents=True)
            blob = build_minimal_registry_hive(datetime(2024, 1, 2, tzinfo=timezone.utc), "SOFTWARE", ["C:\\\\Tools\\\\x.exe", "Run"])
            hive.write_bytes(blob + bytes(4 * 1024 * 1024 - len(blob)))
            edb = root / "edb" / "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb"
            edb.parent.mkdir(parents=True)
            edb.write_bytes(_minimal_ese_database_with_catalog() + bytes(4 * 1024 * 1024))
            source_bytes.SPOOL_MEMORY_BYTES = 1024 * 1024

            def collect(kind, folder):
                rows = artifacts.run_artifact_collection(root / folder, kind=kind, use_cache=False)["artifacts"]
                return [(row["artifact_type"], row["details"].get("source_hashes"), row["details"].get("errno"),
                         row["details"].get("scratch_error")) for row in rows]

            result = {"hive_unlimited": collect("windows-registry", "hive")}
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, resource.RLIM_INFINITY))
            result["hive_limited"] = collect("windows-registry", "hive")
            result["edb_limited"] = collect("windows-search-index", "edb")
            print(json.dumps(result))
            """
        )
        environment = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root)], cwd=REPO, env=environment,
            capture_output=True, text=True, timeout=300, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertTrue(result["hive_unlimited"])
        self.assertEqual(result["hive_limited"], result["hive_unlimited"])
        edb_rows = {row[0]: row for row in result["edb_limited"]}
        self.assertEqual(len(edb_rows["windows-search-edb-file"][1]["sha256"]), 64)
        self.assertEqual(edb_rows["collection-error"][2:], [errno.EFBIG, True])

    @unittest.skipUnless(os.name == "posix", "RLIMIT_FSIZE is POSIX")
    def test_srum_database_past_the_decode_bound_copies_only_the_scanned_prefix(self):
        """The reviewer's 600 MiB SRUDB.dat (sparse) under a 300 MiB file-size limit: its rows are those
        of an unlimited collection, the copy the readers see holds only the scanned prefix, and the
        inventory still states the whole file's size."""
        script = textwrap.dedent(
            """
            import json, resource, signal, struct, sys
            from pathlib import Path
            from unittest import mock
            from rapidtriage.artifacts.windows import execution
            from rapidtriage.core import artifacts

            root = Path(sys.argv[1])
            path = root / "Windows" / "System32" / "sru" / "SRUDB.dat"
            path.parent.mkdir(parents=True)
            header = bytearray(8192)
            struct.pack_into("<I", header, 4, 0x89ABCDEF)
            struct.pack_into("<I", header, 8, 0x620)
            struct.pack_into("<I", header, 236, 8192)
            with path.open("wb") as handle:
                handle.write(bytes(header) + "C:\\\\Users\\\\alice\\\\plan.docx".encode("utf-16-le"))
                handle.truncate(600 * 1024 * 1024)
            probed = []
            real_probe = execution.probe_ese_database

            def probe(target):
                probed.append(Path(target).stat().st_size)
                return real_probe(target)

            def collect():
                with mock.patch.object(execution, "probe_ese_database", probe):
                    rows = artifacts.run_artifact_collection(root, kind="windows-execution", use_cache=False)["artifacts"]
                inventory = next(row["details"] for row in rows if row["artifact_type"] == "srum-database-file")
                return {
                    "types": sorted(row["artifact_type"] for row in rows),
                    "sha256": inventory["source_hashes"]["sha256"],
                    "size": inventory["size"],
                    "validated_size": inventory["native_srudb_validation"]["file_size"],
                    "decode": inventory["native_ese_catalog"]["decode_status"],
                }

            result = {"unlimited": collect()}
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (300 * 1024 * 1024, resource.RLIM_INFINITY))
            result["limited"] = collect()
            result["probed"] = probed
            print(json.dumps(result))
            """
        )
        environment = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root)], cwd=REPO, env=environment,
            capture_output=True, text=True, timeout=300, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(result["limited"], result["unlimited"])
        whole = 600 * 1024 * 1024
        self.assertEqual(result["unlimited"]["size"], whole)
        self.assertEqual(result["unlimited"]["validated_size"], whole)
        self.assertEqual(result["unlimited"]["decode"], "size-bound-skipped")
        self.assertNotIn("collection-error", result["unlimited"]["types"])
        self.assertTrue(result["probed"])
        self.assertTrue(all(size <= ESE_SCAN_READ_SIZE for size in result["probed"]), result["probed"])

    @unittest.skipUnless(os.name == "posix", "RLIMIT_FSIZE is POSIX")
    def test_sqlite_snapshot_copy_cut_short_is_a_scratch_fault(self):
        """A SQLite snapshot copy cut short by the file-size limit (EFBIG) is a scratch fault naming no
        host path, and the sticky-notes collector reports it as one, not as an unreadable database."""
        script = textwrap.dedent(
            """
            import contextlib, json, resource, signal, sqlite3, sys
            from pathlib import Path
            from rapidtriage.core import artifacts
            from rapidtriage.core.collection_index import ScratchSpaceError
            from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot

            root = Path(sys.argv[1])
            notes = root / "Users" / "Alice" / "Packages" / "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe"
            notes.mkdir(parents=True)
            database = notes / "plum.sqlite"
            with contextlib.closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE Note (Text TEXT, IsDeleted INTEGER, CreatedAt INTEGER, UpdatedAt INTEGER)")
                connection.execute("INSERT INTO Note VALUES ('synthetic sticky note', 0, 1710000000, 1710000060)")
                connection.execute("CREATE TABLE Padding (Data BLOB)")
                connection.execute("INSERT INTO Padding VALUES (zeroblob(262144))")
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (65536, resource.RLIM_INFINITY))
            try:
                with open_sqlite_snapshot(database):
                    raised = None
            except Exception as exc:
                raised = [isinstance(exc, ScratchSpaceError), exc.errno, str(exc)]
            rows = artifacts.run_artifact_collection(root, kind="generic-documents", use_cache=False)["artifacts"]
            print(json.dumps({"raised": raised, "rows": [
                [row["artifact_type"], row["details"].get("scratch_error"), row["details"].get("errno")] for row in rows
            ]}))
            """
        )
        environment = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root)], cwd=REPO, env=environment,
            capture_output=True, text=True, timeout=300, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        scratch_fault, error_number, text = result["raised"]
        self.assertEqual((scratch_fault, error_number), (True, errno.EFBIG))
        self.assertNotIn(str(self.root.parent), text)
        self.assertEqual(result["rows"], [["collection-error", True, errno.EFBIG]])

    def test_an_unreadable_sqlite_source_stays_an_evidence_error(self):
        if os.name != "posix" or os.geteuid() == 0:
            self.skipTest("needs POSIX permissions that apply to this user")
        path = self.write(("History.db",), b"SQLite format 3\x00" + bytes(4080))
        path.chmod(0)
        self.addCleanup(path.chmod, 0o600)
        with self.assertRaises(SqliteSnapshotError) as raised, open_sqlite_snapshot(path):
            pass
        self.assertNotIsInstance(raised.exception, ScratchSpaceError)


if __name__ == "__main__":
    unittest.main()
