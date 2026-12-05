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
        with self.assertRaises(SqliteSnapshotError), open_sqlite_snapshot(self.input):
            pass
        # WHY: An evidence input that fits the memory spool needs no scratch space at all.
        with read_source(self.input) as source:
            self.assertEqual(source.read_bytes(), b"synthetic evidence")
        self.assertEqual(list(self.inside.iterdir()), [])

    def test_outside_a_rooted_collection_the_platform_default_applies(self):
        self.assertIsNone(collection_index.scratch_for(self.input))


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


if __name__ == "__main__":
    unittest.main()
