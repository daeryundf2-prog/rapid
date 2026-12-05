"""Private copies of evidence never land in a temporary directory inside the evidence root."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import collection_index, files
from rapidtriage.core.source_bytes import read_source, source_copy
from rapidtriage.core.sqlite_snapshot import SqliteSnapshotError, open_sqlite_snapshot


class EvidenceScratchTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        base = Path(holder.name).resolve()
        self.root = base / "evidence"
        self.inside = self.root / "Windows" / "Temp"  # %TEMP% when a live C:\ is the evidence
        self.inside.mkdir(parents=True)
        self.outside = base / "scratch"
        self.outside.mkdir()
        self.input = self.root / "input.bin"
        self.input.write_bytes(b"synthetic evidence")
        environment = {"TMPDIR": str(self.inside), "TEMP": str(self.inside), "TMP": str(self.inside)}
        for patcher in (mock.patch.dict(os.environ, environment), mock.patch.object(tempfile, "tempdir", str(self.inside))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def collect(self):
        files.enable_evidence_path_cache(self.root)
        self.addCleanup(files.disable_evidence_path_cache, self.root)

    def test_copies_and_spools_go_to_the_directory_chosen_outside_the_root(self):
        self.collect()
        spooled = mock.Mock(wraps=tempfile.SpooledTemporaryFile)
        with mock.patch.object(collection_index, "scratch_directory", return_value=self.outside) as choose:
            with source_copy(self.input) as (staged, _hashes):
                self.assertTrue(staged.is_relative_to(self.outside), staged)
            with mock.patch.object(tempfile, "SpooledTemporaryFile", spooled), read_source(self.input) as source:
                self.assertEqual(source.read_bytes(), b"synthetic evidence")
        self.assertEqual(spooled.call_args.kwargs["dir"], str(self.outside))
        self.assertEqual(choose.call_args.args[0], self.root)
        self.assertEqual(list(self.inside.iterdir()), [])

    def test_the_real_choice_skips_temporary_directories_on_the_evidence(self):
        self.collect()
        chosen = collection_index.scratch_for(self.input)
        self.assertIsNotNone(chosen)
        self.assertFalse(Path(chosen).resolve().is_relative_to(self.root), chosen)

    def test_without_a_directory_outside_the_root_nothing_is_written_inside(self):
        self.collect()
        with mock.patch.object(collection_index, "scratch_directory", return_value=None):
            with self.assertRaises(OSError), source_copy(self.input):
                pass
            with self.assertRaises(SqliteSnapshotError), open_sqlite_snapshot(self.input):
                pass
        self.assertEqual(list(self.inside.iterdir()), [])

    def test_outside_a_rooted_collection_the_platform_default_applies(self):
        self.assertIsNone(collection_index.scratch_for(self.input))


if __name__ == "__main__":
    unittest.main()
