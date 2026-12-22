import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import collect_engine, files
from rapidtriage.core import collection_index as collect


class OpenIdentityTests(unittest.TestCase):
    def exercise(self, engine, replacement):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            root = work / "evidence"
            root.mkdir()
            path = root / "source.pdf"
            path.write_bytes(b"one")
            other = work / "replacement"
            other.write_bytes(b"two")
            index = collect.CollectionIndex(root)
            self.addCleanup(index.close)
            with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", collect_engine.ENGINE_ENV: engine}):
                native = collect_engine.selected_module()
            if engine == "rust" and native is None:
                if os.getenv("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                    self.fail("rapid-collect was requested but could not be loaded")
                self.skipTest("rapid-collect not built")

            def scan(jobs, workers):
                path.rename(work / "original")
                if replacement == "file":
                    other.rename(path)
                else:
                    path.symlink_to(other)
                return native.scan_files(jobs, workers) if native else [collect._scan_file(job) for job in jobs]

            walker = native.list_entries if native else lambda paths, _: [collect._list_dir(p) for p in paths]
            with patch.object(collect.index, "selected_module", return_value=SimpleNamespace(list_entries=walker, scan_files=scan)):
                index.build(lambda _: False, scan_root=root, known_good_limit=-1,
                            media_hashes=False, files_enabled=True, scratch_dir=None)
            collect.publish(index)
            self.addCleanup(collect.remove, root)
            record = index.content[str(path)]
            self.assertIsNone(record.hashes)
            self.assertEqual(index.prefix(record, 3), b"")
            for read in (lambda: collect.read_head(path, 3), lambda: collect.magic_head(path),
                         lambda: collect.indexed_hashes(path, path.stat())):
                with self.assertRaisesRegex(OSError, "changed during collection"):
                    read()
            candidates, _ = files.scan_file_candidates(
                root, categories=files.ALL_FILE_CATEGORIES, name_contains=(), path_contains=(),
                extensions=(), modified_after=None, modified_before=None, limit=0,
            )
            payloads = [{} for _ in candidates]
            files.apply_file_signature_profile(candidates, payloads)
            self.assertEqual(payloads[0]["file_signature"]["error"], "ChangedDuringCollectionError")

    def test_python_opened_inode_matches_enumeration(self):
        self.exercise("python", "file")

    def test_rust_opened_inode_matches_enumeration(self):
        self.exercise("rust", "file")

    @unittest.skipIf(os.name == "nt", "requires unprivileged symlink creation")
    def test_python_rejects_substituted_symlink(self):
        self.exercise("python", "link")

    @unittest.skipIf(os.name == "nt", "requires unprivileged symlink creation")
    def test_rust_rejects_substituted_symlink(self):
        self.exercise("rust", "link")
