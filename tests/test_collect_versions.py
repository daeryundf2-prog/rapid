import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.filesystem import file_hashes, read_prefix
from rapidtriage.core import collect_engine, collection_index, files, hash_cache
from rapidtriage.core.run.incremental_indexing import build_run_input_fingerprint


class CollectionVersionTests(unittest.TestCase):
    def exercise(self, engine, *, edit_before_scan):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": engine,
        }):
            root = Path(tmp).resolve()
            edited, removed = root / "edited.pdf", root / "removed.pdf"
            edited.write_bytes(b"old")
            removed.write_bytes(b"remove")
            native = collect_engine.selected_module()
            if engine == "rust" and native is None:
                if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                    self.fail("native collection engine required")
                self.skipTest("native collection engine unavailable")

            def mutate():
                edited.write_bytes(b"new version")
                removed.unlink()

            class Backend:
                def list_entries(self, batch, workers):
                    if native:
                        return native.list_entries(batch, workers)
                    return [collection_index._list_dir(path) for path in batch]

                def scan_files(self, jobs, workers):
                    if edit_before_scan:
                        mutate()
                    if native:
                        return native.scan_files(jobs, workers)
                    return [collection_index._scan_file(job) for job in jobs]

            with patch.object(collection_index.index, "selected_module", return_value=Backend()):
                files.enable_evidence_path_cache(root, prefetch_hashes=False)
            try:
                if not edit_before_scan:
                    # Populate the independent global hash cache before modifying the source.
                    hash_cache.compute_hashes_cached(edited)
                    retained = next(path for path in files.sorted_evidence_paths(root, files_only=True) if path == removed)
                    mutate()
                    self.assertFalse(retained.exists())
                result = files.run_files_scan(root, categories=files.ALL_FILE_CATEGORIES)
                rows = result["candidates"]
                self.assertEqual([row["name"] for row in rows], [edited.name])
                self.assertEqual(rows[0].get("collection_error"), "changed during collection")
                self.assertFalse(rows[0].get("hashes"))
                self.assertEqual(rows[0]["file_signature"]["status"], "read-error")
                self.assertEqual(read_prefix(edited, 12), b"")
                self.assertEqual(file_hashes(edited), {})
                self.assertEqual(read_prefix(removed, 12), b"")
                self.assertEqual(file_hashes(removed), {})
                with self.assertRaisesRegex(OSError, "changed during collection"):
                    hash_cache.compute_hashes_cached(edited)
                fingerprint = build_run_input_fingerprint(root)
                self.assertEqual(fingerprint["summary"]["content_hash_error_count"], 1)
                entry, = fingerprint["files"]
                self.assertEqual(entry["relative_path"], edited.name)
                self.assertEqual(entry["collection_error"], "changed during collection")
                self.assertEqual(entry["hash_status"], "error")
                self.assertIsNone(entry["sha256"])
                self.assertNotIn(removed, files.iter_evidence_paths(root))
                self.assertNotIn(removed, files.sorted_evidence_paths(root, files_only=True))
                self.assertNotIn(removed.name, next(collection_index.document_walk(root))[2])
            finally:
                files.disable_evidence_path_cache(root)

    def test_current_prefix_refuses_changed_prefetched_file(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
            root = Path(tmp)
            path = root / "complete.txt"
            path.write_bytes(b"first")
            files.enable_evidence_path_cache(root)
            try:
                path.write_bytes(b"second version")
                self.assertEqual(read_prefix(path, 4), b"")
                self.assertEqual(file_hashes(path), {})
                self.assertEqual(collection_index.collection_error_for(path), "changed during collection")
            finally:
                files.disable_evidence_path_cache(root)

    def test_edit_and_deletion_between_listing_and_scan(self):
        for engine in ("python", "rust"):
            with self.subTest(engine=engine):
                self.exercise(engine, edit_before_scan=True)

    def test_edit_and_deletion_after_publication(self):
        for engine in ("python", "rust"):
            with self.subTest(engine=engine):
                self.exercise(engine, edit_before_scan=False)
