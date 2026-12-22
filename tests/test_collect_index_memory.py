import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files


class CollectionIndexMemoryTests(unittest.TestCase):
    def test_build_defers_paths_and_reuses_listing_metadata(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}):
            root = Path(tmp)
            for name in ("first.txt", "second.txt", "third.txt"):
                (root / name).write_bytes(b"example")
            with patch.object(files.evidence_paths, "_SnapshotPath", wraps=files._SnapshotPath) as path_factory:
                files.enable_evidence_path_cache(root)
                try:
                    path_factory.assert_not_called()
                    self.assertFalse(files._EVIDENCE_STAT_MEMO)
                    first = next(iter(files.iter_evidence_paths(root)))
                    self.assertEqual(path_factory.call_count, 1)
                    self.assertEqual(first.stat().st_size, 7)
                    self.assertEqual(first.lstat().st_size, 7)
                    self.assertFalse(files._EVIDENCE_STAT_MEMO)
                finally:
                    files.disable_evidence_path_cache(root)
