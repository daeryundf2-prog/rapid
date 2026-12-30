import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files


@patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
class SortedEvidencePathsTests(unittest.TestCase):
    def test_indexed_file_walk_matches_main_order_pruning_and_link_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for name in ("z", "a", "rapidtriage-run-old"):
                (root / name).mkdir()
                (root / name / "data").touch()
            sample = root / "root-file"
            sample.touch()
            expected = [sample, root / "z/data", root / "a/data"]
            if os.name != "nt":
                (root / "file-alias").symlink_to(sample)
                (root / "directory-alias").symlink_to(root / "z", target_is_directory=True)
                expected.insert(0, root / "file-alias")
            self.assertEqual(list(files.iter_evidence_files(root)), expected)
            for engine in ("python", "rust"):
                with self.subTest(engine=engine), patch.dict(os.environ, {"RAPIDTRIAGE_COLLECT_ENGINE": engine}):
                    files.enable_evidence_path_cache(root)
                    try:
                        with patch.object(os, "scandir", side_effect=AssertionError("reopened the evidence tree")):
                            self.assertEqual(list(files.iter_evidence_files(root)), expected)
                            self.assertEqual(list(files.sorted_evidence_files(root)), sorted(expected))
                            sample.unlink()
                            self.assertNotIn(sample, files.sorted_evidence_files(root))
                            sample.touch()
                    finally:
                        files.disable_evidence_path_cache(root)
