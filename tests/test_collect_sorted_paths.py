import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files


@patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
class SortedEvidencePathsTests(unittest.TestCase):
    def test_shared_full_root_views_match_the_walk_and_expire_with_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            child = root / "sub"
            child.mkdir()
            (child / "one.txt").touch()
            (root / "two.txt").touch()
            expected = sorted(files.iter_evidence_paths(root), key=lambda path: str(path).lower())
            files.enable_evidence_path_cache()
            try:
                list(files.iter_evidence_paths(root))
                all_paths = files.sorted_evidence_paths(root)
                just_files = files.sorted_evidence_paths(root, files_only=True)
                self.assertEqual(list(all_paths), expected)
                self.assertEqual(list(just_files), [path for path in expected if path.is_file()])
                self.assertIs(files.sorted_evidence_paths(root), all_paths)
                self.assertIs(files.sorted_evidence_paths(root, files_only=True), just_files)
                self.assertEqual(list(files.sorted_evidence_paths(child)), [child / "one.txt"])
            finally:
                files.disable_evidence_path_cache()
            new_path = root / "new.txt"
            new_path.touch()
            self.assertIn(new_path, files.sorted_evidence_paths(root, files_only=True))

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
                            self.assertEqual(files.sorted_evidence_files(root), sorted(expected))
                            sample.unlink()
                            self.assertNotIn(sample, files.sorted_evidence_files(root))
                            sample.touch()
                    finally:
                        files.disable_evidence_path_cache(root)

    def test_case_ties_retain_walk_order_for_both_views(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Supply both spellings even on a case-insensitive filesystem.
            paths = [root / name for name in ("z", "a", "A")]
            for path in paths:
                path.touch()
            entries = [(path, path.relative_to(root)) for path in paths]
            with patch.object(files.evidence_paths, "_walk_evidence_paths", return_value=entries):
                files.enable_evidence_path_cache()
                try:
                    list(files.iter_evidence_paths(root))
                    for files_only in (False, True):
                        actual = files.sorted_evidence_paths(root, files_only=files_only)
                        self.assertEqual([path.name for path in actual], ["a", "A", "z"])
                finally:
                    files.disable_evidence_path_cache()
