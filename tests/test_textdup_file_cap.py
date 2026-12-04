import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import files
from tests.textdup_synthetic import corpus_candidates


class TextdupFileCapTests(unittest.TestCase):
    def test_short_files_do_not_exhaust_the_file_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(201):
                (root / f"{i}.txt").write_text("x", encoding="ascii")
            candidates = corpus_candidates(root)
            for cap in (200, 201):
                with self.subTest(cap=cap):
                    stats = {}
                    files.build_fuzzy_text_duplicate_groups(candidates, max_files=cap, stats=stats)
                    self.assertEqual(stats["truncation_reasons"], [])
                    self.assertEqual(stats["compared_text_file_count"], 0)
                    self.assertEqual(stats["skipped_cap_file_count"], 0)

    def test_discloses_number_of_files_skipped_at_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(4):
                (root / f"{i}.txt").write_text(f"synthetic event record {i}", encoding="ascii")
            stats = {}
            files.build_fuzzy_text_duplicate_groups(corpus_candidates(root), max_files=1, stats=stats)
            self.assertEqual(stats["truncation_reasons"], ["max_files"])
            self.assertEqual(stats["skipped_cap_file_count"], 3)
