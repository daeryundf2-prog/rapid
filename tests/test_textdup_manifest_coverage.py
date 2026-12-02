import hashlib
import json
import os
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import files


class TextdupManifestCoverageTests(unittest.TestCase):
    def test_zero_candidates_discloses_skipped_and_completed_comparisons(self):
        body = "abcdefgh ijklmnop qrstuvwx"
        scans = []
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"RAPIDTRIAGE_TEXTDUP_ENGINE": "python"}):
            root = Path(tmp)
            (root / "a.txt").write_text(body, encoding="ascii")
            (root / "b.txt").write_text(body[::-1], encoding="ascii")
            for budget in (0, 2 * len(body)):
                compare = partial(files.build_fuzzy_text_duplicate_groups, ratio_char_budget=budget)
                with patch.object(files, "build_fuzzy_text_duplicate_groups", compare):
                    scans.append(files.run_files_scan(root))

        skipped, complete = (scan["duplicate_content_manifest"] for scan in scans)
        self.assertEqual(skipped["fuzzy_text_groups"], [])
        self.assertEqual(complete["fuzzy_text_groups"], [])
        for field in ("group_head_hash", "fuzzy_text_group_head_hash"):
            self.assertEqual(skipped[field], complete[field])
        self.assertNotEqual(skipped["manifest_hash"], complete["manifest_hash"])
        plans = [scan["duplicate_detection_assessment"]["duplicate_content_report_grade_validation_plan"] for scan in scans]
        self.assertNotEqual(plans[0]["validation_plan_hash"], plans[1]["validation_plan_hash"])

        for evaluated, (manifest, plan) in enumerate(zip((skipped, complete), plans)):
            with self.subTest(evaluated=evaluated):
                coverage = manifest["fuzzy_text_comparison_coverage"]
                coverage_hash = hashlib.sha256(json.dumps(coverage, sort_keys=True).encode()).hexdigest()
                self.assertEqual(manifest["fuzzy_text_comparison_coverage_hash"], coverage_hash)
                self.assertEqual(plan["fuzzy_text_comparison_coverage_hash"], coverage_hash)
                self.assertEqual(plan["fuzzy_text_comparison_coverage"], coverage)
                self.assertEqual(coverage["candidate_pair_count"], 1)
                self.assertEqual(coverage["evaluated_pair_count"], evaluated)
                self.assertEqual(coverage["ratio_char_budget"], 2 * len(body) * evaluated)
                self.assertEqual(coverage["ratio_pair_count"], evaluated)
                self.assertEqual(coverage["budget_skipped_pair_count"], 1 - evaluated)
                self.assertEqual(coverage["truncation_reasons"], [] if evaluated else ["ratio_char_budget"])
                slots = plan["ready_slots"] if evaluated else plan["blocking_slots"]
                slot = next(slot for slot in slots if slot["slot_id"] == "fuzzy-text-candidate-grouping")
                self.assertEqual(slot["status"], "ready" if evaluated else "blocked")
                self.assertEqual(slot["evidence_hash"], coverage_hash)
