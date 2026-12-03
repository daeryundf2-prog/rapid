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

    def check_coverage(self, scan, status):
        manifest = scan["duplicate_content_manifest"]
        plan = scan["duplicate_detection_assessment"]["duplicate_content_report_grade_validation_plan"]
        slot = next(row for row in plan["blocking_slots"] + plan["ready_slots"]
                    if row["slot_id"] == "fuzzy-text-candidate-grouping")
        self.assertEqual(slot["status"], status)
        self.assertEqual(slot["evidence_hash"], manifest["fuzzy_text_comparison_coverage_hash"])
        self.assertEqual(plan["fuzzy_text_comparison_coverage"], manifest["fuzzy_text_comparison_coverage"])
        return manifest["fuzzy_text_comparison_coverage"], (manifest["manifest_hash"], plan["validation_plan_hash"])

    def test_failed_read_changes_standalone_coverage(self):
        body = "synthetic sample record"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text(body, encoding="ascii")
            b = root / "b.txt"
            b.write_text("s" * len(body), encoding="ascii")
            read = files.normalized_text_for_duplicate_candidate

            def fail_one(path, **options):
                if path.name == b.name:
                    raise PermissionError("synthetic read failure")
                return read(path, **options)

            with patch.object(files, "normalized_text_for_duplicate_candidate", fail_one):
                failed = files.run_files_scan(root)
            single_token = files.run_files_scan(root)
            b.write_text(body, encoding="ascii")
            readable = files.run_files_scan(root)

        failed_coverage, failed_hashes = self.check_coverage(failed, "blocked")
        single_coverage, single_hashes = self.check_coverage(single_token, "ready")
        self.assertEqual(failed_coverage["read_error_file_count"], 1)
        self.assertIn("read_error", failed_coverage["truncation_reasons"])
        self.assertEqual(single_coverage["evaluated_pair_count"], failed_coverage["evaluated_pair_count"])
        self.assertTrue(all(a != b for a, b in zip(failed_hashes, single_hashes)))
        self.assertEqual(self.check_coverage(readable, "ready")[0]["evaluated_pair_count"], 1)

    def test_collection_limit_changes_standalone_coverage_only_for_unexamined_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("a.txt", "b.txt", "c.txt"):
                (root / name).write_text("synthetic sample record", encoding="ascii")
            limited = files.run_files_scan(root, limit=1)
            kept = limited["candidates"][0]["name"]
            for path in root.iterdir():
                if path.name != kept:
                    path.unlink()
            complete = files.run_files_scan(root, limit=1)
            # Any entry after this single candidate is excluded by the cap but
            # only text-sized files with a supported suffix can affect this slot.
            nested = root / "nontext"
            nested.mkdir()
            for name in ("d.pdf", "e.pdf", "f.pdf"):
                (nested / name).write_bytes(b"%PDF sample")
            nontext = files.run_files_scan(root, limit=1, extensions=[".txt"])

        limited_coverage, limited_hashes = self.check_coverage(limited, "blocked")
        complete_coverage, complete_hashes = self.check_coverage(complete, "ready")
        self.assertEqual(limited_coverage["collection_limit_unexamined_text_file_count"], 2)
        self.assertIn("collection_limit", limited_coverage["truncation_reasons"])
        self.assertEqual(complete_coverage["collection_limit_unexamined_text_file_count"], 0)
        self.assertTrue(all(a != b for a, b in zip(limited_hashes, complete_hashes)))
        nontext_coverage, _ = self.check_coverage(nontext, "ready")
        self.assertEqual(nontext_coverage["collection_limit_excluded_file_count"], 3)
        self.assertEqual(nontext_coverage["collection_limit_unexamined_text_file_count"], 0)

    def test_collection_limit_records_unexamined_sidecar_text(self):
        sidecar = files.SidecarFile(
            relative_path="listed.txt", size=42, modified_at=None, source_id=files.LONG_PATH_SOURCE_ID,
            inode=None, content_path=None, sha256=None, timestamps={}, name_lossy=False,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "first.txt").write_text("synthetic sample record", encoding="ascii")
            with patch.object(files, "extraction_stage_for_root", return_value=root), patch.object(
                files, "iter_extraction_sidecar_files", return_value=[sidecar],
            ):
                limited = files.run_files_scan(root, limit=1)
        coverage, _ = self.check_coverage(limited, "blocked")
        self.assertEqual(coverage["collection_limit_unexamined_text_file_count"], 1)
