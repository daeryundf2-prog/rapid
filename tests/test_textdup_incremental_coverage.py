import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import GROUP_CATALOG, UNSKIPPABLE_GROUPS


class IncrementalTextCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "input"
        self.root.mkdir()
        self.out = Path(tmp.name) / "output"
        for name, body in zip("abc", ("alpha beta gamma delta", "north south east west", "red green blue yellow")):
            (self.root / f"{name}.txt").write_text(body, encoding="ascii")

    def scan(self, *, resume=True, max_file_count=0, mode="fraud"):
        skip = tuple(g for g, _, _ in GROUP_CATALOG if g != "files" and g not in UNSKIPPABLE_GROUPS)
        with patch.dict(os.environ, RAPIDTRIAGE_TEXTDUP_ENGINE="python"):
            run_triage_mode(self.root, mode=mode, output_dir=self.out, skip_groups=skip,
                            case_db=False, read_only=True, resume=resume, max_file_count=max_file_count)
        return json.loads((self.out / "rapidtriage-files.json").read_bytes())

    def test_delta_rows_have_the_current_times_and_no_evidence_time_range(self):
        os.utime(self.root / "a.txt", (1735700000, 1735700000))
        self.assertIsNone(self.scan(resume=False)["summary"]["newest_modified_at"])
        os.utime(self.root / "a.txt", (1735872800, 1735872800))
        (self.root / "b.txt").unlink()
        merged, whole = self.scan(), self.scan(resume=False)
        rows = {row["name"]: row for row in merged["candidates"]}
        self.assertTrue(rows["a.txt"]["source_file_mtime"].startswith("2025-01-03T02:53:20"))
        self.assertEqual(rows["a.txt"]["incremental_reuse"]["decision"], "recollected-changed-evidence")
        self.assertEqual(rows["c.txt"]["incremental_reuse"]["decision"], "reused-unchanged-evidence")
        for key in ("newest_modified_at", "oldest_modified_at", "source_file_mtime_range"):
            self.assertEqual(merged["summary"][key], whole["summary"][key], key)

    def test_name_of_the_output_folder_selects_no_file(self):
        self.out = self.out.with_name("recycle-results")
        self.scan(resume=False, mode="recovery")
        (self.root / "recycle").mkdir()
        for path in (self.root / "plain.txt", self.root / "recycle" / "gone.txt"):
            path.write_text("new text", encoding="ascii")
        self.assertEqual([row["name"] for row in self.scan(mode="recovery")["candidates"]], ["gone.txt"])

    def check_report(self, result, status):
        manifest = result["duplicate_content_manifest"]
        assessment = result["duplicate_detection_assessment"]
        plan = assessment["duplicate_content_report_grade_validation_plan"]
        slot = next(row for row in plan["ready_slots"] + plan["blocking_slots"]
                    if row["slot_id"] == "fuzzy-text-candidate-grouping")
        self.assertEqual(slot["status"], status)
        coverage = manifest["fuzzy_text_comparison_coverage"]
        self.assertEqual(coverage, plan["fuzzy_text_comparison_coverage"])
        digest = hashlib.sha256(json.dumps(coverage, sort_keys=True).encode()).hexdigest()
        self.assertEqual(slot["evidence_hash"], digest)
        self.assertEqual(manifest["fuzzy_text_comparison_coverage_hash"], digest)
        self.assertEqual(plan["duplicate_content_manifest_hash"], manifest["manifest_hash"])
        self.assertEqual(assessment["duplicate_content_manifest"], manifest)
        return coverage

    def test_delta_and_unchanged_replay_disclose_missing_cross_scope_pairs(self):
        self.scan(resume=False)
        (self.root / "b.txt").write_bytes((self.root / "a.txt").read_bytes())
        changed = self.scan()
        coverage = self.check_report(changed, "blocked")
        scope = coverage["comparison_scope"]
        self.assertEqual(coverage["evaluated_pair_count"], 0)
        self.assertEqual(scope["current_candidate_count"], 3)
        self.assertEqual(scope["source"]["relative_paths"], ["b.txt"])
        self.assertEqual(scope["source"]["input_fingerprint"], changed["stage_reuse"]["input_fingerprint"])
        self.assertEqual(self.check_report(self.scan(), "blocked"), coverage)

        fresh = self.scan(resume=False)
        self.assertEqual(self.check_report(fresh, "ready")["evaluated_pair_count"], 3)
        self.assertEqual(fresh["duplicate_content_manifest"]["fuzzy_text_group_count"], 1)

    def test_delta_duplicate_paths_and_fingerprints_match_fresh_scan(self):
        self.scan(resume=False)
        for name in ("a.txt", "b.txt"):
            (self.root / name).write_text("matching synthetic delta text", encoding="ascii")
        delta = self.scan()
        representative = self.root.resolve() / "a.txt"
        expected_paths = [str(representative), str(self.root.resolve() / "b.txt")]
        for key in ("duplicate_content_groups", "fuzzy_text_duplicate_groups"):
            with self.subTest(group=key):
                self.assertEqual(delta[key][0]["paths"], expected_paths)
                self.assertEqual(delta[key][0]["representative_path"], str(representative))
        (self.root / "extra.pdf").write_bytes(b"%PDF-1.4")
        self.scan()
        self.assertTrue(Path(delta["fuzzy_text_duplicate_groups"][0]["representative_path"]).is_file())
        fresh = self.scan(resume=False)
        for key in ("duplicate_content_groups", "fuzzy_text_duplicate_groups"):
            self.assertEqual(delta[key], fresh[key])
        for key in ("groups", "fuzzy_text_groups", "group_head_hash", "fuzzy_text_group_head_hash"):
            self.assertEqual(delta["duplicate_content_manifest"][key], fresh["duplicate_content_manifest"][key])

    def test_successive_deletions_keep_the_original_comparison_snapshot(self):
        (self.root / "b.txt").write_bytes((self.root / "a.txt").read_bytes())
        original = self.scan(resume=False)
        source_fp = original["stage_reuse"]["input_fingerprint"]
        previous_hash = original["duplicate_content_manifest"]["manifest_hash"]
        for count, name in ((2, "b.txt"), (1, "c.txt")):
            (self.root / name).unlink()
            result = self.scan()
            coverage = self.check_report(result, "blocked")
            self.assertEqual(coverage["evaluated_pair_count"], 3)
            scope = coverage["comparison_scope"]
            self.assertEqual(scope["source"]["kind"], "full-scan")
            self.assertEqual(scope["source"]["input_fingerprint"], source_fp)
            self.assertEqual(scope["current_input_fingerprint"], result["stage_reuse"]["input_fingerprint"])
            self.assertEqual(scope["current_candidate_count"], count)
            self.assertTrue(scope["reused_result"])
            digest = result["duplicate_content_manifest"]["manifest_hash"]
            self.assertNotEqual(digest, previous_hash)
            previous_hash = digest

    def test_legacy_delta_reuse_with_unknown_source_is_blocked(self):
        result = self.scan(resume=False)
        # WHY: The legacy files format marked a delta at the top level and omitted its comparison scope.
        result["incremental_delta"] = {"mode": "delta-merged", "scope_file_count": 0}
        (self.out / "rapidtriage-files.json").write_text(json.dumps(result), encoding="utf-8")
        coverage = self.check_report(self.scan(), "blocked")
        self.assertEqual(coverage["comparison_scope"]["source"]["kind"], "unknown")
        self.assertIsNone(coverage["comparison_scope"]["source"]["input_fingerprint"])

    def test_delta_including_every_current_candidate_can_be_ready(self):
        self.scan(resume=False)
        for path in self.root.glob("*.txt"):
            path.write_text("new synthetic content for all", encoding="ascii")
        result = self.scan()
        coverage = self.check_report(result, "ready")
        self.assertEqual(coverage["evaluated_pair_count"], 3)
        self.assertEqual(coverage["comparison_scope"]["source"]["relative_paths"], ["a.txt", "b.txt", "c.txt"])

    def test_previous_collection_limit_rescans_newly_visible_candidate(self):
        initial = self.scan(resume=False, max_file_count=2)
        collected = [Path(row["path"]) for row in initial["candidates"]]
        skipped, = {path.resolve() for path in self.root.glob("*.txt")} - set(collected)
        collected[0].unlink()
        collected[1].write_bytes(skipped.read_bytes())

        resumed = self.scan(max_file_count=2)
        fresh = self.scan(resume=False, max_file_count=2)
        self.assertEqual({row["path"] for row in resumed["candidates"]}, {row["path"] for row in fresh["candidates"]})
        self.assertEqual(resumed["fuzzy_text_duplicate_groups"], fresh["fuzzy_text_duplicate_groups"])
        self.assertEqual(resumed["fuzzy_text_duplicate_groups"][0]["file_count"], 2)
        for scan in (resumed, fresh):
            self.assertEqual(self.check_report(scan, "ready")["evaluated_pair_count"], 1)

    def test_unchanged_input_rebuilds_files_with_old_coverage_binding(self):
        from rapidtriage.core import run

        bind = run.incremental_indexing.build_stage_reuse_binding

        def old_binding(*, options, **kwargs):
            options = {key: value for key, value in options.items() if key != "fuzzy_comparison_version"}
            return bind(options=options, **kwargs)

        (self.root / "b.txt").write_bytes((self.root / "a.txt").read_bytes())
        with patch.object(run.stage_reuse, "build_stage_reuse_binding", old_binding):
            stale = self.scan(resume=False)
        stale["fuzzy_text_duplicate_groups"] = []
        (self.out / "rapidtriage-files.json").write_text(json.dumps(stale), encoding="utf-8")
        self.assertEqual(self.scan()["fuzzy_text_duplicate_groups"][0]["file_count"], 2)

    def test_delta_at_exact_collection_limit_matches_fresh_scan(self):
        (self.root / "c.txt").unlink()
        self.scan(resume=False, max_file_count=2)
        self._change_text_pair_and_check_resume(max_file_count=2)

    def test_delta_reusing_only_ineligible_rows_matches_fresh_scan(self):
        (self.root / "c.txt").write_text("single_token", encoding="ascii")
        (self.root / "stable.pdf").write_bytes(b"%PDF-1.4 sample")
        self.scan(resume=False)
        self._change_text_pair_and_check_resume()

    def _change_text_pair_and_check_resume(self, *, max_file_count=0):
        for name in ("a.txt", "b.txt"):
            (self.root / name).write_text("modified synthetic text pair", encoding="ascii")
        resumed = self.scan(max_file_count=max_file_count)
        fresh = self.scan(resume=False, max_file_count=max_file_count)
        for scan in (resumed, fresh):
            self.assertEqual(self.check_report(scan, "ready")["evaluated_pair_count"], 1)
            self.assertEqual(scan["fuzzy_text_duplicate_groups"][0]["file_count"], 2)
        self.assertTrue(resumed["duplicate_content_manifest"]["fuzzy_text_comparison_coverage"]
                        ["comparison_scope"]["covers_current_candidates"])

    def test_reused_failed_comparison_keeps_the_read_gap(self):
        from rapidtriage.core import files

        read = files.normalized_text_for_duplicate_candidate

        def transient_error(path, **options):
            if path.name == "a.txt":
                raise PermissionError("synthetic read failure")
            return read(path, **options)

        with patch.object(files.text_duplicates, "normalized_text_for_duplicate_candidate", transient_error):
            initial = self.scan(resume=False)
        coverage = self.check_report(initial, "blocked")
        self.assertEqual(coverage["read_error_file_count"], 1)
        self.assertEqual(self.check_report(self.scan(), "blocked"), coverage)
        self.assertEqual(self.check_report(self.scan(resume=False), "ready")["read_error_file_count"], 0)
