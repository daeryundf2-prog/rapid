from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import files, run
from rapidtriage.core.native_engines import engine_statuses


@patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"})
class NestedOutputTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "evidence"
        self.root.mkdir()
        (self.root / "input.txt").write_bytes(b"synthetic input")

    def test_unpruned_output_has_lazy_provider_snapshot_and_live_stage_reads(self):
        output = self.root / "results"
        early, late = output / "early.txt", output / "late.txt"
        fingerprint = run.incremental_indexing.build_run_input_fingerprint

        def observe(root, **options):
            early.write_bytes(b"first")
            result = fingerprint(root, **options)
            self.assertIn(early, files.iter_evidence_paths(root))
            self.assertEqual(collect.read_head(early, 5), b"first")
            early.write_bytes(b"replacement")
            late.write_bytes(b"created after the fingerprint")
            self.assertNotIn(late, files.iter_evidence_paths(root))
            with collect.scandir(output) as entries:
                self.assertIn(str(late), [entry.path for entry in entries])
            self.assertIn(late, [Path(d) / name for d, _, names in collect.document_walk(root) for name in names])
            self.assertEqual(collect.read_head(early, 5), b"repla")
            self.assertIsNone(collect.indexed_hashes(early, early.stat()))
            return result

        with patch.object(run.input_proof, "build_run_input_fingerprint", side_effect=observe) as observed:
            run.run_triage_mode(self.root, mode="fraud", output_dir=output, overwrite=True, allow_output_in_evidence=True)
        observed.assert_called_once()
        inventory = json.loads((output / "rapidtriage-files.json").read_bytes())
        self.assertIn(str(late), [row["path"] for row in inventory["inventory"] + inventory["candidates"]])
        audit = json.loads((output / "rapidtriage-run-audit.json").read_bytes())
        statuses = audit["provenance"]["options"]["tool_build"]["native_engines"]
        status = next(status for status in statuses if status["engine"] == "collect")
        self.assertEqual(status["active"], "python")
        self.assertIn("live-output-in-evidence", status["fallback_reason"])
        host = next(status for status in engine_statuses() if status["engine"] == "collect")
        self.assertNotIn("live-output-in-evidence", host["fallback_reason"])

    def check_layout(self, output, *, live):
        def observe(input_root, image_result, **options):
            self.assertEqual(options["live_output"], live)
            index = collect.index_for(input_root.root_path)
            self.assertEqual(index is None, live)
            created = output / "created.txt"
            created.write_bytes(b"synthetic")
            self.assertEqual(created in files.iter_evidence_paths(input_root.root_path), live)
            return {}

        with patch.object(run.pipeline, "_run_triage_stages", side_effect=observe) as stages:
            run.run_triage_mode(self.root, mode="fraud", output_dir=output, overwrite=True, allow_output_in_evidence=True)
        stages.assert_called_once()

    def test_output_equal_to_evidence_root(self):
        self.check_layout(self.root, live=True)

    def test_named_output_is_pruned(self):
        self.check_layout(self.root / "rapidtriage-run-test", live=False)

    def test_output_below_pruned_ancestor_stays_indexed(self):
        self.check_layout(self.root / "rapidtriage-run-parent" / "results", live=False)

    def test_resume_recollects_changed_and_added_files_below_pruned_output(self):
        docs = self.root / "Case" / "Documents"
        docs.mkdir(parents=True)
        unchanged, changed, added = (docs / name for name in ("keep.pdf", "edit.pdf", "new.pdf"))
        unchanged.write_bytes(b"%PDF-1.4 synthetic unchanged")
        changed.write_bytes(b"%PDF-1.4 before")
        output = self.root / "rapidtriage-run-case"
        run.run_triage_mode(self.root, mode="seizure", output_dir=output, read_only=False, overwrite=True, allow_output_in_evidence=True)
        first = json.loads((output / "rapidtriage-files.json").read_bytes())
        changed.write_bytes(b"%PDF-1.4 synthetic replacement bytes")
        added.write_bytes(b"%PDF-1.4 synthetic addition")
        run.run_triage_mode(self.root, mode="seizure", output_dir=output, read_only=False, resume=True, allow_output_in_evidence=True)

        inventory = json.loads((output / "rapidtriage-files.json").read_bytes())
        sizes = {row["path"]: row["size"] for row in inventory["candidates"]}
        for path in (unchanged, changed, added):
            self.assertEqual(sizes.get(str(path)), path.stat().st_size, path.name)
        self.assertEqual(inventory["incremental_delta"]["recollected_candidate_count"], 2)
        for step in (first, inventory):
            self.assertEqual(step["file_exclusions"]["reasons"].get("tool-output-dir"), 1)
            self.assertEqual(step["file_exclusions"]["total"], 0)

    def test_listings_for_a_subroot_created_after_build(self):
        files.enable_evidence_path_cache(self.root)
        self.addCleanup(files.disable_evidence_path_cache, self.root)
        directory = self.root / "new"
        directory.mkdir()
        (directory / "data.pdf").write_bytes(b"%PDF-1.4")
        with collect.scandir(directory) as entries:
            self.assertEqual([Path(entry.path).name for entry in entries], ["data.pdf"])
        self.assertEqual(list(collect.document_walk(directory)), list(os.walk(directory)))

    def test_new_subroot_below_a_replaced_indexed_directory_stays_confined(self):
        indexed = self.root / "indexed"
        indexed.mkdir()
        outside = self.root.parent / "outside"
        (outside / "new").mkdir(parents=True)
        (outside / "new" / "marker").write_bytes(b"synthetic")
        files.enable_evidence_path_cache(self.root)
        self.addCleanup(files.disable_evidence_path_cache, self.root)
        indexed.rmdir()
        try:
            indexed.symlink_to(outside, target_is_directory=True)
        except OSError as exc:
            if getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows directory symlinks require the create-symlink privilege")
            raise
        with collect.scandir(indexed / "new") as entries:
            self.assertEqual(list(entries), [])
        self.assertEqual(list(collect.document_walk(indexed / "new")), [])
