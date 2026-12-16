"""The files result, run audit, and replay agree on the text comparison that produced the result."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import native_engines, textdup_engine
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import GROUP_CATALOG, UNSKIPPABLE_GROUPS


class TextdupRunReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "input"
        self.root.mkdir()
        self.out = Path(temp.name) / "output"
        self.module = ModuleType("synthetic_textdup")
        self.module.near_duplicate_pairs = Mock(side_effect=RuntimeError("synthetic rejection"))
        loader = patch.object(textdup_engine, "load_textdup_extension", return_value=(self.module, ""))
        loader.start()
        self.addCleanup(loader.stop)

    def write_texts(self, count):
        for index in range(count):
            (self.root / f"{index}.txt").write_text(f"alpha beta gamma delta {index}", encoding="utf-8")

    def scan(self, engine, *, resume=False):
        skip = tuple(group for group, _, _ in GROUP_CATALOG if group != "files" and group not in UNSKIPPABLE_GROUPS)
        with patch.dict(os.environ, {textdup_engine.ENGINE_ENV: engine}):
            run_triage_mode(
                self.root, mode="fraud", output_dir=self.out, skip_groups=skip,
                case_db=False, read_only=True, resume=resume,
            )
        files = json.loads((self.out / "rapidtriage-files.json").read_text(encoding="utf-8"))
        audit = json.loads((self.out / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
        options = audit["provenance"]["options"]
        entry = next(row for row in options["tool_build"]["native_engines"] if row["engine"] == "textdup")
        return files["summary"]["fuzzy_text_duplicate_profile"], entry, options["reused_outputs"]

    def test_runtime_fallback_uses_python_in_audit_and_replay(self):
        self.write_texts(2)
        profile, entry, _ = self.scan("auto")
        self.module.near_duplicate_pairs.assert_called_once()
        self.assertEqual(profile["engine"], "python")
        self.assertEqual((entry["selected"], entry["executed"]), ("rust", "python"))
        self.assertEqual(entry["executed_fallback_reason"], "rust-failed: RuntimeError: synthetic rejection")
        self.assertEqual(replay_engine_differences([entry], [{"engine": "textdup", "active": "python"}]), [])
        differences = replay_engine_differences([entry], [{"engine": "textdup", "active": "rust"}])
        self.assertEqual(len(differences), 1)
        self.assertIn("사용 엔진 기록 python, 현재 rust", differences[0])

    def test_resume_preserves_the_engine_of_the_reused_files(self):
        self.write_texts(2)
        profile, original, _ = self.scan("python")
        resumed, entry, reused = self.scan("rust", resume=True)
        self.assertIn("files", reused)
        self.assertEqual(profile, resumed)
        self.module.near_duplicate_pairs.assert_not_called()
        self.assertEqual((entry["selected"], entry["executed"]), ("rust", "python"))
        self.assertEqual((original["execution_source"], entry["execution_source"]), ("files-profile", "reused-files-profile"))
        self.assertEqual(replay_engine_differences([entry], [{"engine": "textdup", "active": "python"}]), [])

    def test_no_input_pair_has_no_engine_to_compare_in_replay(self):
        self.write_texts(1)
        profile, entry, _ = self.scan("rust")
        self.assertIsNone(profile["engine"])
        self.module.near_duplicate_pairs.assert_not_called()
        self.assertEqual((entry["selected"], entry["executed"]), ("rust", None))
        self.assertEqual(replay_engine_differences([entry], [{"engine": "textdup", "active": "python"}]), [])

    def test_replay_of_reused_rust_results_compares_the_producing_build(self):
        self.write_texts(2)
        self.module.near_duplicate_pairs = Mock(return_value=([(0, 1)], 0, 0, 0, 0, 0, 0))
        producer, replacement = "a" * 64, "b" * 64
        with patch.dict(native_engines._loaded_sha256, {self.module: producer}):
            profile, fresh, _ = self.scan("rust")
        with patch.dict(native_engines._loaded_sha256, {self.module: replacement}):
            reused_profile, resumed, reused = self.scan("rust", resume=True)
        self.assertIn("files", reused)
        self.module.near_duplicate_pairs.assert_called_once()
        for receipt in (fresh, resumed):
            matching = {"engine": "textdup", "active": "rust", "sha256": producer}
            self.assertEqual(replay_engine_differences([receipt], [matching]), [])
            differences = replay_engine_differences([receipt], [{**matching, "sha256": replacement}])
            self.assertEqual(len(differences), 1)
            self.assertIn(f"빌드 SHA-256 기록 {producer[:12]}, 현재 {replacement[:12]}", differences[0])
        self.assertEqual(profile["engine_sha256"], producer)
        self.assertEqual(reused_profile, profile)
        self.assertEqual(resumed["sha256"], replacement)
        self.assertEqual(resumed["executed_sha256"], producer)

    def test_legacy_reused_rust_receipt_warns_when_producer_build_is_unknown(self):
        current = {"engine": "textdup", "active": "rust", "sha256": "b" * 64}
        legacy = {**current, "executed": "rust", "execution_source": "reused-files-profile"}
        differences = replay_engine_differences([legacy], [current])
        self.assertEqual(len(differences), 1)
        self.assertIn("빌드 확인 불가", differences[0])
        self.assertEqual(replay_engine_differences([{**legacy, "execution_source": "files-profile"}], [current]), [])

    def test_resume_attributes_the_delta_comparison_to_the_current_run(self):
        self.write_texts(3)
        self.scan("python")
        for index in (0, 1):
            (self.root / f"{index}.txt").write_text(f"altered synthetic delta text {index}", encoding="utf-8")
        profile, entry, reused = self.scan("auto", resume=True)
        files = json.loads((self.out / "rapidtriage-files.json").read_text(encoding="utf-8"))
        self.assertEqual(files["incremental_delta"]["scope_file_count"], 2)
        self.assertNotIn("files", reused)
        self.module.near_duplicate_pairs.assert_called_once()
        self.assertEqual(entry["execution_source"], "files-profile")
        self.assertEqual(entry["executed"], profile["engine"])
        self.assertEqual(entry["executed_fallback_reason"], "rust-failed: RuntimeError: synthetic rejection")
