"""The files result, run audit, and replay agree on the text comparison that produced the result."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import textdup_engine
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
