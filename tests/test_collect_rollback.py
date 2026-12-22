import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import (
    collect_engine,
    collection_index,
    files,
    native_engines,
    run,
)


class CollectionRollbackTests(unittest.TestCase):
    def test_unset_engine_uses_python_even_with_a_current_build(self):
        with patch.dict(os.environ), patch.object(collect_engine, "load_collect_extension", return_value=(object(), "")):
            os.environ.pop(collect_engine.ENGINE_ENV, None)
            self.assertIsNone(collect_engine.selected_module())
            status = next(row for row in native_engines.engine_statuses() if row["engine"] == "collect")
            self.assertEqual((status["requested"], status["active"]), ("python", "python"))
            self.assertTrue(status["loaded"])

    def test_unset_index_uses_original_walk_even_if_rust_is_requested(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"RAPIDTRIAGE_COLLECT_ENGINE": "rust"}):
            os.environ.pop("RAPIDTRIAGE_COLLECTION_INDEX", None)
            root = Path(tmp) / "evidence"
            root.mkdir()

            def check(input_root, *args, **kwargs):
                self.assertIsNone(collection_index.index_for(input_root.root_path))
                created = root / "after-prepare.txt"
                created.touch()
                self.assertIn(created, files.iter_evidence_paths(root))
                status = next(row for row in run.run_tool_build_identity()["native_engines"] if row["engine"] == "collect")
                self.assertEqual((status["requested"], status["active"]), ("rust", "python"))
                self.assertIn("RAPIDTRIAGE_COLLECTION_INDEX=0", status["fallback_reason"])
                return {}

            with patch.object(run.pipeline, "_run_triage_stages", side_effect=check):
                run.run_triage_mode(root, mode="fraud", output_dir=Path(tmp) / "output", read_only=True)

    def test_opt_out_uses_lazy_snapshot_and_reads_current_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            root.mkdir()
            path = root / "source.txt"
            path.write_bytes(b"first")
            output = Path(tmp) / "output"

            def check(input_root, *args, **kwargs):
                self.assertIsNone(collection_index.index_for(input_root.root_path))
                created = root / "new.txt"
                created.touch()
                self.assertIn(created, files.iter_evidence_paths(root))
                for payload in (b"second", b"third"):
                    path.write_bytes(payload)
                    self.assertEqual(collection_index.read_head(path, 10), payload)
                status = next(row for row in run.run_tool_build_identity()["native_engines"] if row["engine"] == "collect")
                self.assertEqual(status["active"], "python")
                self.assertIn("RAPIDTRIAGE_COLLECTION_INDEX=0", status["fallback_reason"])
                return {}

            env = {"RAPIDTRIAGE_COLLECT_ENGINE": "python", "RAPIDTRIAGE_COLLECTION_INDEX": "0"}
            with patch.dict(os.environ, env), patch.object(run.pipeline, "_run_triage_stages", side_effect=check):
                run.run_triage_mode(root, mode="fraud", output_dir=output, read_only=True)
