import errno
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.carving import CARVE_CHECKPOINT_NAME, SCAN_CHUNK_BYTES
from rapidtriage.core.run.plan import find_group, find_task


class RunCarveStatusTests(unittest.TestCase):
    def test_run_reports_partial_carving_until_resume_finishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "input"
            root.mkdir()
            pdf = b"%PDF-1.4\nsynthetic\n%%EOF"
            with (root / "sample.bin").open("wb") as stream:
                stream.write(pdf)
                stream.truncate(SCAN_CHUNK_BYTES + 32)
            out = root.parent / "run"
            args = ["run", str(root), "--mode", "recovery", "--carve", "--output-dir", str(out)]

            def read(name):
                return json.loads((out / name).read_text(encoding="utf-8"))

            with patch.object(tempfile, "TemporaryFile", side_effect=OSError(errno.ENOSPC, "synthetic quota")):
                code = main(args)
            carve = read("carving/rapidtriage-carve.json")
            self.assertEqual(carve["status"], "partial")
            self.assertEqual(carve["summary"]["candidate_count"], 0)
            self.assertIn("synthetic quota", carve["skipped"][0]["reason"])
            self.assertFalse(read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])
            plan = read("rapidtriage-run-plan.json")
            self.assertEqual(find_task(plan, "carve")["status"], "partial")
            self.assertEqual(find_group(plan, "carve")["status"], "partial")
            self.assertEqual(plan["outcome"], "partial")
            self.assertEqual(read("rapidtriage-run-summary.json")["carving"]["status"], "partial")
            checks = read("rapidtriage-run-checkpoints.json")["checkpoints"]
            self.assertEqual(next(row["status"] for row in checks if row["stage"] == "carve"), "partial")
            self.assertEqual(code, 1)

            self.assertEqual(main([*args, "--resume"]), 0)
            summary = read("rapidtriage-run-summary.json")
            self.assertEqual(summary["plan"]["resumed_from"]["outcome"], "partial")
            self.assertEqual(summary["plan"]["outcome"], "complete")
            self.assertEqual(find_task(summary["plan"], "carve")["status"], "completed")
            self.assertEqual(summary["carving"]["status"], "complete")
            carve = read("carving/rapidtriage-carve.json")
            self.assertTrue(carve["resume"]["resumed_from_checkpoint"])
            self.assertEqual([(row["kind"], row["size"]) for row in carve["entries"]], [("pdf", len(pdf))])
            self.assertTrue(read(Path("carving") / CARVE_CHECKPOINT_NAME)["complete"])
