"""Compare the imported file-table inputs of two freshly seeded revisions."""

import json
import runpy
import shutil
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.jobs import RunJobStore

SEED = Path(__file__).resolve().parents[1] / "frontend/e2e/console-server.py"


class ConsoleSampleTest(unittest.TestCase):
    def test_same_revision_imports_identical_file_times_and_run_id(self):
        prepare_sample = runpy.run_path(str(SEED))["prepare_sample"]
        with tempfile.TemporaryDirectory() as temp:
            sample = Path(temp) / "sample"
            sides = []
            for _ in range(2):
                output = prepare_sample(sample)
                job = RunJobStore().import_completed_run(output)
                files = json.loads((output / "rapidtriage-files.json").read_text(encoding="utf-8"))
                cells = {
                    row["name"]: (row["modified_at"], row["modified_at_origin"])
                    for row in files["candidates"]
                }
                self.assertIn("invoice-wire-transfer.txt", cells)
                sides.append((job.run_id, cells))
                shutil.rmtree(sample)
            self.assertEqual(sides[0], sides[1])
