"""Synthetic run receipts for default and examiner-selected omissions."""

import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.cli import main
from rapidtriage.core.run.plan import MEMORY_RESIDUE_TASK, REASON_OPTION_OFF


class MemoryOmissionTests(unittest.TestCase):
    def test_omitted_provider_reason_and_downstream_coverage(self):
        for mode, flags, partial in (
            ("fraud", [], False),
            ("seizure", ["--no-kakaotalk-memory"], True),
        ):
            with self.subTest(mode=mode), TemporaryDirectory() as tmp:
                source = Path(tmp) / "source"
                source.mkdir()
                output = Path(tmp) / "out"
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(main(["run", str(source), "--mode", mode, "--output-dir", str(output), *flags]), 0)
                summary = json.loads((output / "rapidtriage-run-summary.json").read_bytes())
                for stage in ("timeline", "indicators"):
                    payload = json.loads(Path(summary["outputs"][stage]).read_bytes())
                    self.assertEqual(MEMORY_RESIDUE_TASK in payload.get("partial_kinds", []), partial)
                    if partial:
                        self.assertTrue(payload["inputs_partial"])
                step = next(row for row in summary["steps"] if row["name"] == f"artifacts-{MEMORY_RESIDUE_TASK}")
                self.assertIn(REASON_OPTION_OFF, " ".join(step["warning_messages"]))
                self.assertNotIn("의존성 없음", " ".join(step["warning_messages"]))
                report = Path(summary["outputs"]["report"]).read_text(encoding="utf-8")
                self.assertNotIn(f"{MEMORY_RESIDUE_TASK} 수집 건너뜀: 의존성 없음", report)
