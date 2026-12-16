"""Synthetic corruption of persisted carve progress."""
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import carving


class CheckpointValidationTests(unittest.TestCase):
    def test_invalid_progress_is_audited_before_results_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve() / "source.bin"
            root.write_bytes(b"%PDF-1.4\nA\n%%EOF")
            out = root.parent / "results"
            carving.run_bounded_carving(root, out, kinds=["pdf"])
            checkpoint = out / carving.CARVE_CHECKPOINT_NAME
            original = json.loads(checkpoint.read_bytes())
            report = out / "rapidtriage-carve.json"
            report_bytes = report.read_bytes()
            for field, value in [
                ("completed_sources", None), ("completed_sources", [".", "."]),
                ("completed_sources", ["unknown"]), ("scanned_files", -7),
                ("scanned_files", True), ("scanned_bytes", 0), ("complete", 1),
                ("entries", ["invalid"]), ("entries", [{"source_path": str(root)}]),
                ("skipped", "invalid"),
            ]:
                with self.subTest(field=field, value=value):
                    state = {**original, field: value}
                    if value is None:
                        del state[field]
                    data = json.dumps(state).encode()
                    checkpoint.write_bytes(data)
                    with self.assertRaisesRegex(carving.CarvingError, "cannot resume"):
                        carving.run_bounded_carving(root, out, kinds=["pdf"], resume=True)
                    self.assertEqual(checkpoint.read_bytes(), data)
                    self.assertEqual(report.read_bytes(), report_bytes)
            audit = (out / carving.CARVE_RESUME_AUDIT).read_text(encoding="utf-8").splitlines()
            self.assertEqual([json.loads(line)["event"] for line in audit], ["resume-refused"] * 10)
