"""An optional encoder may fail after a prefix was written. All valid rows still belong to the run."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from rapidtriage.core import artifacts


class EncoderFallbackContract(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        source = base / "input"
        logs = source / "Windows" / "System32" / "winevt" / "Logs"
        logs.mkdir(parents=True)
        (logs / "events.xml").write_text(
            "<Events><Event><System><EventID>42</EventID><EventRecordID>1</EventRecordID>"
            "<Channel>System</Channel></System></Event></Events>", encoding="utf-8",
        )

        def collect(name, kernels):
            path = base / f"{name}.jsonl"
            with patch.object(artifacts, "_native_row_kernels", return_value=kernels):
                result = artifacts.run_artifact_collection(
                    source, kind="eventlog", records_path=path, use_cache=False,
                    collector_options={"evtx_engine": "python"},
                )
            return result, [json.loads(line) for line in path.read_bytes().splitlines()]

        def encode(row, default):
            if inject_failure and encoder.call_count == 2:
                raise RuntimeError("synthetic encoder interruption")
            return json.dumps(row, ensure_ascii=False, separators=(",", ":"), default=default)

        self.reference, self.reference_rows = collect("reference", None)
        self.assertEqual(self.reference["summary"]["collection_status"], "completed")
        self.assertGreaterEqual(self.reference["record_count"], 2)
        encoder = Mock(side_effect=encode)
        kernels = SimpleNamespace(
            dump_json_row=encoder, profile_strip_level=lambda *_: False,
            profile_common=lambda *_: None, profile_observe_details=lambda *_: False,
        )
        inject_failure = False
        _, control_rows = collect("control", kernels)
        self.assertEqual(control_rows, self.reference_rows)
        inject_failure = True
        encoder.reset_mock()
        self.result, self.result_rows = collect("fault", kernels)
        self.assertGreaterEqual(encoder.call_count, 2, "failed to reach the second row")

    @unittest.expectedFailure  # #225 also selects this shared writer for additional collectors.
    def test_encoder_error_preserves_previous_and_remaining_rows(self):
        self.assertEqual(self.result_rows, self.reference_rows)
        self.assertEqual(self.result["record_count"], self.reference["record_count"])
