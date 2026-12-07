"""Per-run decoder provenance from the provider thread, independent of artifact row identity."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from rapidtriage.core import files, memscan
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.run import run_tool_build_identity
from tests.windows_artifact_fixtures import _write_prefetch_fixture
from tests.xpress_huffman_encoder import mam


class DecoderExecutionAuditTests(unittest.TestCase):
    def collect(self, root, kind, engine):
        files.enable_evidence_path_cache()
        try:
            def audit():
                return next(e for e in run_tool_build_identity()["native_engines"] if e["engine"] == engine)

            self.assertIsNone(audit()["executed"])
            path = root.parent / "rows.jsonl"
            payload = run_artifact_collection(root, kind=kind, records_path=path, check_cancel=lambda: False)
            self.assertEqual(payload["summary"]["collection_status"], "completed")
            self.assertGreater(payload["record_count"], 0)
            return path.read_bytes(), audit()
        finally:
            files.disable_evidence_path_cache()

    def test_prefetch_distinguishes_native_and_mixed_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            first = root / "Windows/Prefetch/ONE.EXE-12345678.pf"
            _write_prefetch_fixture(first)
            plain = first.read_bytes()
            first.write_bytes(mam(plain))
            first.with_name("TWO.EXE-12345678.pf").write_bytes(first.read_bytes())
            module = Mock()
            module.xpress_huffman_decompress.return_value = plain
            with (
                patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}),
                patch.object(memscan, "load_memscan_extension", return_value=(module, "")),
            ):
                rows, native = self.collect(root, "windows-prefetch", "memscan")
                self.assertEqual((native["executed"], native["executed_fallback_count"]), ("rust", 0))
                module.xpress_huffman_decompress.side_effect = [plain, RuntimeError("synthetic")]
                retry, mixed = self.collect(root, "windows-prefetch", "memscan")
            self.assertEqual(retry, rows)
            self.assertEqual((mixed["executed"], mixed["executed_fallback_count"]), ("mixed", 1))
            self.assertIn("xpress_huffman_decompress: RuntimeError", mixed["executed_fallback_reason"])
