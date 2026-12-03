"""Per-run decoder provenance from the provider thread, independent of artifact row identity."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from rapidtriage.artifacts.windows import ese_engine
from rapidtriage.core import files, memscan
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.run import run_tool_build_identity
from tests.test_ese_default_and_record_containment import srum_like_database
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

    def test_ese_records_failed_construction_and_partial_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            path = root / "Windows/System32/sru/SRUDB.dat"
            path.parent.mkdir(parents=True)
            path.write_bytes(srum_like_database(defaults=True, corrupt=False))
            with patch.dict(os.environ, {ese_engine.ENGINE_ENV: "python"}):
                rows, reference = self.collect(root, "windows-execution", "ese")
            self.assertEqual(reference["executed"], "python")
            for operation in ("RecordDecoder", "decode_into"):
                module = Mock()
                kernel = module.RecordDecoder if operation == "RecordDecoder" else module.RecordDecoder.return_value.decode_into
                kernel.side_effect = RuntimeError("synthetic")
                with (
                    self.subTest(operation=operation),
                    patch.dict(os.environ, {ese_engine.ENGINE_ENV: "rust"}),
                    patch.object(ese_engine, "load_ese_extension", return_value=(module, "")),
                ):
                    retry, entry = self.collect(root, "windows-execution", "ese")
                    self.assertEqual(retry, rows)
                    self.assertEqual((entry["selected"], entry["executed"]), ("rust", "python"))
                    self.assertGreater(entry["executed_fallback_count"], 0)
                    self.assertEqual(entry["executed_fallback_count"], kernel.call_count)
                    self.assertIn(f"{operation}: RuntimeError", entry["executed_fallback_reason"])

    def test_memory_scan_and_prefetch_report_their_own_execution(self):
        from rapidtriage.artifacts.windows.prefetch import decompress_mam_prefetch

        pattern = b"sample"
        module = Mock()
        module.PatternScanner.return_value.scan.return_value = ([[0, 7]], [2], [])
        module.xpress_huffman_decompress.side_effect = RuntimeError("synthetic")
        files.enable_evidence_path_cache()
        self.addCleanup(files.disable_evidence_path_cache)
        with (
            patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}),
            patch.object(memscan, "load_memscan_extension", return_value=(module, "")),
        ):
            plan = memscan.PatternPlan(caps={pattern: 2}, counted={pattern})
            scan = memscan.segment_scanner(memscan.resolve_memscan_engine(), plan)
            hits = scan(b"sample|sample")
            self.assertIsInstance(hits, memscan.RustSegmentHits)
            self.assertEqual(list(hits.offsets(pattern)), [0, 7])
            self.assertEqual(hits.count(pattern), 2)
            plain = b"SCCA" * 512
            self.assertEqual(decompress_mam_prefetch(mam(plain))[0], plain)
            entry = next(e for e in run_tool_build_identity()["native_engines"] if e["engine"] == "memscan")
        self.assertEqual(entry["executed"], "mixed")
        self.assertEqual(entry["executed_fallback_count"], 1)
        operations = entry["operations"]
        self.assertEqual(operations["segment_scan"]["executed"], "rust")
        self.assertEqual(operations["segment_scan"]["executed_fallback_count"], 0)
        self.assertEqual(operations["prefetch_xpress"]["executed"], "python")
        self.assertEqual(operations["prefetch_xpress"]["executed_fallback_reasons"],
                         {"xpress_huffman_decompress: RuntimeError": 1})
