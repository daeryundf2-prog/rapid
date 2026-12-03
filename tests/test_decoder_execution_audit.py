"""Per-run decoder provenance from the provider thread, independent of artifact row identity."""

import argparse
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import Mock, patch

from rapidtriage.artifacts.windows import ese_engine
from rapidtriage.cli.runops import apply_replay_audit
from rapidtriage.core import files, memscan
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.run import (
    all_providers,
    provider_progress_key,
    run_tool_build_identity,
    run_triage_mode,
)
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

    def test_resumed_outputs_retain_original_decoders_without_counting_new_calls(self):
        kinds = {"windows-prefetch": "memscan", "windows-execution": "ese"}
        skip = sorted({provider_progress_key(p) for p in all_providers()} - kinds.keys())
        mem, ese = Mock(), Mock()
        mem.ABI_VERSION = memscan.MEMSCAN_NATIVE_ABI_VERSION
        ese.ABI_VERSION = ese_engine.ABI_VERSION
        pf_call, ese_call = mem.xpress_huffman_decompress, ese.RecordDecoder
        pf_call.side_effect = ese_call.side_effect = RuntimeError("synthetic")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust", ese_engine.ENGINE_ENV: "rust"}),
            patch.object(memscan, "load_memscan_extension", return_value=(mem, "")),
            patch.object(ese_engine, "load_ese_extension", return_value=(ese, "")),
        ):
            root, out = Path(tmp) / "tree", Path(tmp) / "out"
            pf = root / "Windows/Prefetch/SAMPLE.EXE-12345678.pf"
            _write_prefetch_fixture(pf)
            pf.write_bytes(mam(pf.read_bytes()))
            db = root / "Windows/System32/sru/SRUDB.dat"
            db.parent.mkdir(parents=True)
            db.write_bytes(srum_like_database(defaults=True, corrupt=False))
            audit = out / "rapidtriage-run-audit.json"

            def collect(resume):
                run_triage_mode(root, mode="seizure", output_dir=out, read_only=True, resume=resume, skip_tasks=skip)
                return json.loads(audit.read_bytes())["provenance"]["options"]

            def rows(kind):
                return (out / "artifacts" / f"rapidtriage-artifacts-{kind}.jsonl").read_bytes()

            fresh = collect(False)
            original = {e["engine"]: e for e in fresh["tool_build"]["native_engines"]}
            self.assertEqual((pf_call.call_count, ese_call.call_count), (1, 2))
            originals = {kind: rows(kind) for kind in kinds}
            pf_call.reset_mock()
            ese_call.reset_mock()
            for _ in range(2):
                resumed = collect(True)
                pf_call.assert_not_called()
                ese_call.assert_not_called()
                live = {e["engine"]: e for e in resumed["tool_build"]["native_engines"]}
                for kind, role in kinds.items():
                    output = f"artifacts-{kind}"
                    self.assertIn(output, resumed["reused_outputs"])
                    self.assertEqual(rows(kind), originals[kind])
                    self.assertIsNone(live[role]["executed"])
                    self.assertEqual(live[role].get("executed_fallback_count", 0), 0)
                    receipt, = resumed["reused_decoder_history"][output]
                    self.assertEqual(receipt["engine"], role)
                    self.assertTrue(receipt["collected_at"])
                    self.assertEqual(receipt["package_source_sha256"], fresh["tool_build"]["package_source_sha256"])
                    for field in ("executed", "selected", "sha256", "executed_fallback_count", "executed_fallback_reasons"):
                        self.assertEqual(receipt[field], original[role][field])
                with redirect_stderr(io.StringIO()) as warnings:
                    apply_replay_audit(argparse.Namespace(replay_audit=audit), argparse.ArgumentParser())
                for kind in kinds:
                    self.assertIn(f"artifacts-{kind}", warnings.getvalue())
                self.assertEqual(warnings.getvalue().count("사용 엔진 기록 python, 현재 rust"), 2)

            # A legacy checkpoint can still keep its rows, without claiming the current engine ran.
            path = out / "artifacts/rapidtriage-artifacts-windows-prefetch.json"
            legacy = json.loads(path.read_bytes())
            del legacy["decoder_history"]
            path.write_text(json.dumps(legacy), encoding="utf-8")
            resumed = collect(True)
            pf_call.assert_not_called()
            self.assertEqual(resumed["reused_decoder_history"]["artifacts-windows-prefetch"], [{"executed": "unknown"}])
            self.assertEqual(rows("windows-prefetch"), originals["windows-prefetch"])
