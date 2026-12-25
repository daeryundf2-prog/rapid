"""Per-run decoder provenance from the provider thread, independent of artifact row identity."""

import argparse
import datetime as dt
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from rapidtriage.artifacts import all_providers
from rapidtriage.artifacts.windows.recent_files import RECENT_ROOT
from rapidtriage.cli.runops import apply_replay_audit
from rapidtriage.core import artifacts, files, memscan, native_accel
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.docs import provider_progress_key
from rapidtriage.core.run import run_tool_build_identity, run_triage_mode
from tests.windows_artifact_fixtures import _write_prefetch_fixture, build_minimal_lnk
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

    def test_row_writer_failures_not_declines_are_in_the_run_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            recent = (root / "Users/test").joinpath(*RECENT_ROOT)
            recent.mkdir(parents=True)
            for name in ("one", "two", "three"):
                (recent / f"{name}.lnk").write_bytes(build_minimal_lnk(rf"C:\data\{name}.txt", dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)))
            with patch.dict(os.environ, {native_accel.ROW_ENGINE_ENV: "python"}):
                rows, reference = self.collect(root, "recent-files", "row-pipeline")
            self.assertEqual((reference["executed"], reference["executed_fallback_count"]), ("python", 0))

            declines = iter([None, "rust", None])

            def declining_dump(row, default):
                # WHY: the Python reference writes a declined row's bytes, as the kernel contract allows.
                return artifacts._dump_row(row) if next(declines, "rust") else None

            module = SimpleNamespace(**dict.fromkeys(native_accel.ROW_KERNEL_FUNCTIONS, lambda *_: None))
            module.dump_json_row = declining_dump
            with patch.object(native_accel, "selected_row_kernels", return_value=module):
                declined, entry = self.collect(root, "recent-files", "row-pipeline")
            self.assertEqual(declined, rows)
            self.assertEqual((entry["executed"], entry["executed_fallback_count"]), ("rust", 0))

            calls = 0

            def dump_json_row(row, default):
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise RuntimeError("synthetic")
                return artifacts._dump_row(row)

            # WHY: the profile kernels decline, so Python folds; "Rust" encodes the first row's bytes.
            module = SimpleNamespace(**dict.fromkeys(native_accel.ROW_KERNEL_FUNCTIONS, lambda *_: None))
            module.dump_json_row = dump_json_row
            with patch.object(native_accel, "selected_row_kernels", return_value=module):
                retry, entry = self.collect(root, "recent-files", "row-pipeline")
        self.assertEqual(retry, rows)
        self.assertEqual((entry["executed"], entry["executed_fallback_count"]), ("mixed", 1))
        self.assertEqual(entry["executed_fallback_reasons"], {"dump_json_row: RuntimeError": 1})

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

    def test_a_redone_memory_pass_records_only_the_python_pass_and_why(self):
        from rapidtriage.core.kakaotalk_residue_memory import (
            iter_raw_page_segments,
            run_residue_pass,
        )

        class Analysis:
            wants_pass = True

            def plan(self, plan):
                plan.caps[b"sample"] = 4

            def feed(self, segment):
                pass

            def reset(self):
                pass

        def native_segments(engine, source, status, segment_bytes):
            # WHY: the Rust reader yields the Python reader's segment bytes; only the scanner fails here.
            return iter_raw_page_segments(source, status, segment_bytes)

        self.addCleanup(memscan._warn_once.cache_clear)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "pagefile.sys"
            source.write_bytes(b"sample".ljust(64 * 1024, b"\0"))
            for failing_scan in (1, 3):
                with self.subTest(failing_scan=failing_scan):
                    module = Mock()
                    results = [([[0]], [], [])] * (failing_scan - 1) + [RuntimeError("rapid-memscan panicked: boom")]
                    module.PatternScanner.return_value.scan.side_effect = results
                    engine = memscan.MemscanEngine("rust", memscan.RUST, module=module)
                    memscan._warn_once.cache_clear()
                    files.enable_evidence_path_cache()
                    try:
                        with (
                            patch("rapidtriage.core.kakaotalk_residue_memory.iter_native_segments", native_segments),
                            self.assertLogs(memscan.LOGGER.name, "WARNING"),
                        ):
                            returned = run_residue_pass([source], [Analysis()], segment_bytes=16 * 1024, engine=engine)
                        entry = next(e for e in run_tool_build_identity()["native_engines"] if e["engine"] == "memscan")
                    finally:
                        files.disable_evidence_path_cache()
                    self.assertEqual(module.PatternScanner.return_value.scan.call_count, failing_scan)
                    reason = returned.row_fields()["native_memscan_engine_fallback_reason"]
                    self.assertIn("panicked: boom", reason)
                    scan_entry = entry["operations"]["segment_scan"]
                    for audit in (entry, scan_entry):
                        self.assertEqual(audit["executed"], "python")
                        self.assertEqual(audit["executed_fallback_reasons"], {reason: 1})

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
        kinds = {"windows-prefetch": "memscan"}
        skip = sorted({provider_progress_key(p) for p in all_providers()} - kinds.keys())
        mem = Mock()
        mem.ABI_VERSION = memscan.MEMSCAN_NATIVE_ABI_VERSION
        pf_call = mem.xpress_huffman_decompress
        pf_call.side_effect = RuntimeError("synthetic")
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}),
            patch.object(memscan, "load_memscan_extension", return_value=(mem, "")),
        ):
            root, out = Path(tmp) / "tree", Path(tmp) / "out"
            pf = root / "Windows/Prefetch/SAMPLE.EXE-12345678.pf"
            _write_prefetch_fixture(pf)
            pf.write_bytes(mam(pf.read_bytes()))
            audit = out / "rapidtriage-run-audit.json"

            def collect(resume):
                run_triage_mode(root, mode="seizure", output_dir=out, read_only=True, resume=resume, skip_tasks=skip)
                return json.loads(audit.read_bytes())["provenance"]["options"]

            def rows(kind):
                return (out / "artifacts" / f"rapidtriage-artifacts-{kind}.jsonl").read_bytes()

            fresh = collect(False)
            original = {e["engine"]: e for e in fresh["tool_build"]["native_engines"]}
            self.assertEqual(pf_call.call_count, 1)
            originals = {kind: rows(kind) for kind in kinds}
            pf_call.reset_mock()
            for _ in range(2):
                resumed = collect(True)
                pf_call.assert_not_called()
                live = {e["engine"]: e for e in resumed["tool_build"]["native_engines"]}
                for kind, role in kinds.items():
                    output = f"artifacts-{kind}"
                    self.assertIn(output, resumed["reused_outputs"])
                    self.assertEqual(rows(kind), originals[kind])
                    self.assertIsNone(live[role]["executed"])
                    self.assertEqual(live[role].get("executed_fallback_count", 0), 0)
                    history = resumed["reused_decoder_history"][output]
                    # WHY: the Prefetch output also names its row writer; each receipt keeps its own provenance.
                    self.assertEqual(sorted(r["engine"] for r in history), ["memscan", "row-pipeline"])
                    receipt, = (r for r in history if r["engine"] == role)
                    self.assertTrue(receipt["collected_at"])
                    self.assertEqual(receipt["package_source_sha256"], fresh["tool_build"]["package_source_sha256"])
                    for field in ("executed", "selected", "sha256", "executed_fallback_count", "executed_fallback_reasons"):
                        self.assertEqual(receipt[field], original[role][field])
                with redirect_stderr(io.StringIO()) as warnings:
                    apply_replay_audit(argparse.Namespace(replay_audit=audit), argparse.ArgumentParser())
                for kind in kinds:
                    self.assertIn(f"artifacts-{kind}", warnings.getvalue())
                self.assertEqual(warnings.getvalue().count("사용 엔진 기록 python, 현재 rust"), 1)

            # WHY: a legacy checkpoint keeps its rows without claiming the current engine produced the artifact.
            path = out / "artifacts/rapidtriage-artifacts-windows-prefetch.json"
            legacy = json.loads(path.read_bytes())
            del legacy["decoder_history"]
            path.write_text(json.dumps(legacy), encoding="utf-8")
            resumed = collect(True)
            pf_call.assert_not_called()
            self.assertEqual(resumed["reused_decoder_history"]["artifacts-windows-prefetch"], [{"executed": "unknown"}])
            self.assertEqual(rows("windows-prefetch"), originals["windows-prefetch"])
