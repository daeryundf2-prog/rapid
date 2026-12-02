"""The built header accelerator preserves the carving entry point's candidate order."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import TypedDict
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import carving, carving_engine, native_engines

PanicException = type("PanicException", (BaseException,), {"__module__": "pyo3_runtime"})


class CarveAuditEntry(TypedDict, total=False):
    loaded: bool
    selected: str
    executed: str | None
    fallback_reason: str
    executed_fallback_reason: str
    header_scan: carving_engine.HeaderScanAudit


class CarvingNativeEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        module, reason = carving_engine.load_carve_extension()
        if module is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail(reason)
            self.skipTest(reason)

    def test_ordered_hits_preserve_overlap_anchor_and_duplicate_signatures(self) -> None:
        signatures = (
            carving.CarvingSignature("fallback", ".a", b"aba", None, fallback=True),
            carving.CarvingSignature("specific", ".b", b"aba", None),
            carving.CarvingSignature("anchor", ".c", b"ba", None, anchor=2),
        )
        patterns = tuple((item.start, item.anchor, item.fallback) for item in signatures)
        window = b"ababa" + bytes(carving.SCAN_OVERLAP_BYTES * 16)
        usage = carving_engine.HeaderScanUsage()

        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}):
            self.assertEqual(
                carving_engine.header_matches(window, 0, patterns, usage=usage),
                [(0, 0, 1), (0, 1, 0), (1, 0, 2), (2, 0, 1), (2, 1, 0)],
            )
        self.assertEqual(usage.audit()["window_counts"], {"rust": 1, "python": 0})

    def test_dense_window_keeps_all_candidates_instead_of_truncating_them(self) -> None:
        signatures = tuple(item for item in carving.SIGNATURES if item.kind in {"mp4", "m4a"})
        patterns = tuple((item.start, item.anchor, item.fallback) for item in signatures)
        window = b"\x00\x00\x00\x18ftyp" * 16_385
        usage = carving_engine.HeaderScanUsage()
        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}):
            result = carving_engine.header_matches(window, 0, patterns, usage=usage)

        self.assertEqual(len(result), 32_770)
        self.assertEqual(result[-2:], [(131_072, 0, 0), (131_072, 0, 1)])
        self.assertEqual(usage.audit()["python_reasons"], {"native-hit-budget": 1})

    def test_explicit_python_selection_leaves_the_native_matcher_unused(self) -> None:
        signatures = (
            (b"RIFF", 0, False),
            (b"ftyp", 4, False),
        )
        window = b"RIFF" + bytes(carving.SCAN_OVERLAP_BYTES * 16)
        usage = carving_engine.HeaderScanUsage()
        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "python"}):
            self.assertEqual(carving_engine.header_matches(window, 0, signatures, usage=usage), [(0, 0, 0)])
        self.assertEqual(usage.audit()["python_reasons"], {"python-selected": 1})

    def test_large_custom_pattern_uses_reference_matcher_without_building_a_dfa(self) -> None:
        signatures = (
            (b"TEST", 0, False),
            (bytes(range(256)) + bytes(4_096), 0, False),
        )
        window = b"TEST" + bytes(carving.SCAN_OVERLAP_BYTES * 16)
        usage = carving_engine.HeaderScanUsage()
        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}):
            self.assertEqual(carving_engine.header_matches(window, 0, signatures, usage=usage), [(0, 0, 0)])
        self.assertEqual(usage.audit()["python_reasons"], {"signature-byte-budget": 1})

    def test_unhashable_bytes_subclass_pattern_remains_matchable(self) -> None:
        class UnhashableBytes(bytes):
            __hash__ = None

        data = b"TEST" + bytes(65_536)
        patterns = ((UnhashableBytes(b"TEST"), 0, False), (b"RIFF", 0, False))
        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}):
            self.assertEqual(carving_engine.header_matches(data, 0, patterns), [(0, 0, 0)])

    def test_mutable_input_keeps_the_existing_python_carving_behavior(self) -> None:
        data = bytearray(b"prefix%PDF-1.7\n%%EOF" + bytes(65_536))
        with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}):
            entries = carving.carve_buffer(
                data, source_path=Path("synthetic.bin"), output_dir=Path("unused"),
                extract=False, max_carve_bytes=65_536, remaining=10,
            )
        self.assertEqual([(row["kind"], row["offset"]) for row in entries], [("pdf", 6)])

    def test_unreadable_native_build_sources_do_not_block_recovery(self) -> None:
        carving_engine.load_carve_extension.cache_clear()
        self.addCleanup(carving_engine.load_carve_extension.cache_clear)
        data = b"TEST" + bytes(65_536)
        signatures = ((b"TEST", 0, False), (b"RIFF", 0, False))
        with (
            patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}),
            patch.object(native_engines, "checkout_source_digest", side_effect=PermissionError("synthetic error")),
            self.assertLogs(native_engines.LOGGER.name, "WARNING"),
        ):
            self.assertEqual(carving_engine.header_matches(data, 0, signatures), [(0, 0, 0)])
            self.assertIn("source-digest-unreadable", carving_engine.load_carve_extension()[1])

    def test_doctor_reports_metadata_of_a_stale_carving_build(self) -> None:
        module, _reason = carving_engine.load_carve_extension()
        source_digest = module.SOURCE_DIGEST
        carving_engine.load_carve_extension.cache_clear()
        self.addCleanup(carving_engine.load_carve_extension.cache_clear)
        spec, = (item for item in native_engines.ENGINES if item.key == "carve")
        with (
            patch.object(native_engines, "ENGINES", (spec,)),
            patch.object(native_engines, "checkout_source_digest", return_value="f" * 64),
        ):
            status = next(status for status in native_engines.engine_statuses(diagnostics=True) if status["engine"] == "carve")
        self.assertEqual((status["loaded"], status["version"], status["source_digest"]), (False, "0.1.0", source_digest))

    def test_carve_recovers_bytes_when_native_scanner_fails_and_keeps_them_on_resume(self) -> None:
        module, _reason = carving_engine.load_carve_extension()
        data = b"%PDF-1.4\n%%EOF"
        self.addCleanup(carving_engine._scanner.cache_clear)
        failures = (
            ("compile", ValueError),
            ("search", OSError),
            ("search", RuntimeError),
            ("search", SystemError),
            ("search", PanicException),
        )
        for phase, error in failures:
            with self.subTest(phase=phase, error=error), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / "evidence.bin"
                source.write_bytes(data + bytes(65_536))
                output = Path(tmp) / "out"
                args = ["carve", str(source), "--extract", "--output-dir", str(output)]
                carving_engine._scanner.cache_clear()
                with (
                    patch.dict(os.environ, {carving_engine.ENGINE_ENV: "rust"}),
                    patch.object(module, "HeaderScanner") as constructor,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    if phase == "compile":
                        constructor.side_effect = error("synthetic scanner failure")
                    else:
                        constructor.return_value.matches.side_effect = error("synthetic scanner failure")
                    self.assertEqual(main(args), 0)
                report = json.loads((output / "rapidtriage-carve.json").read_text())
                (entry,) = report["entries"]
                self.assertEqual(Path(entry["extracted_path"]).read_bytes(), data)
                checkpoint = json.loads((output / carving.CARVE_CHECKPOINT_NAME).read_text())
                self.assertEqual(checkpoint["scanned_files"], 1)
                self.assertEqual(checkpoint["entries"], [entry])
                scan = self.carve_audit(output / "rapidtriage-carve.audit.json")
                reason = f"native-{phase}-error:{error.__name__}"
                self.assertEqual(scan["executed"], "python")
                self.assertEqual(scan["executed_fallback_reason"], reason)
                self.assertEqual(scan["header_scan"]["python_reasons"], {reason: 1})

                with (
                    patch.dict(os.environ, {carving_engine.ENGINE_ENV: "python"}),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    self.assertEqual(main([*args, "--resume"]), 0)
                report = json.loads((output / "rapidtriage-carve.json").read_text())
                self.assertEqual(report["entries"], [entry])
                scan = self.carve_audit(output / "rapidtriage-carve.audit.json")
                self.assertIsNone(scan["executed"])
                self.assertEqual(scan["header_scan"]["window_counts"], {"rust": 0, "python": 0})
                self.assertTrue(scan["header_scan"]["resumed_from_checkpoint"])

    def test_native_fallback_does_not_swallow_interrupts(self) -> None:
        module, _reason = carving_engine.load_carve_extension()
        carving_engine._scanner.cache_clear()
        self.addCleanup(carving_engine._scanner.cache_clear)
        with (
            patch.dict(os.environ, {carving_engine.ENGINE_ENV: "rust"}),
            patch.object(module, "HeaderScanner", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            carving_engine.header_matches(bytes(65_536), 0, ((b"%PDF", 0, False), (b"RIFF", 0, False)))

    def test_replay_reports_changed_actual_engine_after_a_mixed_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            source, output = Path(tmp) / "source", Path(tmp) / "out"
            source.mkdir()
            (source / "no-match.bin").write_bytes(bytes(65_536))
            (source / "small.bin").write_bytes(b"%PDF-1.4\n%%EOF")
            args = ["run", str(source), "--mode", "recovery", "--carve", "--output-dir", str(output)]
            with patch.dict(os.environ, {carving_engine.ENGINE_ENV: "rust"}):
                self.assertEqual(main(args), 0)
            audit = output / "rapidtriage-run-audit.json"
            scan = self.carve_audit(audit)
            self.assertEqual(scan["executed"], "mixed")
            self.assertEqual(scan["header_scan"]["window_counts"], {"rust": 1, "python": 1})
            self.assertEqual(scan["header_scan"]["python_reasons"], {"window-too-small": 1})

            for engine in ("rust", "python"):
                with self.subTest(engine=engine):
                    errors = io.StringIO()
                    with patch.dict(os.environ, {carving_engine.ENGINE_ENV: engine}), contextlib.redirect_stderr(errors):
                        replay = Path(tmp) / f"replay-{engine}"
                        self.assertEqual(main(["run", str(source), "--replay-audit", str(audit), "--output-dir", str(replay)]), 0)
                    self.assertEqual("사용 엔진 기록 mixed, 현재 python" in errors.getvalue(), engine == "python")

    def test_replay_distinguishes_checkpoint_only_run_from_fresh_header_search(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            contextlib.redirect_stdout(io.StringIO()),
            patch.dict(os.environ, {carving_engine.ENGINE_ENV: "rust"}),
        ):
            source, output = Path(tmp) / "source", Path(tmp) / "out"
            source.mkdir()
            (source / "data.bin").write_bytes(bytes(65_536))
            args = ["run", str(source), "--mode", "recovery", "--carve", "--output-dir", str(output)]
            self.assertEqual(main(args), 0)
            self.assertEqual(main([*args, "--resume"]), 0)
            audit = output / "rapidtriage-run-audit.json"
            scan = self.carve_audit(audit)
            self.assertIsNone(scan["executed"])
            self.assertTrue(scan["header_scan"]["resumed_from_checkpoint"])

            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                replay = Path(tmp) / "replay"
                self.assertEqual(main(["run", str(source), "--replay-audit", str(audit), "--output-dir", str(replay)]), 0)
            self.assertIn("사용 엔진 기록 헤더 검색 없음, 현재 rust", errors.getvalue())

    def test_run_without_carving_still_writes_audit_when_native_version_probe_fails(self) -> None:
        module, _reason = carving_engine.load_carve_extension()
        carving_engine.load_carve_extension.cache_clear()
        self.addCleanup(carving_engine.load_carve_extension.cache_clear)
        for error in (RuntimeError, SystemError, PanicException):
            with (
                self.subTest(error=error),
                tempfile.TemporaryDirectory() as tmp,
                contextlib.redirect_stdout(io.StringIO()),
            ):
                carving_engine.load_carve_extension.cache_clear()
                source, output = Path(tmp) / "source", Path(tmp) / "out"
                source.mkdir()
                (source / "evidence.bin").write_bytes(b"evidence")
                with (
                    patch.dict(os.environ, {carving_engine.ENGINE_ENV: "auto"}),
                    patch.object(module, "engine_version", side_effect=error("synthetic version failure")),
                ):
                    self.assertEqual(main(["run", str(source), "--mode", "recovery", "--output-dir", str(output)]), 0)
                scan = self.carve_audit(output / "rapidtriage-run-audit.json")
                self.assertEqual((scan["loaded"], scan["selected"], scan["executed"]), (False, "python", None))
                self.assertEqual(scan["fallback_reason"], f"version-probe-error:{error.__name__}")
                self.assertNotIn("header_scan", scan)

    @staticmethod
    def carve_audit(path: Path) -> CarveAuditEntry:
        audit = json.loads(path.read_text(encoding="utf-8"))
        entries = audit["provenance"]["options"]["tool_build"]["native_engines"]
        (entry,) = (item for item in entries if item["engine"] == "carve")
        return entry
