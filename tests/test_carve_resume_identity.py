"""Synthetic regressions for evidence identity at the carve resume boundary."""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import carving


class CarveResumeIdentityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "first"
        self.root.mkdir()
        self.source = self.root / "evidence.bin"
        self.original = b"%PDF-1.4\nA\n%%EOF"
        self.replacement = self.original.replace(b"A", b"B")
        self.source.write_bytes(self.original)
        self.output = self.root.parent / "output"

    def test_cli_refuses_other_root_and_preserves_original_evidence(self):
        second = self.root.parent / "second"
        second.mkdir()
        (second / self.source.name).write_bytes(self.replacement)
        options = ["--output-dir", str(self.output), "--extract", "--json"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["carve", str(self.root), *options]), 0)
        originals = {p: p.read_bytes() for p in self.output.rglob("*") if p.is_file()}
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as refused:
                main(["carve", str(second), *options, "--resume"])
        self.assertEqual(refused.exception.code, 2)
        self.assertIn("input root", errors.getvalue())
        for path, content in originals.items():
            self.assertEqual(path.read_bytes(), content)
        audit = self.output / "rapidtriage-carve.resume-audit.jsonl"
        record = json.loads(audit.read_text())
        self.assertEqual(record["event"], "resume-refused")
        self.assertEqual(record["root"], str(second))
        self.assertIn("input root", record["reason"])

    def test_single_file_refuses_changed_bytes_with_original_size_and_mtime(self):
        carving.run_bounded_carving(self.source, self.output)
        stamp = self.source.stat()
        self.source.write_bytes(self.replacement)
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume.*evidence.bin"):
            carving.run_bounded_carving(self.source, self.output, resume=True)

    def test_refuses_added_or_missing_source_even_at_candidate_cap(self):
        carving.run_bounded_carving(self.root, self.output, max_candidates=1)
        extra = self.root / "more.bin"
        extra.write_bytes(self.replacement)
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume.*more.bin"):
            carving.run_bounded_carving(self.root, self.output, max_candidates=1, resume=True)
        extra.unlink()
        self.source.unlink()
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume.*evidence.bin"):
            carving.run_bounded_carving(self.root, self.output, max_candidates=1, resume=True)

    def test_partial_checkpoint_verifies_then_continues_with_remaining_source(self):
        last = self.root / "last.bin"
        last.write_bytes(self.replacement)
        scan = carving._scan_source

        class SimulatedInterruption(Exception):
            pass

        def interrupt(path, **kwargs):
            if path == last:
                raise SimulatedInterruption
            return scan(path, **kwargs)

        with patch.object(carving, "_scan_source", side_effect=interrupt):
            with self.assertRaises(SimulatedInterruption):
                carving.run_bounded_carving(self.root, self.output)
        stamp = self.source.stat()
        self.source.write_bytes(self.replacement)
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume"):
            carving.run_bounded_carving(self.root, self.output, resume=True)
        self.source.write_bytes(self.original)
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with patch.object(carving, "_scan_source", wraps=scan) as scans:
            result = carving.run_bounded_carving(self.root, self.output, resume=True)
        self.assertEqual([call.args[0] for call in scans.call_args_list], [last])
        fresh = carving.run_bounded_carving(self.root, self.root.parent / "fresh")
        self.assertEqual(result["entries"], fresh["entries"])
        self.assertEqual(result["summary"], fresh["summary"])

    def test_nested_output_does_not_become_evidence_on_resume(self):
        output = self.root / "out"
        first = carving.run_bounded_carving(self.root, output, extract=True)
        second = carving.run_bounded_carving(self.root, output, extract=True, resume=True)
        self.assertTrue(second["resume"]["resumed_from_checkpoint"])
        self.assertEqual(second["summary"], first["summary"])
        self.assertEqual(second["entries"], first["entries"])

    def test_checkpoint_hash_covers_only_the_scan_window(self):
        self.source.write_bytes(self.original + b"unscanned tail")
        options = {"max_scan_bytes": len(self.original)}
        first = carving.run_bounded_carving(self.source, self.output, **options)
        state = json.loads((self.output / carving.CARVE_CHECKPOINT_NAME).read_text())
        self.assertEqual(state["scanned_sha256"]["."], hashlib.sha256(self.original).hexdigest())
        second = carving.run_bounded_carving(self.source, self.output, resume=True, **options)
        self.assertEqual(first["entries"], second["entries"])

    def test_unverifiable_checkpoints_refused_and_audit_appended(self):
        carving.run_bounded_carving(self.source, self.output)
        checkpoint = self.output / carving.CARVE_CHECKPOINT_NAME
        state = json.loads(checkpoint.read_text())
        for changes, reason in [({"schema": "carve-checkpoint-v1"}, "schema"),
                                ({"scanned_sha256": {}}, "hashes")]:
            with self.subTest(reason=reason):
                checkpoint.write_text(json.dumps({**state, **changes}))
                with self.assertRaisesRegex(carving.CarvingError, reason):
                    carving.run_bounded_carving(self.source, self.output, resume=True)
        lines = (self.output / "rapidtriage-carve.resume-audit.jsonl").read_text().splitlines()
        self.assertEqual([json.loads(line)["event"] for line in lines], ["resume-refused"] * 2)
