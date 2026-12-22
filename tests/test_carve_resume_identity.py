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

    def _extract(self, root, *, resume=False):
        return carving.run_bounded_carving(root, self.output, kinds=["pdf"], extract=True, resume=resume)

    def _extracts(self):
        return {p.name: p.read_bytes() for p in (self.output / "carved").iterdir()}

    def _interrupt_after_first_extract(self):
        write = carving._write_checkpoint

        def interrupt(*args, **kwargs):
            if list((self.output / "carved").glob("*.pdf")):
                raise InterruptedError("before publishing progress")
            return write(*args, **kwargs)

        with patch.object(carving.run, "_write_checkpoint", side_effect=interrupt):
            with self.assertRaisesRegex(InterruptedError, "publishing progress"):
                self._extract(self.root)
        self.assertEqual(list(self._extracts().values()), [self.original])

    def _assert_refused_without_writes(self, root):
        audit = self.output / carving.CARVE_RESUME_AUDIT

        def snapshot():
            return {p: p.read_bytes() for p in self.output.rglob("*") if p.is_file() and p != audit}

        before = snapshot()
        with self.assertRaises(carving.CarvingError):
            self._extract(root, resume=True)
        self.assertEqual(snapshot(), before)
        refusal = json.loads(audit.read_text(encoding="utf-8"))  # exactly one audit record
        self.assertEqual(refusal["event"], "resume-refused")
        self.assertEqual(refusal["root"], str(root))
        return refusal["reason"]

    def test_first_extract_before_progress_cannot_mix_other_root(self):
        self._interrupt_after_first_extract()
        other = self.root.parent / "second"
        other.mkdir()
        (other / self.source.name).write_bytes(self.replacement)
        self.assertIn("root", self._assert_refused_without_writes(other))

    def test_orphan_extract_without_checkpoint_is_preserved_and_refused(self):
        carved = self.output / "carved"
        carved.mkdir(parents=True)
        (carved / "old.pdf").write_bytes(self.replacement)
        self._assert_refused_without_writes(self.root)

    def test_pending_source_with_restored_mtime_refused_before_any_more_extracts(self):
        middle = self.root / "middle.bin"
        pending = self.root / "pending.bin"
        middle.write_bytes(self.original)
        pending.write_bytes(self.original)
        scan = carving._scan_source

        def interrupt(path, **kwargs):
            if path == middle:
                raise KeyboardInterrupt
            return scan(path, **kwargs)

        with patch.object(carving.run, "_scan_source", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self._extract(self.root)
        checkpoint = json.loads((self.output / carving.CARVE_CHECKPOINT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["completed_sources"], [self.source.name])
        stamp = pending.stat()
        pending.write_bytes(self.replacement)
        os.utime(pending, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        self.assertIn(pending.name, self._assert_refused_without_writes(self.root))

    def test_first_extract_replays_byte_identically_for_unchanged_input(self):
        (self.root / "last.bin").write_bytes(self.replacement)
        self._interrupt_after_first_extract()
        resumed = self._extract(self.root, resume=True)
        extracts = self._extracts()
        self.assertCountEqual(extracts.values(), [self.original, self.replacement])
        self.output.rename(self.output.with_name("resumed"))
        fresh = self._extract(self.root)
        self.assertEqual(extracts, self._extracts())
        for key in ("entries", "summary", "skipped"):
            self.assertEqual(resumed[key], fresh[key])

    def test_initial_checkpoint_publish_failure_leaves_no_extracted_files(self):
        with patch.object(os, "replace", side_effect=InterruptedError("checkpoint publication")):
            with self.assertRaisesRegex(InterruptedError, "checkpoint publication"):
                self._extract(self.root)
        self.assertFalse(any((self.output / "carved").glob("*")))
        self.assertFalse((self.output / carving.CARVE_CHECKPOINT_NAME).exists())
        self._extract(self.root, resume=True)
        self.assertEqual(list(self._extracts().values()), [self.original])

    def test_pending_source_rewritten_after_resume_check_cannot_publish_new_bytes(self):
        pending = self.root / "pending.bin"
        pending.write_bytes(self.original)
        scan = carving._scan_source

        def stop_before_pending(path, **kwargs):
            if path == pending:
                raise KeyboardInterrupt
            return scan(path, **kwargs)

        with patch.object(carving.run, "_scan_source", side_effect=stop_before_pending):
            with self.assertRaises(KeyboardInterrupt):
                self._extract(self.root)

        def rewrite_before_scan(path, **kwargs):
            self.assertEqual(path, pending)
            stamp = path.stat()
            path.write_bytes(self.replacement)
            os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            return scan(path, **kwargs)

        with patch.object(carving.run, "_scan_source", side_effect=rewrite_before_scan):
            self.assertIn(pending.name, self._assert_refused_without_writes(self.root))

    def test_report_only_candidate_reads_the_verified_bytes_after_seek(self):
        with patch.object(carving.run, "_scan_source", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                carving.run_bounded_carving(self.source, self.output, kinds=["pdf"])
        build = carving._build_candidate_entry

        def rewrite_before_candidate_read(handle, **kwargs):
            stamp = self.source.stat()
            self.source.write_bytes(self.replacement)
            os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
            return build(handle, **kwargs)

        with patch.object(carving.scan, "_build_candidate_entry", side_effect=rewrite_before_candidate_read):
            report = carving.run_bounded_carving(self.source, self.output, kinds=["pdf"], resume=True)
        self.assertEqual([row["sha256"] for row in report["entries"]], [hashlib.sha256(self.original).hexdigest()])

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
        record = json.loads(audit.read_text(encoding="utf-8"))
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

        with patch.object(carving.run, "_scan_source", side_effect=interrupt):
            with self.assertRaises(SimulatedInterruption):
                carving.run_bounded_carving(self.root, self.output)
        stamp = self.source.stat()
        self.source.write_bytes(self.replacement)
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with self.assertRaisesRegex(carving.CarvingError, "cannot resume"):
            carving.run_bounded_carving(self.root, self.output, resume=True)
        self.source.write_bytes(self.original)
        os.utime(self.source, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        with patch.object(carving.run, "_scan_source", wraps=scan) as scans:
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
        state = json.loads((self.output / carving.CARVE_CHECKPOINT_NAME).read_text(encoding="utf-8"))
        self.assertEqual(state["scanned_sha256"]["."], hashlib.sha256(self.original).hexdigest())
        second = carving.run_bounded_carving(self.source, self.output, resume=True, **options)
        self.assertEqual(first["entries"], second["entries"])

    def test_unverifiable_checkpoints_refused_and_audit_appended(self):
        carving.run_bounded_carving(self.source, self.output)
        checkpoint = self.output / carving.CARVE_CHECKPOINT_NAME
        state = json.loads(checkpoint.read_text(encoding="utf-8"))
        for changes, reason in [({"schema": "carve-checkpoint-v1"}, "schema"),
                                ({"scanned_sha256": {}}, "hashes")]:
            with self.subTest(reason=reason):
                checkpoint.write_text(json.dumps({**state, **changes}), encoding="utf-8")
                with self.assertRaisesRegex(carving.CarvingError, reason):
                    carving.run_bounded_carving(self.source, self.output, resume=True)
        lines = (self.output / "rapidtriage-carve.resume-audit.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual([json.loads(line)["event"] for line in lines], ["resume-refused"] * 2)
