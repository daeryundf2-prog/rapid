import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from functools import partial
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.run.incremental_indexing import build_run_input_fingerprint
from tests.test_d16_run import RUN_ARGS, read_json, run_cli


class ReplayFingerprintTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.source = self.base / "input"
        self.source.mkdir()
        self.note = self.source / "one.txt"
        self.note.write_bytes(b"first")
        self.original = self.base / "original"
        self.audit = self.original / "rapidtriage-run-audit.json"

    def run_original(self):
        with redirect_stdout(io.StringIO()):
            run_cli(self.source, self.original, *RUN_ARGS)

    def replay(self, name, status):
        output = self.base / name
        with redirect_stdout(io.StringIO()) as console:
            run_cli(self.source, output, "--replay-audit", str(self.audit))
        self.assertIn(f"재처리 입력 지문 비교(상한 안에서 비교): {status}", console.getvalue())
        comparison = read_json(output / self.audit.name)["provenance"]["options"]["replay_of"]["input_comparison"]
        self.assertEqual(comparison["status"], status)
        return comparison

    def test_unchanged_added_and_same_metadata_edited(self):
        self.run_original()
        original = self.replay("control", "match")
        self.assertEqual(original["original"], original["current"])
        addition = self.source / "two.txt"
        addition.write_bytes(b"second")
        changed = self.replay("added", "different")
        self.assertNotEqual(changed["original"], changed["current"])
        addition.unlink()
        st = self.note.stat()
        self.note.write_bytes(b"other")
        os.utime(self.note, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.replay("edited", "different")

    def test_truncated_fingerprint_discloses_scope(self):
        (self.source / "two.txt").write_bytes(b"second")
        bounded = partial(build_run_input_fingerprint, max_files=1)
        with patch("rapidtriage.core.run.input_proof.build_run_input_fingerprint", bounded):
            self.run_original()
            comparison = self.replay("partial", "inconclusive")
        self.assertIn("truncated", " ".join(comparison["reasons"]))

    def test_fingerprint_missing_tampered_or_unrecorded(self):
        self.run_original()
        path = self.original / "rapidtriage-run-fingerprint.json"
        content = path.read_bytes()
        path.write_bytes(content + b" ")
        self.assertIn("SHA-256", " ".join(self.replay("tampered", "unavailable")["reasons"]))
        path.unlink()
        self.replay("missing", "unavailable")
        path.write_bytes(content)
        audit = read_json(self.audit)
        audit["integrity"]["generated_outputs"] = [row for row in audit["integrity"]["generated_outputs"]
                                                    if row["label"] != "run-fingerprint"]
        self.audit.write_text(json.dumps(audit), encoding="utf-8")
        self.replay("legacy", "unavailable")

    def test_case_only_rename_is_different_even_with_same_aggregate_digest(self):
        self.run_original()
        self.note.rename(self.source / "ONE.txt")
        comparison = self.replay("renamed", "different")
        self.assertEqual(comparison["original"], comparison["current"])
        self.assertIn("relative paths", " ".join(comparison["reasons"]))

    def test_authenticated_legacy_file_with_malformed_coverage_is_inconclusive(self):
        self.run_original()
        path = self.original / "rapidtriage-run-fingerprint.json"
        fingerprint = read_json(path)
        fingerprint["content_hash_policy"] = {"max_content_hash_bytes": "unknown"}
        path.write_text(json.dumps(fingerprint), encoding="utf-8")
        audit = read_json(self.audit)
        for row in audit["integrity"]["generated_outputs"]:
            if row["label"] == "run-fingerprint":
                row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.audit.write_text(json.dumps(audit), encoding="utf-8")
        self.replay("legacy-malformed", "inconclusive")

    @unittest.skipUnless(os.name == "posix", "a literal backslash is a POSIX filename character")
    def test_literal_backslash_and_directory_separator_remain_distinct(self):
        literal = self.source / r"a\b.txt"
        self.note.rename(literal)
        self.run_original()
        self.replay("literal-control", "match")
        directory = self.source / "a"
        directory.mkdir()
        literal.rename(directory / "b.txt")
        comparison = self.replay("nested", "different")
        self.assertEqual(comparison["original"], comparison["current"])
        self.assertIn("relative paths", " ".join(comparison["reasons"]))

    def test_legacy_normalized_path_with_separators_is_ambiguous(self):
        nested = self.source / "a"
        nested.mkdir()
        self.note.rename(nested / "b.txt")
        self.run_original()
        self.replay("nested-control", "match")
        path = self.original / "rapidtriage-run-fingerprint.json"
        fingerprint = read_json(path)
        for row in fingerprint["files"]:
            row.pop("relative_path_exact", None)
        path.write_text(json.dumps(fingerprint), encoding="utf-8")
        audit = read_json(self.audit)
        for row in audit["integrity"]["generated_outputs"]:
            if row["label"] == "run-fingerprint":
                row["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.audit.write_text(json.dumps(audit), encoding="utf-8")
        comparison = self.replay("ambiguous", "inconclusive")
        self.assertIn("path separators", " ".join(comparison["reasons"]))
