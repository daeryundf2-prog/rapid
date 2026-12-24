"""A marked document row carries the times and the deletion the files output recorded for the same file."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.submission import recorded_file_times

ORIGINAL = "2020-11-16T11:36:23.1238044+00:00"


class DocumentTimeTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.path = self.root / "보고.docx"
        self.path.write_bytes(b"PK")

    def times(self, files: dict[str, object] | None) -> dict[str, object]:
        docs = {"command": "docs", "candidates": [{"path": str(self.path), "kind": "docx", "modified_at_origin": "acquisition-copy"}]}
        (self.root / "rapidtriage-docs.json").write_text(json.dumps(docs), encoding="utf-8")
        if files is not None:
            (self.root / "rapidtriage-files.json").write_text(json.dumps(files), encoding="utf-8")
        reference = {
            "file": str(self.root / "rapidtriage-docs.json"), "command": "docs", "pointer": "/candidates/0",
            "row_verification": {"status": "verified"},
        }
        return recorded_file_times(reference, self.path, {})

    def test_times_and_deletion_come_from_the_file_row_of_the_same_path(self) -> None:
        row = {
            "path": str(self.path), "time_origin": "acquisition-copy", "fs_modified_at": ORIGINAL, "is_deleted": True,
            "recovery": {"original_relative_path": "Users/kim/보고.docx", "limitations": ["덮어썼을 수 있음"]},
        }
        times = self.times({"command": "files", "candidates": [{"path": "other"}, row]})
        self.assertEqual((times["original_modified_at"], times["original_modified_at_origin"]), (ORIGINAL, "listing"))
        self.assertEqual(times["deleted_file"], {"original_path": "Users/kim/보고.docx", "limits": ["덮어썼을 수 있음"]})

    def test_without_a_file_row_the_time_stays_that_of_the_copy(self) -> None:
        for files in (None, {"command": "files", "candidates": [{"path": "other"}]}):
            times = self.times(files)
            self.assertEqual((times["original_modified_at"], times["modified_at_subject"]), (None, "acquisition-copy"))
