"""A run that lost its evidence, or could not open a part of it, never reads as a complete one."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.unanalyzed import build_unanalyzed_summary
from rapidtriage.core.docs import document_search
from rapidtriage.core.failures import DRIVE_MISSING, explain_failure
from rapidtriage.core.run import run_triage_mode


class UnreadEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base / "증거"
        self.root.mkdir()
        for name in ("가.txt", "나.txt", "다.txt"):
            (self.root / name).write_text(name, encoding="utf-8")

    def outcome(self) -> tuple[str, dict[str, object]]:
        summary = run_triage_mode(self.root, mode="fraud", output_dir=self.base / "out")
        return str(summary["plan"]["outcome"]), summary

    def test_evidence_that_vanishes_while_its_documents_are_read_ends_the_run(self) -> None:
        read = document_search._extract_candidate_text

        def pulled(*args: object, **named: object) -> object:
            shutil.rmtree(self.root, ignore_errors=True)
            return read(*args, **named)

        with patch.object(document_search, "_extract_candidate_text", pulled), self.assertRaises(OSError) as raised:
            self.outcome()
        self.assertEqual(explain_failure(raised.exception)["code"], DRIVE_MISSING)

    def test_a_document_that_cannot_be_opened_leaves_the_run_partial_and_is_counted(self) -> None:
        read = document_search.extract_document_text

        def refused(path: Path, *args: object, **named: object) -> object:
            if path.name == "나.txt":
                raise PermissionError(13, "denied", str(path))
            return read(path, *args, **named)

        with patch.object(document_search, "extract_document_text", refused):
            outcome, summary = self.outcome()
        self.assertEqual(outcome, "partial")
        groups = {row["reason_id"]: row["count"] for row in build_unanalyzed_summary([], run_summary=summary)["groups"]}
        self.assertEqual(groups.get("file-not-read"), 1)

    def test_a_damaged_document_is_no_unread_evidence(self) -> None:
        (self.root / "라.docx").write_bytes(b"PK\x03\x04 cut")
        self.assertEqual(self.outcome()[0], "complete")

    def test_an_empty_folder_is_not_a_complete_result(self) -> None:
        for path in self.root.iterdir():
            path.unlink()
        outcome, summary = self.outcome()
        self.assertEqual(outcome, "partial")
        self.assertIn("파일이 하나도 없음", json.dumps(summary["plan"], ensure_ascii=False))

    def test_folders_and_damage_are_counted(self) -> None:
        recorded = {"unopened_folders": {"count": 2}, "image_damage_notes": ["섹터 10개를 읽지 못했습니다."], "documents": {"unread_files": {"count": 0}}}
        found = build_unanalyzed_summary([], run_summary={"disclosures": recorded})
        self.assertEqual({row["reason_id"]: row["count"] for row in found["groups"]}, {"folder-not-opened": 2, "image-damaged": 1})


if __name__ == "__main__":
    unittest.main()
