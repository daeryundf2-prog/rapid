"""What ``POST /api/runs`` accepts as evidence.

A path is accepted only when the engine can read it: folders, and images whose tools are present
(docs/rapidtriage-user-guide.md, evidence sources). An approved source must still be the approved object
(device, inode, size, mtime; ``rapidtriage/core/approved_inputs.py``).
"""

from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.approved_inputs import approve_path
from tests.ewf_writer import ewf_segments, ex01_file

HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None
if HAS_FASTAPI:
    from fastapi import HTTPException

    from rapidtriage.api.app import helpers
    from rapidtriage.api.app.helpers import validate_run_evidence_source


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class RunEvidenceSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name).resolve()

    def refused(self, path: Path | str, approved: dict | None = None) -> str:
        with self.assertRaises(HTTPException) as raised:
            validate_run_evidence_source(str(path), approved)
        self.assertEqual(raised.exception.status_code, 400)
        return str(raised.exception.detail)

    def test_missing_and_unreadable_kinds_are_refused_before_a_run_is_queued(self) -> None:
        validate_run_evidence_source(str(self.dir))
        self.assertIn("nowhere", self.refused(self.dir / "nowhere"))
        note = self.dir / "note.txt"
        note.write_text("not an image", encoding="utf-8")
        self.assertIn("Mount or export", self.refused(note))
        if os.name != "nt":
            self.assertIn("C:\\evidence", self.refused("C:\\evidence"))

    def test_approved_folder_may_gain_files_but_not_be_exchanged(self) -> None:
        folder = self.dir / "evidence"
        folder.mkdir()
        approved = {str(folder): approve_path(folder)}
        (folder / "new.txt").write_text("x", encoding="utf-8")
        validate_run_evidence_source(str(folder), approved)
        folder.rename(self.dir / "moved")
        folder.mkdir()
        self.assertIn("changed", self.refused(folder, approved))
        folder.rmdir()
        folder.write_bytes(b"a file now")
        self.refused(folder, approved)

    def test_approved_ewf_needs_a_readable_header_even_when_the_reader_is_available(self) -> None:
        for suffix, data in (("E01", ewf_segments(bytes(512))[0]), ("Ex01", ex01_file(bytes(512)))):
            image = self.dir / f"disk.{suffix}"
            with self.subTest(suffix=suffix), mock.patch("rapidtriage.core.e01_native.native_e01_available", return_value=True):
                image.write_bytes(data[:8])
                self.assertIn("헤더", self.refused(image, {str(image): approve_path(image)}))
                image.write_bytes(data)
                validate_run_evidence_source(str(image), {str(image): approve_path(image)})

    def test_approved_image_needs_its_own_bytes_and_its_tools(self) -> None:
        image = self.dir / "disk.dd"
        image.write_bytes(b"\x00" * 512)
        approved = {str(image): approve_path(image)}
        with mock.patch.object(helpers, "missing_raw_image_tools", return_value=["mmls", "tsk_recover"]):
            self.assertIn("mmls, tsk_recover", self.refused(image, approved))
        with mock.patch.object(helpers, "missing_raw_image_tools", return_value=[]):
            validate_run_evidence_source(str(image), approved)
            image.write_bytes(b"\x00" * 513)
            self.assertIn("changed", self.refused(image, approved))
        note = self.dir / "note.txt"
        note.write_bytes(b"x")
        self.assertIn(".txt", self.refused(note, {str(note): approve_path(note)}))


if __name__ == "__main__":
    unittest.main()
