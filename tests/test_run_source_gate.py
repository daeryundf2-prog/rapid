"""What ``POST /api/runs`` accepts as evidence, and which readiness package a report names.

A path is accepted only when the engine can read it: folders, and images whose tools are present
(docs/rapidtriage-user-guide.md, evidence sources). An approved source must still be the approved object
(device, inode, size, mtime; ``rapidtriage/core/approved_inputs.py``).
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.approved_inputs import approve_path

try:
    from fastapi import HTTPException

    from rapidtriage.api.app import helpers
    from rapidtriage.api.app.helpers import validate_run_evidence_source
    from rapidtriage.api.app.viewer_core.readiness_package import (
        commercial_readiness_validation_package_mode,
        commercial_readiness_validation_package_profile,
        resolve_commercial_readiness_validation_package,
    )
    from rapidtriage.core.commercial_readiness import CommercialReadinessError

    HAS_FASTAPI = True
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False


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


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for API tests")
class ReadinessPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)

    def resolve(self, value: str | None, internal: bool = False) -> Path | None:
        return resolve_commercial_readiness_validation_package(value, include_internal_validation=internal)

    def test_an_outside_package_is_named_custom_with_its_own_digest(self) -> None:
        """FIPS 180-4 example: SHA-256("abc")."""
        package = self.dir / "Package.JSON"
        package.write_bytes(b"abc")
        path = self.resolve(f" {package} ")
        profile = commercial_readiness_validation_package_profile(path)
        self.assertEqual((profile["attached"], profile["mode"], profile["size_bytes"]), (True, "custom", 3))
        self.assertEqual(profile["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(self.resolve(str(package), internal=True), path)
        self.assertEqual(commercial_readiness_validation_package_mode(path, include_internal_validation=True), "custom")

    def test_a_package_that_cannot_be_read_is_never_reported_as_attached(self) -> None:
        text = self.dir / "package.txt"
        text.write_bytes(b"{}")
        for value in (str(text), str(self.dir / "absent.json"), str(self.dir)):
            with self.subTest(value), self.assertRaises(CommercialReadinessError):
                self.resolve(value)
        gone = commercial_readiness_validation_package_profile(self.dir / "gone.json")
        self.assertEqual((gone["attached"], gone["mode"], gone["sha256"]), (False, "unreadable", ""))
        self.assertIsNone(self.resolve(None))
        with mock.patch("rapidtriage.api.app.viewer_core.readiness_package.DEFAULT_INTERNAL_VALIDATION_PACKAGE", self.dir / "gone.json"):
            for value, internal in ((None, True), ("internal", False)):
                with self.subTest(value=value), self.assertRaises(CommercialReadinessError):
                    self.resolve(value, internal)
        self.assertEqual(commercial_readiness_validation_package_mode(None, include_internal_validation=True), "internal-requested-missing")


if __name__ == "__main__":
    unittest.main()
