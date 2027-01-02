"""Reading evidence on a Mac leaves the access times of its files alone."""

from __future__ import annotations

import contextlib
import io
import os
import struct
import sys
import tempfile
import unittest
from itertools import product
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import _shared
from rapidtriage.artifacts._shared import BUFFER_BYTES
from rapidtriage.artifacts.generic.ole import ole_document_profile
from rapidtriage.artifacts.generic.pdf import pdf_document_profile
from rapidtriage.artifacts.memory.minidump import parse_minidump
from rapidtriage.core.evidence_state import drive_file_system
from rapidtriage.core.run import run_triage_mode
from tests.test_resume_changed_evidence import build_evidence

# WHY: provenance: a Mac notes a read of a file whose access time is older than its modification time.
ACCESSED, MODIFIED = 1_600_000_000, 1_700_000_000
MINIDUMP = struct.pack("<4sIIIIIQ", b"MDMP", 0xA793, 0, 32, 0, 0, 0)


def access_times(files: list[Path]) -> dict[str, float]:
    return {path.name: path.stat().st_atime for path in files}


@unittest.skipUnless(sys.platform == "darwin", "only macOS lets a program read without a new access time")
class EvidenceAccessTimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        if drive_file_system(self.base) != "APFS":
            self.skipTest("the temporary folder is not on APFS")

    def test_a_run_leaves_every_access_time_of_the_evidence(self) -> None:
        evidence = self.base / "evidence"
        build_evidence(evidence)
        for name, head in (("paper.pdf", b"%PDF-1.4\n"), ("old.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), ("crash.dmp", MINIDUMP)):
            (evidence / name).write_bytes(head + bytes(4096))
        files = [path for path in evidence.rglob("*") if path.is_file()]
        for path in files:
            os.utime(path, (ACCESSED, MODIFIED))
        with contextlib.redirect_stderr(io.StringIO()):
            run_triage_mode(evidence, mode="fraud", output_dir=self.base / "out")
        self.assertEqual({name for name, when in access_times(files).items() if when != ACCESSED}, set())

    def test_a_large_file_is_read_without_a_new_access_time(self) -> None:
        readers = {"paper.pdf": pdf_document_profile, "old.doc": lambda path: ole_document_profile(path, ".doc"), "crash.dmp": parse_minidump}
        for (name, read), cloned in product(readers.items(), (True, False)):
            path = self.base / name
            path.write_bytes((MINIDUMP if name == "crash.dmp" else b"%PDF-1.4\n") + bytes(BUFFER_BYTES))
            os.utime(path, (ACCESSED, ACCESSED))
            # WHY: provenance: a clone fails with -1 when the evidence is on another drive than the temporary folder.
            no_clone = contextlib.nullcontext() if cloned else mock.patch.object(_shared, "_clone", return_value=-1)
            with self.subTest(name, cloned=cloned), no_clone:
                self.assertIsNotNone(read(path))
                self.assertEqual(path.stat().st_atime, ACCESSED)


if __name__ == "__main__":
    unittest.main()
