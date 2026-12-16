"""Archive-extension flags over actual signature-mismatch collector records."""

import lzma
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from tests.triage_cases import collector_rule_hits


class ArchiveMismatchCollectorTests(unittest.TestCase):
    def test_archive_magic_under_foreign_extensions(self):
        samples = {
            "zip.jpg": (b"PK\x03\x04", "zip-ooxml"),
            "rar.pdf": (b"Rar!\x1a\x07\x01\x00", "rar"),
            "seven.png": (b"7z\xbc\xaf\x27\x1c", "7zip"),
            "gzip.gif": (b"\x1f\x8b\x08", "gzip"),
            "packed.jpg": (lzma.compress(b"synthetic"), "binary-unknown"),
            "photo.png": (b"\xff\xd8\xff", "jpeg"),
            "prefetch.pf": (b"\x1f\x8b\x08", "gzip"),
            "container.docx": (b"Rar!\x1a\x07\x00", "rar"),
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, (header, _) in samples.items():
                (root / name).write_bytes(header)
            records = list(collect_signature_mismatch_artifacts(root))
        self.assertCountEqual(
            [(Path(record.path).name, record.details["detected_signature_kind"]) for record in records],
            [(name, kind) for name, (_, kind) in samples.items()],
        )
        hits = collector_rule_hits(records, "archives.ext_mismatch_container")
        self.assertEqual({Path(records[i].path).name for i in hits}, {"zip.jpg", "rar.pdf", "seven.png", "gzip.gif", "packed.jpg"})
