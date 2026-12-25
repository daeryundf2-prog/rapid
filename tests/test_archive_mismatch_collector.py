"""Archive-extension flags over actual signature-mismatch collector records."""

import lzma
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from rapidtriage.core.extraction_failures.deleted_listing import write_deleted_log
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

    def test_a_header_of_the_file_that_took_the_storage_is_noted_and_stays_a_disguise_candidate(self):
        """The first clusters of two deleted files hold the archive another file wrote there. The traces that say so can be
        forged, so they are added to the rows and clear none."""
        names = ["10-notes.txt", "11-setup.exe"]
        with tempfile.TemporaryDirectory() as temp:
            swept = Path(temp) / "fs" / "_deleted_mft"
            swept.mkdir(parents=True)
            for name in names:
                (swept / name).write_bytes(b"PK\x03\x04" + bytes(range(60)))

            def hits(content: str) -> list[int]:
                rows = [{"output_path": f"_deleted_mft/{name}", "source_path": name[3:], "record": int(name[:2]), "content": content} for name in names]
                write_deleted_log(Path(temp), "mft", rows)
                records = list(collect_signature_mismatch_artifacts(swept.parent))
                self.assertEqual(len(records), 2)
                noted = ["signature-mismatch-class:storage-reused" in record.details["risk_flags"] for record in records]
                self.assertEqual(noted, [content == "reused"] * 2)
                return [len(collector_rule_hits(records, rule)) for rule in ("archives.ext_mismatch_container", "archives.sfx_exe")]

            self.assertEqual((hits("free"), hits("reused")), ([2, 1], [2, 1]))
