"""Exercise the archive signature branch with rows produced by the filesystem collector."""

import bz2
import lzma
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from tests.test_r5_l3_archives import alz_archive, egg_archive
from tests.triage_cases import collector_rule_hits


class SfxExeCollectorTests(unittest.TestCase):
    def test_only_exe_mismatches_with_archive_magic_are_flagged(self) -> None:
        archive_headers = {
            "zip.exe": (b"PK\x05\x06" + bytes(18), "zip-ooxml"),
            "rar.exe": (b"Rar!\x1a\x07\x01\x00", "rar"),
            "seven.exe": (b"7z\xbc\xaf\x27\x1c", "7zip"),
            "gzip.exe": (b"\x1f\x8b\x08", "gzip"),
        }
        controls = {
            "renamed.jpg": (archive_headers["zip.exe"][0], "zip-ooxml"),
            "document.exe": (b"%PDF-1.4\n", "pdf"),
            "empty-header.exe": (bytes(32), "zero-filled"),
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, (header, _) in (archive_headers | controls).items():
                (root / name).write_bytes(header)
            records = list(collect_signature_mismatch_artifacts(root))
            self.assertEqual(
                {Path(row.path).name: row.details["detected_signature_kind"] for row in records},
                {name: kind for name, (_, kind) in (archive_headers | controls).items()},
            )
            hits = collector_rule_hits(records, "archives.sfx_exe")
            self.assertEqual({Path(records[index].path).name for index in hits}, set(archive_headers))

    def test_archive_headers_in_exe_mismatch_rows(self) -> None:
        archives = {
            # One uncompressed member (note.txt, one byte).
            "cabinet.exe": bytes.fromhex(
                "4d534346000000004e000000000000002c00000000000000030101000100000000000000"  # CFHEADER
                "4500000001000000"  # CFFOLDER
                "010000000000000000002100000020006e6f74652e74787400"  # CFFILE
                "000000000100010078"  # CFDATA
            ),
            "xz.exe": lzma.compress(b"synthetic"),
            "bz.exe": bz2.compress(b"synthetic"),
            "bz-empty.exe": bz2.compress(b""),
            "egg.exe": egg_archive(),
            "alz.exe": alz_archive([]),
        }
        controls = {
            "bz-text.exe": b"BZh is a file marker in these notes",
            "egg-text.exe": b"EGGA is a file marker in these notes",
            "other.jpg": archives["xz.exe"],
        }
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, data in (archives | controls).items():
                (root / name).write_bytes(data)
            records = list(collect_signature_mismatch_artifacts(root))
            self.assertEqual(
                {Path(row.path).name: row.details["header_hex"] for row in records},
                {name: data[:16].hex() for name, data in (archives | controls).items()},
            )
            hits = collector_rule_hits(records, "archives.sfx_exe")
            self.assertEqual({Path(records[index].path).name for index in hits}, set(archives))
