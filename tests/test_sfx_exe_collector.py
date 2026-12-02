"""Archive data at offset zero must not produce an SFX verdict."""

import bz2
import lzma
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.generic import collect_archive_inventory
from rapidtriage.artifacts.windows.filesystem import (
    collect_signature_mismatch_artifacts,
)
from tests.test_r5_l3_archives import alz_archive, egg_archive
from tests.triage_cases import collector_rule_hits


class SfxExeCollectorTests(unittest.TestCase):
    def test_archive_magic_in_an_exe_without_a_pe_is_not_sfx(self) -> None:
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
            # FIX-235 review: archive magic at offset zero is a mismatch, even in an .exe.
            mismatch_hits = collector_rule_hits(records, "archives.ext_mismatch_container")
            self.assertEqual({Path(records[i].path).name for i in mismatch_hits}, {*archive_headers, "renamed.jpg"})
            self.assertEqual(collector_rule_hits([*records, *collect_archive_inventory(root)], "archives.sfx_exe"), set())

    def test_renamed_compressed_files_are_mismatches_without_an_sfx_verdict(self) -> None:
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
            # FIX-235 review: all six original positives lack a preceding executable image.
            mismatch_hits = collector_rule_hits(records, "archives.ext_mismatch_container")
            self.assertEqual({Path(records[i].path).name for i in mismatch_hits}, {*archives, "other.jpg"})
            self.assertEqual(collector_rule_hits([*records, *collect_archive_inventory(root)], "archives.sfx_exe"), set())
