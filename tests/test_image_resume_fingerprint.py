"""``--resume`` of an image run: the copy made from the image is proved by the image files and its whole listing."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.run.incremental_indexing import (
    build_run_evidence_identity,
    build_run_input_fingerprint,
    fingerprint,
    fingerprint_reuse_blockers,
    incremental_fingerprints_equivalent,
)
from tests.ewf_writer import CHUNK, ewf_segments

LIMIT = 3


class ImageCopyFingerprintTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        for number, data in enumerate(ewf_segments(bytes(CHUNK * 4), chunks_per_segment=2), start=1):
            (self.base / f"disk.E{number:02d}").write_bytes(data)
        self.copy = self.base / "copy"
        (self.copy / "Users").mkdir(parents=True)
        for index in range(LIMIT + 4):
            (self.copy / "Users" / f"note{index}.txt").write_bytes(b"x" * (index + 1))

    def fingerprint(self, source: str = "disk.E01", kind: str = "e01-derived", **limits: int) -> dict[str, object]:
        identity = build_run_evidence_identity(str(self.base / source), input_kind=kind, scan_root=self.copy)
        built = build_run_input_fingerprint(self.copy, evidence_identity=identity, **{"max_files": LIMIT, **limits})
        return json.loads(json.dumps(built))

    def test_a_copy_past_the_file_limit_is_the_same_evidence(self) -> None:
        first = self.fingerprint(max_content_hash_bytes=2)
        self.assertEqual((len(first["files"]), first["summary"]["listed_only_file_count"]), (LIMIT, 4))
        self.assertEqual(fingerprint_reuse_blockers(first, self.fingerprint(max_content_hash_bytes=2)), [])
        self.assertTrue(incremental_fingerprints_equivalent(first, self.fingerprint(max_content_hash_bytes=2)))

    def test_any_change_of_the_copy_past_the_limit_is_seen(self) -> None:
        first, last = self.fingerprint(), self.copy / "Users" / f"note{LIMIT + 3}.txt"

        def grow() -> None:
            last.write_bytes(b"changed length")

        def touch() -> None:
            os.utime(last, ns=(1, 1))

        for change in (grow, touch, last.unlink):
            with self.subTest(change=change.__name__):
                change()
                current = self.fingerprint()
                self.assertFalse(incremental_fingerprints_equivalent(first, current))
                first = current

    def test_another_segment_file_is_another_image(self) -> None:
        first = self.fingerprint()
        os.utime(self.base / "disk.E02", ns=(1, 1))
        self.assertIn("evidence identity changed", " ".join(fingerprint_reuse_blockers(first, self.fingerprint())))

    def test_a_source_whose_files_are_not_all_known_keeps_the_strict_rule(self) -> None:
        (self.base / "disk.vmdk").write_bytes(b"KDMV")
        for source, kind in (("copy", "folder"), ("disk.vmdk", "disk-image-derived")):
            with self.subTest(source=source):
                strict = self.fingerprint(source, kind)
                self.assertEqual(strict["summary"]["listed_only_file_count"], 0)
                self.assertFalse(incremental_fingerprints_equivalent(strict, strict))

    def test_a_listing_that_ends_early_proves_nothing(self) -> None:
        files = sorted((self.copy / "Users").iterdir())

        def broken(*_args: object) -> tuple[Iterator[Path], dict[str, str]]:
            def rows() -> Iterator[Path]:
                yield from files[: LIMIT + 1]
                raise OSError("device removed")

            return rows(), {}

        with patch.object(fingerprint, "fingerprint_metadata", broken):
            cut = self.fingerprint()
        self.assertTrue(cut["summary"]["truncated"])
        self.assertFalse(incremental_fingerprints_equivalent(cut, cut))


if __name__ == "__main__":
    unittest.main()
