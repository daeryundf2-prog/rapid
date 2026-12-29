"""Extraction must be bound to the source and every recovered byte."""

import os
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.disk_image.extraction import raw_image_source_signature
from rapidtriage.core.e01.recovered_root import (
    build_recovered_root_manifest,
    recovered_inventory_fingerprint,
    recovered_tree_matches,
)
from rapidtriage.core.e01.segments import e01_source_signature


class CheckpointTests(unittest.TestCase):
    def test_same_metadata_does_not_establish_same_source(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for suffix, signature in (("E", lambda paths: e01_source_signature(paths[0])), ("0", raw_image_source_signature)):
            parts = [root / f"part.{suffix}0{i}" for i in (1, 2)]
            for part in parts:
                part.write_bytes(b"current")
            before = signature(parts)
            last = parts[-1]
            stamp = last.stat().st_mtime_ns
            last.write_bytes(b"updated")
            os.utime(last, ns=(stamp, stamp))
            self.assertNotEqual(signature(parts), before)

    def test_legacy_clipped_inventory_cannot_confirm_missing_tail(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "copy").write_bytes(b"file")
        manifest = build_recovered_root_manifest(root)
        checkpoint = {
            "recovered_inventory_fingerprint": recovered_inventory_fingerprint(manifest),
            "recovered_root_manifest": manifest,
        }
        self.assertTrue(recovered_tree_matches(checkpoint, root))
        manifest["truncated"] = True
        self.assertFalse(recovered_tree_matches(checkpoint, root))

    def test_a_part_that_cannot_be_read_is_signed_by_its_change_time(self):
        from unittest.mock import patch

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        part = root / "disk.001"
        part.write_bytes(b"image")
        with patch("rapidtriage.core.e01.segments.compute_sha256", side_effect=OSError(5, "Input/output error")):
            signature = raw_image_source_signature([part])
            self.assertEqual(signature, raw_image_source_signature([part]))
        self.assertEqual(signature["parts"][0]["ctime_ns"], part.stat().st_ctime_ns)

    def test_an_image_too_large_to_hash_is_signed_without_reading_it(self):
        from unittest.mock import patch

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        part = root / "disk.001"
        part.write_bytes(b"image")
        with patch("rapidtriage.core.e01.segments.SIGNED_BYTES_MAX", 4), \
                patch("rapidtriage.core.e01.segments.compute_sha256", side_effect=AssertionError("read")):
            self.assertIn("ctime_ns", raw_image_source_signature([part])["parts"][0])
            self.assertIn("ctime_ns", e01_source_signature(part)["segments"][0])

    def test_a_blocked_copy_does_not_force_a_new_extraction(self):
        from unittest.mock import patch

        from rapidtriage.core.audit import compute_sha256

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("blocked.exe", "copy.txt"):
            (root / name).write_bytes(b"bytes")

        def read(path):
            if path.name == "blocked.exe":
                raise PermissionError(13, "virus")
            return compute_sha256(path)

        for limits in ({}, {"max_files": 1}):
            with self.subTest(limits), patch("rapidtriage.core.e01.recovered_root.compute_sha256", read):
                manifest = build_recovered_root_manifest(root, **limits)
                checkpoint = {"recovered_inventory_fingerprint": recovered_inventory_fingerprint(manifest), "recovered_root_manifest": manifest}
                self.assertFalse(checkpoint["recovered_inventory_fingerprint"]["covers_all_file_bytes"])
                if not limits:
                    self.assertTrue(recovered_tree_matches(checkpoint, root))
                    (root / "copy.txt").write_bytes(b"other")
                    self.assertFalse(recovered_tree_matches(checkpoint, root))

    def test_a_built_in_extraction_does_not_read_its_copies_again(self):
        from unittest.mock import patch

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("a", "b"):
            (root / name).write_bytes(b"bytes")
        manifest = build_recovered_root_manifest(root, max_files=1)
        with patch("rapidtriage.core.e01.recovered_root.compute_sha256", side_effect=AssertionError("read")):
            self.assertFalse(recovered_inventory_fingerprint(manifest, whole_tree=False)["covers_all_file_bytes"])

    def test_display_limits_do_not_limit_byte_verification(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("a", "b"):
            (root / name).write_bytes(b"before")

        def fingerprint():
            manifest = build_recovered_root_manifest(root, max_files=1, max_hash_bytes=4)
            self.assertTrue(manifest["truncated"])
            self.assertEqual(manifest["hashed_file_count"], 0)
            return recovered_inventory_fingerprint(manifest)

        for name in ("a", "b"):
            before = fingerprint()
            self.assertTrue(before["covers_all_file_bytes"])
            self.assertEqual(before["file_count"], 2)
            (root / name).write_bytes(b"edited")
            self.assertNotEqual(before, fingerprint())

    def test_identical_twins_need_two_paths_in_one_receipt(self):
        from rapidtriage.core.audit import write_audit_record
        from rapidtriage.core.deliverable_verify import verify_deliverable

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        first, second = root / "sub/a.txt", root / "a.txt"
        first.parent.mkdir()
        for path in (first, second):
            path.write_bytes(b"file")
        audit = root / "r.audit.json"
        write_audit_record(audit, command="extract", output_files=[("first", first), ("second", second)])
        self.assertEqual(verify_deliverable(audit)["verdict"], "passed")
        first.rename(root / "away")
        self.assertNotEqual(verify_deliverable(audit)["verdict"], "passed")
