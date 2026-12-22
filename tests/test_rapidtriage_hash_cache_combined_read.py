"""Regression tests for the combined signature/hash read (PR #256 review P1-1/P1-2/P3-1).

Synthetic files only; every tree lives under ``tempfile``.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import files, hash_cache


class CombinedReadRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        hash_cache.reset_hash_cache()
        self.addCleanup(hash_cache.reset_hash_cache)

    def test_unreadable_skip_candidate_keeps_its_signature_skip_evidence(self) -> None:
        """P1-1: a skip reason wins over duplicate hashing, read failure or not."""
        # WHY: this skip-evidence case needs a real read failure; root reads anything and Windows
        # ignores ``chmod(0)`` (measured on the PR #256 windows-latest run: files stayed readable).
        if not hasattr(os, "geteuid") or os.geteuid() == 0:
            self.skipTest("chmod(0) does not make a file unreadable here")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            payload = b"PK\x03\x04" + b"A" * 60
            for name in ("~$owner-a.docx", "~$owner-b.docx", "$Rabc.jpg", "$Rdef.jpg"):
                (root / name).write_bytes(payload)
            unreadable = [root / "~$owner-b.docx", root / "$Rdef.jpg"]
            for path in unreadable:
                os.chmod(path, 0)
            try:
                result = files.run_files_scan(root)
            finally:
                for path in unreadable:
                    os.chmod(path, 0o644)

        profile = result["file_signature_profile"]
        self.assertEqual(profile["read_error_count"], 0)
        self.assertEqual(
            profile["population"]["skip_counts"],
            {"office-owner-lock-file": 2, "recycle-bin-index-or-data": 2},
        )
        by_name = {Path(str(row["path"])).name: row for row in result["candidates"]}
        for name in ("$Rdef.jpg", "~$owner-b.docx"):
            self.assertEqual(by_name[name]["file_signature"]["status"], "not-applicable")
            self.assertIsNone(by_name[name]["file_signature"].get("error"))
        self.assertEqual(result["summary"]["duplicate_hash_profile"]["hash_error_count"], 2)

    def test_digest_read_before_a_change_is_not_cached_and_not_grouped(self) -> None:
        """P1-2: a file replaced after the combined read is re-hashed, not trusted."""

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            a = root / "a.txt"
            b = root / "b.txt"
            a.write_bytes(b"original-content-0001\n")
            b.write_bytes(b"original-content-0001\n")
            original = files.apply_file_signature_profile

            def signature_then_mutate(*args, **kwargs):
                result = original(*args, **kwargs)
                b.write_bytes(b"modified-content-0002\n")
                stat = os.stat(b)
                os.utime(b, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
                return result

            with mock.patch.object(files.scan, "apply_file_signature_profile", signature_then_mutate):
                result = files.run_files_scan(root)
            row = next(r for r in result["candidates"] if Path(str(r["path"])).name == "b.txt")
            actual = hashlib.sha256(b.read_bytes()).hexdigest()
            later = hash_cache.compute_hashes_cached(b)

        self.assertEqual(row["hashes"]["sha256"], actual)
        self.assertEqual(result["duplicate_content_groups"], [])
        self.assertEqual(later["sha256"], actual)
        self.assertEqual(dict(hash_cache._HASH_CACHE_STATS), {"hits": 1, "misses": 2, "invalidations": 0})

    def test_primed_cache_hit_covers_a_candidate_the_signature_pass_cannot_open(self) -> None:
        """P3-1: an unreadable candidate with a current cache entry is still hashed."""

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            root.mkdir()
            a = root / "a.txt"
            b = root / "b.txt"
            a.write_bytes(b"same-content\n")
            b.write_bytes(b"same-content\n")
            primed = hash_cache.compute_hashes_cached(b)
            os.chmod(b, 0)
            try:
                result = files.run_files_scan(root)
            finally:
                os.chmod(b, 0o644)

        row = next(r for r in result["candidates"] if Path(str(r["path"])).name == "b.txt")
        self.assertEqual(row["hashes"]["sha256"], primed["sha256"])
        self.assertEqual(len(result["duplicate_content_groups"]), 1)
        self.assertEqual(result["summary"]["duplicate_hash_profile"]["hash_error_count"], 0)
        self.assertEqual(dict(hash_cache._HASH_CACHE_STATS), {"hits": 1, "misses": 2, "invalidations": 0})


if __name__ == "__main__":
    unittest.main()
