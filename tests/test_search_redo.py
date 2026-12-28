"""Synthetic regression cases for search, timeline and file inventory."""
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.core.files import run_files_scan


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "files"
        self.root.mkdir()
        (self.root / "a.txt").write_bytes(b"hello")
        self.sha = hashlib.sha256(b"hello").hexdigest()
        self.feed = self.root.parent / "feed.csv"

    def test_reference_is_never_authoritative(self):
        self.feed.write_text(f"sha256,reference\n,{self.sha}\n")
        scan = run_files_scan(self.root, known_good_hash_feeds=[self.feed], hide_known_good=True)
        self.assertEqual(len(scan["candidates"]), 1)

    def test_unique_file_retains_feed_hash(self):
        self.feed.write_text(f"sha256,name\n{self.sha},a.txt\n")
        scan = run_files_scan(self.root, known_good_hash_feeds=[self.feed])
        self.assertEqual(scan["candidates"][0]["hashes"]["sha256"], self.sha)
        self.assertEqual(scan["summary"]["hashed_candidate_count"], 1)
