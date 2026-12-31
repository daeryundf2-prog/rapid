"""A folder with more entries than one packed part holds answers like its listing by the operating system."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import collection_index as collect
from rapidtriage.core.collection_index import listing
from rapidtriage.core.link_safe_walk import iter_files_no_links


class PackedListingTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        (self.root / "sub").mkdir(parents=True)
        for number in range(23):
            (self.root / f"File{number:02d}.txt").write_bytes(b"x" * number)
            (self.root / "sub" / f"file {number} 한글.bin").write_bytes(b"")
        part = mock.patch.object(listing._DirectoryEntries, "_PART", 4)
        part.start()
        self.addCleanup(part.stop)
        self.index = collect.CollectionIndex(self.root)
        self.addCleanup(self.index.close)
        self.index.build(
            lambda path: path.name in {"File07.txt", "sub"}, scan_root=self.root, known_good_limit=-1, media_hashes=False,
            files_enabled=True, scratch_dir=None,
        )

    def test_every_entry_is_found_by_name_and_in_order(self) -> None:
        entries, error = self.index.directories[str(self.root)]
        self.assertIsNone(error)
        self.assertGreater(len(entries.parts), 4)
        names = [item.name for item in os.scandir(self.root)]
        self.assertEqual([entry.name for entry in entries], names)
        for name in names:
            entry = entries.get(name)
            self.assertEqual(entry.path, str(self.root / name))
            self.assertEqual(entry.info, os.lstat(self.root / name))
            self.assertEqual(entry.info.st_mtime_ns, os.lstat(self.root / name).st_mtime_ns)
            self.assertEqual(entry.visible, name not in {"File07.txt", "sub"})
        self.assertIsNone(entries.get("file00.txt"))
        self.assertNotIn(str(self.root / "sub"), self.index.directories)

    def test_the_directory_entry_says_what_the_listing_said(self) -> None:
        entries, _error = self.index.directories[str(self.root)]
        for item in os.scandir(self.root):
            entry = entries.get(item.name)
            self.assertEqual(entry.stat(follow_symlinks=False).st_size, item.stat(follow_symlinks=False).st_size)
            self.assertEqual((entry.is_dir(), entry.is_file(), entry.is_symlink()), (item.is_dir(), item.is_file(), item.is_symlink()))

    def test_a_walk_has_the_order_of_a_walk_without_the_index(self) -> None:
        collect.publish(self.index)
        self.addCleanup(collect.remove, self.root)
        expected = list(iter_files_no_links(self.root, prune_dir=lambda path: path.name == "sub"))
        self.assertEqual(
            list(iter_files_no_links(self.root, prune_dir=lambda path: path.name == "sub", scandir=collect.scandir)), expected
        )


if __name__ == "__main__":
    unittest.main()
