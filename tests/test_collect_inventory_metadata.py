from __future__ import annotations

import errno
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import files
from rapidtriage.core.collect_engine import load_collect_extension


class CollectInventoryMetadataTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def build(self, module=None):
        index = collect.CollectionIndex(self.root)
        self.addCleanup(index.close)
        self.addCleanup(collect.remove, self.root)
        with patch.object(collect.index, "selected_module", return_value=module):
            index.build(lambda _path: False, scan_root=self.root, known_good_limit=-1,
                        media_hashes=False, files_enabled=True, scratch_dir=None)
        collect.publish(index)
        return index

    def scan_inventory(self):
        exclusions = {}
        rows, scanned = files.scan_file_candidates(
            self.root, categories=files.ALL_FILE_CATEGORIES, name_contains=(), path_contains=(),
            extensions=(), modified_after=None, modified_before=None, limit=0, exclusions=exclusions,
        )
        return [(row.name, row.size) for row in rows], scanned, exclusions

    def backends(self):
        native, _problem = load_collect_extension()
        return [None, native] if native else [None]

    def test_inventory_uses_directory_metadata_when_path_stat_failed(self):
        child = self.root / "listed.pdf"
        child.write_bytes(b"%PDF-1.4")
        expected = self.scan_inventory()
        with patch.object(collect.index, "_list_dir", return_value=([(child.name, None, errno.EACCES)], None)):
            self.build()
        self.assertEqual(self.scan_inventory(), expected)

    @unittest.skipIf(os.name == "nt", "requires POSIX search permissions")
    def test_no_search_directory_preserves_dirent_types_in_exclusion_counts(self):
        directory = self.root / "readable"
        (directory / "child").mkdir(parents=True)
        (directory / "file.pdf").write_bytes(b"sample")
        directory.chmod(0o444)
        self.addCleanup(directory.chmod, 0o755)
        if os.access(directory, os.X_OK):
            self.skipTest("account can bypass directory search permissions")
        expected = self.scan_inventory()
        self.assertEqual(expected[2]["reasons"]["directory-unreadable"], 1)
        self.assertEqual(expected[2]["reasons"]["stat-error"], 1)
        for module in self.backends():
            with self.subTest(backend=module):
                self.build(module)
                self.assertEqual(self.scan_inventory(), expected)

    def test_non_name_surrogate_reparse_directory_has_walkable_contents(self):
        directory = self.root / "virtual"
        directory.mkdir()
        child = directory / "child.pdf"
        child.write_bytes(b"sample")
        marker = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400, st_reparse_tag=0x9000001C)
        original = collect._list_dir

        def listing(path):
            entries, error = original(path)
            return [(name, marker if path / name == directory else info, err)
                    for name, info, err in entries], error

        with patch.object(collect.index, "_list_dir", side_effect=listing):
            index = self.build()
        self.assertIn(str(child), [entry.path for entry in index.glob_entries()])
        self.assertEqual(self.scan_inventory()[:2], ([(child.name, 6)], 1))
        self.assertIn(directory, [Path(parent) for parent, _, _ in collect.document_walk(self.root)])

    def test_crt_permission_error_keeps_its_errno_on_windows(self):
        original = PermissionError(errno.EACCES, "denied")
        with patch.object(os, "name", "nt"):
            replay = collect._os_error(collect._code(original), "file")
        self.assertIs(type(replay), PermissionError)
        self.assertEqual(replay.errno, errno.EACCES)
        self.assertIsNone(getattr(replay, "winerror", None))

    @unittest.skipUnless(os.name == "nt", "requires Windows error translation")
    def test_native_sharing_violation_keeps_its_winerror(self):
        original = OSError(0, "sharing violation", "file", 32)
        replay = collect._os_error(collect._code(original), "file")
        self.assertIs(type(replay), type(original))
        self.assertEqual(replay.errno, original.errno)
        self.assertEqual(replay.winerror, 32)

    @unittest.skipUnless(os.name == "nt", "requires the Windows native listing backend")
    def test_native_listing_accepts_lstat_error_without_winerror(self):
        module, reason = load_collect_extension()
        if module is None:
            self.skipTest(reason)
        (self.root / "sample").write_bytes(b"sample")
        with patch.object(os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")):
            [(entries, listing_error)] = module.list_entries([self.root], 1)
        [(name, info, code)] = entries
        self.assertEqual((name, info, listing_error), ("sample", None, None))
        replay = collect._os_error(code, name)
        self.assertIs(type(replay), PermissionError)
        self.assertEqual(replay.errno, errno.EACCES)
        self.assertIsNone(replay.winerror)

    @unittest.skipUnless(os.name == "nt", "requires FindFirstFile directory metadata")
    def test_long_child_keeps_inventory_metadata_when_lstat_is_unavailable(self):
        directory = self.root / "inventory"
        directory.mkdir()
        while len(str(directory)) < 128:
            directory /= "d" * 32
            directory.mkdir()
        child = directory / ("s" * 160 + ".pdf")
        extended = Path("\\\\?\\" + str(child))
        extended.write_bytes(b"%PDF-1.4")
        self.addCleanup(extended.unlink)
        self.assertGreaterEqual(len(str(child)), 260)
        expected = self.scan_inventory()
        self.assertEqual(expected[:2], ([(child.name, 8)], 1))
        lstat = os.lstat

        def limited_lstat(path, *args, **kwargs):
            if os.fspath(path) == str(child):
                raise OSError(0, "path too long", str(child), 206)
            return lstat(path, *args, **kwargs)

        for module in self.backends():
            with self.subTest(backend=module), patch.object(os, "lstat", limited_lstat):
                index = self.build(module)
                provider_entry = next(e for e in index.glob_entries() if e.path == str(child))
                self.assertIsNone(provider_entry.info)
                self.assertEqual(self.scan_inventory(), expected)
