from __future__ import annotations

import errno
import hashlib
import io
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import files, hash_cache


class CollectIOErrorTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.root = self.work / "evidence"
        self.root.mkdir()
        self.index = collect.CollectionIndex(self.root)
        stack.callback(self.index.close)
        stack.callback(collect.remove, self.root)
        stack.enter_context(patch.object(collect.index, "selected_module", return_value=None))

    def build(self):
        self.index.build(lambda _path: False, scan_root=self.root, known_good_limit=-1,
                         media_hashes=False, files_enabled=True, scratch_dir=self.work)
        collect.publish(self.index)

    def test_partial_listing_reports_files_before_permission_error(self):
        nested = self.root / "nested"
        nested.mkdir()
        first = self.root / "first.txt"
        second = nested / "second.txt"
        for path in (first, second):
            path.write_bytes(b"test")
        list_dir = collect._list_dir
        denied = 5 if os.name == "nt" else errno.EACCES

        def partial_listing(path):
            entries, error = list_dir(path)
            return entries, denied if path == self.root else error

        with patch.object(collect.index, "_list_dir", partial_listing):
            self.build()
        exclusions = {}
        rows, scanned = files.scan_file_candidates(
            self.root, categories=files.ALL_FILE_CATEGORIES, name_contains=(), path_contains=(),
            extensions=(), modified_after=None, modified_before=None, limit=0, exclusions=exclusions,
        )
        self.assertCountEqual([row.name for row in rows], [first.name, second.name])
        self.assertEqual(scanned, 2)
        self.assertEqual(exclusions["reasons"]["directory-unreadable"], 1)
        self.assertEqual(list(self.index.glob_entries()), [])
        self.assertEqual(list(collect.document_walk(self.root)), [])

    def test_folder_past_the_path_limit_is_one_unread_folder(self):
        deep = self.root / "deep"
        deep.mkdir()
        (deep / "far.txt").write_bytes(b"test")
        (self.root / "near.txt").write_bytes(b"test")
        list_dir = collect._list_dir

        def too_long(path):
            entries, error = list_dir(path)
            return ([], errno.ENAMETOOLONG) if path == deep else (entries, error)

        with patch.object(collect.index, "_list_dir", too_long):
            self.build()
        exclusions = {}
        rows, scanned = files.scan_file_candidates(
            self.root, categories=files.ALL_FILE_CATEGORIES, name_contains=(), path_contains=(),
            extensions=(), modified_after=None, modified_before=None, limit=0, exclusions=exclusions,
        )
        self.assertEqual([row.name for row in rows], ["near.txt"])
        self.assertEqual(scanned, 1)
        self.assertEqual(exclusions["reasons"]["directory-unreadable"], 1)

    def make_files(self):
        payloads = {}
        for number in range(4):
            path = self.root / f"{number}.txt"
            data = f"synthetic-{number}".encode() * 1000
            path.write_bytes(data)
            payloads[path] = data
        return payloads

    def test_consumers_retry_after_build_time_open_error(self):
        path = self.root / "locked.bin"
        data = b"SQLite format 3\x00synthetic"
        path.write_bytes(data)
        with patch.object(collect.checked_read, "checked_open", side_effect=PermissionError(errno.EACCES, "locked")):
            self.build()
        with self.subTest(consumer="signature"):
            self.assertEqual(collect.read_head(path, 8), data[:8])
        with self.subTest(consumer="magic"):
            self.assertEqual(files.probe_category_magic(path, ".bin"), "sqlite")
        with self.subTest(consumer="hash"):
            self.assertEqual(hash_cache.compute_hashes_cached(path)["sha256"], hashlib.sha256(data).hexdigest())

    def test_consumers_retry_after_interrupted_extended_prefix(self):
        path = self.root / "synthetic.bin"
        data = bytearray(8192)
        data[:2] = b"MZ"
        data[60:64] = (8000).to_bytes(4, "little")
        data[8000:8004] = b"PE\x00\x00"
        path.write_bytes(data)

        class InterruptedPrefix(io.BytesIO):
            def read(self, size):
                if self.tell() >= collect.HEAD_BYTES:
                    raise OSError(errno.EIO, "interrupted read")
                return super().read(size)

        with patch.object(collect.checked_read, "checked_open", side_effect=lambda *args: InterruptedPrefix(data)):
            self.build()
        with self.subTest(consumer="magic"):
            self.assertEqual(files.probe_category_magic(path, ".bin"), "windows-pe")
        with self.subTest(consumer="hash"):
            self.assertEqual(hash_cache.compute_hashes_cached(path)["sha256"], hashlib.sha256(data).hexdigest())

    def assert_hashes_cached(self, payloads):
        with patch.object(Path, "open", side_effect=AssertionError("reopened evidence for its digest")):
            for path, data in payloads.items():
                hashes = collect.indexed_hashes(path, path.stat())
                self.assertEqual(hashes["sha256"], hashlib.sha256(data).hexdigest())

    def test_tempfile_creation_fails_after_ram_budget(self):
        payloads = self.make_files()
        with patch.object(collect.index, "MEMORY_HEAD_LIMIT", 0), patch.object(
            tempfile, "TemporaryFile", side_effect=PermissionError(errno.EACCES, "denied")
        ) as create:
            self.build()
        create.assert_called_once()
        self.assertEqual(self.index.head_bytes, 0)
        self.assert_hashes_cached(payloads)
        for path, data in payloads.items():
            self.assertIsNone(self.index.content[str(path)].head)
            self.assertEqual(collect.read_head(path, 19), data[:19])

    def test_spill_cap_preserves_saved_heads_and_releases_temporary_file(self):
        payloads = self.make_files()
        cap = collect.HEAD_BYTES + 10
        with patch.object(collect.index, "MEMORY_HEAD_LIMIT", 0), patch.object(collect.index, "SCRATCH_HEAD_LIMIT", cap):
            self.build()
        scratch = self.index.scratch
        self.assertEqual(os.fstat(scratch.fileno()).st_size, collect.HEAD_BYTES)
        saved = [p for p in payloads if self.index.content[str(p)].head is not None]
        self.assertEqual(len(saved), 1)
        with patch.object(Path, "open", side_effect=AssertionError("lost a completed spill")):
            self.assertEqual(collect.read_head(saved[0], 24), payloads[saved[0]][:24])
        for path, data in payloads.items():
            self.assertEqual(collect.read_head(path, 24), data[:24])
        self.index.close()
        self.assertTrue(scratch.closed)
        self.assertEqual(list(self.work.iterdir()), [self.root])

    def check_failed_write(self, *, short_write):
        payloads = self.make_files()

        class FullDisk(io.BytesIO):
            writes = 0

            def write(self, data):
                self.writes += 1
                if self.writes == 1:
                    return super().write(data)
                count = super().write(data[:3])
                if short_write:
                    return count
                raise OSError(errno.ENOSPC, "full")

        scratch = FullDisk()
        with patch.object(collect.index, "MEMORY_HEAD_LIMIT", 0), patch.object(tempfile, "TemporaryFile", return_value=scratch):
            self.build()
        self.assertEqual(scratch.writes, 2)
        self.assertEqual(self.index.head_bytes, 0)
        self.assert_hashes_cached(payloads)
        saved = [p for p in payloads if self.index.content[str(p)].head is not None]
        self.assertEqual(len(saved), 1)
        with patch.object(Path, "open", side_effect=AssertionError("lost a completed spill")):
            self.assertEqual(collect.read_head(saved[0], 24), payloads[saved[0]][:24])
        for path, data in payloads.items():
            self.assertEqual(collect.read_head(path, 24), data[:24])

    def test_disk_full_preserves_earlier_offsets(self):
        self.check_failed_write(short_write=False)

    def test_short_spill_write_never_publishes_partial_prefix(self):
        self.check_failed_write(short_write=True)
