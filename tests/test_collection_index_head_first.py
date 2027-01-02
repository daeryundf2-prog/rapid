"""``collection_index._HeadFirstReader``: reads inside the indexed head never open the file."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import collection_index as collect
from rapidtriage.core import files, on_demand_open
from rapidtriage.core.unread_evidence import watching

DATA = bytes(range(256)) * 40
HEAD = DATA[:4096]


class HeadFirstReaderTests(unittest.TestCase):
    def reader(self) -> tuple[collect._HeadFirstReader, list[int]]:
        opened: list[int] = []

        def open_file() -> io.BytesIO:
            opened.append(1)
            return io.BytesIO(DATA)

        return collect._HeadFirstReader("sample.bin", HEAD, len(DATA), open_file), opened

    def test_reads_inside_the_head_do_not_open_the_file(self) -> None:
        stream, opened = self.reader()
        self.assertEqual(stream.read(4), DATA[:4])
        stream.seek(100)
        self.assertEqual(stream.read(200), DATA[100:300])
        self.assertEqual(stream.tell(), 300)
        self.assertEqual(opened, [])

    def test_a_read_past_the_head_opens_the_file_once_and_returns_the_file_bytes(self) -> None:
        stream, opened = self.reader()
        stream.seek(4000)
        self.assertEqual(stream.read(500), DATA[4000:4500])
        self.assertEqual(stream.read(), DATA[4500:])
        self.assertEqual(stream.read(10), b"")
        self.assertEqual(opened, [1])

    def test_seek_from_the_end_and_a_whole_read(self) -> None:
        stream, _opened = self.reader()
        self.assertEqual(stream.seek(-16, io.SEEK_END), len(DATA) - 16)
        self.assertEqual(stream.read(), DATA[-16:])
        stream.seek(0)
        self.assertEqual(stream.read(), DATA)

    def test_a_file_shorter_than_its_head_is_served_entirely_from_the_index(self) -> None:
        opened: list[int] = []
        stream = collect._HeadFirstReader("tiny.bin", b"MDMP", 4, lambda: opened.append(1) or io.BytesIO(b"MDMP"))
        self.assertEqual(stream.read(), b"MDMP")
        self.assertEqual(opened, [])

    def test_fileno_opens_the_real_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "real.bin")
            with open(path, "wb") as handle:
                handle.write(DATA)
            stream = collect._HeadFirstReader(path, HEAD, len(DATA), lambda: open(path, "rb"))
            try:
                self.assertEqual(os.fstat(stream.fileno()).st_size, len(DATA))
            finally:
                stream.close()


class OnDemandPresenceTests(unittest.TestCase):
    def test_a_file_whose_stored_head_is_read_counts_as_opened(self) -> None:
        """The check for files with a damaged start goes through the files that a collector opened."""
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as scratch:
            root = Path(tmp)
            (root / "a.log").write_bytes(b"damaged")
            index = collect.CollectionIndex(root)
            index.build(lambda _path: False, scan_root=root, known_good_limit=-1, media_hashes=False, files_enabled=True,
                        scratch_dir=Path(scratch))
            collect.publish(index)
            self.addCleanup(collect.remove, root)
            with watching(root) as watch:
                stream = collect.head_first_stream(root / "a.log", mock.Mock(side_effect=AssertionError("the file was opened")))
                self.assertEqual(stream.read(4), b"dama")
                self.assertEqual(list(watch.unread(lambda _path, head: head == b"damaged")), [])
            self.assertEqual([path.name for path, _damaged in watch.damaged_starts()], ["a.log"])
            index.close()

    def test_an_indexed_file_is_present_without_an_lstat_only_on_an_on_demand_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_bytes(b"x")
            index = collect.CollectionIndex(root)
            self.addCleanup(index.close)
            index.build(lambda _path: False, scan_root=root, known_good_limit=-1, media_hashes=False, files_enabled=True,
                        scratch_dir=None)
            collect.publish(index)
            self.addCleanup(collect.remove, root)
            calls: list[str] = []
            real_lstat = os.lstat

            def counting(path, *args, **kwargs):
                calls.append(str(path))
                return real_lstat(path, *args, **kwargs)

            with mock.patch.object(collect.os, "lstat", counting):
                index.on_demand = True
                self.assertTrue(collect.present(root / "a.txt"))
                self.assertEqual(calls, [])
                index.on_demand = False
                self.assertTrue(collect.present(root / "a.txt"))
                self.assertEqual(len(calls), 1)


class OnDemandScopeTests(unittest.TestCase):
    def test_listing_and_resolve_ask_the_file_system_nothing_on_an_on_demand_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "d").mkdir()
            (root / "d" / "a.txt").write_bytes(b"x")
            with mock.patch.object(on_demand_open, "serves", return_value=True):
                files.enable_evidence_path_cache(root, scan_root=root, prefetch_hashes=False)
                self.addCleanup(files.disable_evidence_path_cache, root)
                index = collect.index_for(root)
                assert index is not None
                index.on_demand = True
                expected = files.sorted_evidence_files(root)
                lstats: list[str] = []
                realpaths: list[str] = []
                real_lstat, real_realpath = os.lstat, os.path.realpath

                def counting_lstat(path, *args, **kwargs):
                    lstats.append(str(path))
                    return real_lstat(path, *args, **kwargs)

                def counting_realpath(path, *args, **kwargs):
                    realpaths.append(str(path))
                    return real_realpath(path, *args, **kwargs)

                with mock.patch.object(collect.os, "lstat", counting_lstat), mock.patch(
                    "os.path.realpath", counting_realpath
                ):
                    listed = files.sorted_evidence_files(root)
                    resolved = [path.resolve() for path in listed]
            self.assertEqual(listed, expected)
            self.assertEqual([str(path) for path in resolved], [real_realpath(path) for path in listed])
            self.assertEqual((lstats, realpaths), ([], []))


if __name__ == "__main__":
    unittest.main()
