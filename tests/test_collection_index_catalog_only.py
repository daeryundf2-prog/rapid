"""Files that exist only as E01 catalog rows: their listing, times, hashes and bytes.

Catalog rows are written by hand here, so these tests also run without the Rust extension.
FILETIME: [MS-DTYP] 2.3.3 (100 ns ticks since 1601-01-01 UTC).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core.collection_index import image_sources, lookup
from rapidtriage.core.e01_extract_engine import E01_CATALOG_FILE_NAME, E01_SELECTIVE_ENV

MODIFIED = 133_500_000_001_230_000  # WHY: 2024-01-17 21:20:00.123 UTC
ACCESSED = 133_500_000_610_000_000  # WHY: 2024-01-17 21:21:01 UTC


def catalog_row(path: str, data: bytes, **changes: object) -> dict[str, object]:
    return {
        "path": path, "size": len(data), "head_hex": data[:4096].hex(), "error": None,
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "modified_ticks": MODIFIED, "accessed_ticks": ACCESSED, **changes,
    }


class FakeImage:
    """Stands in for the Rust reader: returns the bytes of the requested file and range."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.volumes: list[tuple[list[str], int, int]] = []

    def read_cataloged(self, *, segments, partition_offset, partition_size, relative_path, offset, length) -> bytes:
        self.volumes.append((segments, partition_offset, partition_size))
        return self.files[relative_path][offset : offset + length]


class CatalogOnlyTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.stage = Path(os.path.realpath(self.temp)) / "stage"
        self.fs = self.stage / "fs"
        self.fs.mkdir(parents=True)
        self.movie = b"\x00\x00\x00\x18ftyp" + bytes(range(256)) * 40

    def build(self, *rows: dict[str, object] | str, image: FakeImage | None = None) -> collect.CollectionIndex:
        text = "".join((row if isinstance(row, str) else json.dumps(row)) + "\n" for row in rows)
        (self.stage / E01_CATALOG_FILE_NAME).write_text(text, encoding="utf-8")
        if image is not None:
            collect.register_e01_image_source(self.stage, segments=[Path("case.E01")], partition_offset=1048576, partition_size=999)
            self.addCleanup(image_sources._E01_IMAGE_SOURCES.pop, os.path.realpath(self.stage), None)
            loader = patch.object(collect.index, "_load_extract_module", lambda: (image, ""))
            loader.start()
            self.addCleanup(loader.stop)
        index = collect.CollectionIndex(self.stage)
        self.addCleanup(index.close)
        with patch.dict(os.environ, {E01_SELECTIVE_ENV: "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}):
            index.build(
                lambda _path: False, scan_root=self.stage, known_good_limit=-1, media_hashes=False,
                files_enabled=True, scratch_dir=self.temp,
            )
        lookup.publish(index)
        self.addCleanup(lookup.remove, self.stage)
        return index

    def test_missing_files_are_listed_with_their_catalog_size_and_times(self) -> None:
        (self.fs / "Users").mkdir()
        (self.fs / "Users" / "note.txt").write_bytes(b"on disk")
        index = self.build(
            catalog_row("Users/kim/Videos/a.mp4", self.movie),
            catalog_row("Users/\uae40/b.mp4", b"second"),
            catalog_row("top.mov", b"third!"),
        )
        listed = [Path(entry.path).relative_to(self.fs).as_posix() for entry in index.glob_entries()
                  if Path(entry.path).is_relative_to(self.fs) and Path(entry.path) != self.fs]
        self.assertCountEqual(
            listed,
            ["Users", "Users/note.txt", "Users/kim", "Users/kim/Videos", "Users/kim/Videos/a.mp4", "Users/\uae40",
             "Users/\uae40/b.mp4", "top.mov"],
        )
        info = index.entry_for(str(self.fs / "Users" / "kim" / "Videos" / "a.mp4")).stat()
        self.assertEqual(info.st_size, len(self.movie))
        self.assertEqual(datetime.fromtimestamp(info.st_mtime, timezone.utc), datetime(2024, 1, 17, 21, 20, 0, 123000, timezone.utc))
        self.assertEqual(datetime.fromtimestamp(info.st_atime, timezone.utc), datetime(2024, 1, 17, 21, 21, 1, tzinfo=timezone.utc))
        self.assertTrue(index.entry_for(str(self.fs / "Users" / "kim")).is_dir())
        self.assertFalse((self.fs / "Users" / "kim").exists())

    def test_times_keep_every_tick(self) -> None:
        """[MS-DTYP] 2.3.3: one FILETIME tick is 100 ns."""
        for ticks in (133_500_000_001_234_567, 116_444_736_000_000_001, 1):
            with self.subTest(ticks=ticks):
                index = self.build(catalog_row("a.bin", b"x", modified_ticks=ticks, accessed_ticks=ticks + 1))
                info = index.entry_for(str(self.fs / "a.bin")).stat()
                expected = (ticks - 116_444_736_000_000_000) * 100
                self.assertEqual((info.st_mtime_ns, info.st_atime_ns, info[stat.ST_MTIME]), (expected, expected + 100, expected // 10**9))

    def test_a_damaged_line_costs_only_its_own_file(self) -> None:
        with self.assertLogs(collect.index.LOGGER, "WARNING") as logs:
            index = self.build(catalog_row("one", b"1"), '{"path": "cut', "[1]", catalog_row("two", b"2"))
        self.assertEqual({relative for relative, _size in index.catalog_only.values()}, {"one", "two"})
        self.assertEqual([record.args[1] for record in logs.records], [2, 3])
        record = index.content[str(self.fs / "two")]
        self.assertEqual(index.prefix(record, 9), b"2")

    def test_hashes_head_and_bytes_are_those_of_the_named_file(self) -> None:
        other = b"other file content"
        image = FakeImage({"v/a.mp4": self.movie, "v/b.mp4": other})
        self.build(catalog_row("v/a.mp4", self.movie), catalog_row("v/b.mp4", other), image=image)
        for name, data in (("a.mp4", self.movie), ("b.mp4", other)):
            path = self.fs / "v" / name
            with self.subTest(name=name):
                info = lookup.indexed_stat(path)
                self.assertEqual(lookup.indexed_hashes(path, info)["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(lookup.read_head(path, 16), data[:16])
                self.assertEqual(lookup.magic_head(path), data[:4096])
                self.assertEqual(image.volumes, [])
                with lookup.open_content(path) as stream:
                    self.assertEqual(stream.read(), data)
                self.assertEqual(image.volumes, [(["case.E01"], 1048576, 999)])
                image.volumes.clear()

    def test_without_the_image_a_full_read_fails_instead_of_returning_the_head(self) -> None:
        self.build(catalog_row("a.mp4", self.movie))
        with self.assertRaises(OSError), lookup.open_content(self.fs / "a.mp4"):
            pass

    def test_heads_that_no_longer_fit_in_memory_come_from_their_own_row(self) -> None:
        files = {f"v/{number}.bin": bytes([number]) * (100 + number) for number in range(5)}
        with patch.object(collect.index, "MEMORY_HEAD_LIMIT", 150), patch.object(collect.index, "SCRATCH_HEAD_LIMIT", 150):
            index = self.build(*(catalog_row(name, data) for name, data in files.items()))
        for name, data in files.items():
            record = index.content[str(self.fs / Path(name))]
            self.assertEqual(index.prefix(record, record.length), data)
            self.assertEqual(index.prefix(record, 7), data[:7])

    def test_rows_that_cannot_speak_for_the_file(self) -> None:
        (self.fs / "changed.txt").write_bytes(b"written by extraction")
        image = FakeImage({"tool.exe": b"MZ" + b"\x00" * 6000})
        index = self.build(
            catalog_row("unreadable.bin", b"", error="cannot read attribute list"),
            catalog_row("changed.txt", b"a different size"),
            catalog_row("tool.exe", image.files["tool.exe"]),
            image=image,
        )
        self.assertIsNone(index.entry_for(str(self.fs / "unreadable.bin")))
        self.assertEqual(set(index.catalog_only), {str(self.fs / "tool.exe")})
        self.assertEqual(lookup.read_head(self.fs / "changed.txt", 100), b"written by extraction")
        self.assertIsNone(lookup.magic_head(self.fs / "tool.exe"))
        self.assertEqual(lookup.read_head(self.fs / "tool.exe", 5000), image.files["tool.exe"][:5000])

    def test_a_file_too_large_to_hash_has_no_hash(self) -> None:
        row = catalog_row("big.mp4", self.movie, hash_skipped=True)
        del row["md5"], row["sha1"], row["sha256"]
        self.build(row)
        path = self.fs / "big.mp4"
        # WHY: its 4096-byte head must not be hashed as if it were the file.
        self.assertIsNone(lookup.indexed_hashes(path, lookup.indexed_stat(path)))


if __name__ == "__main__":
    unittest.main()
