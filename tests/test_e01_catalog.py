"""Step R1 parity: the single physical-order catalog pass (``rapid_extract_native.catalog``)
against the existing Rust extraction walk (``extract_e01_native``, engine ``rust``).

Both read the same synthetic NTFS volume (``tests/ntfs_volume_gen.py``). The catalog pass never
writes file contents to disk; it must still list the same relative paths the extraction walk
writes, and for every file, sha256(extracted bytes) must equal the catalog row's sha256, with a
matching ``head_hex`` (the first 4096 bytes).

Set ``RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT=1`` (CI) to fail instead of skip when the extension
is missing, same as ``tests/test_e01_extract_rust_parity.py``.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import e01_extract_engine, e01_native
from tests.ntfs_volume_gen import PARTITION_SECTOR, SECTOR, build_disk_image

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1"
HEAD_BYTES = 4096
UNIX_EPOCH_TICKS = 116_444_736_000_000_000


def _missing() -> str:
    if e01_native.NTFS is None:
        return "dissect.ntfs is not installed"
    module, problem = e01_extract_engine.load_extract_extension()
    return "" if module is not None else f"rapid_extract_native unavailable: {problem}"


class CatalogParityTests(unittest.TestCase):
    image: Path
    temp: tempfile.TemporaryDirectory
    partition_offset: int
    partition_size: int

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        # WHY: a short temp root. The generator's fixed-entry long names (near the 180-byte
        # _safe_component cap) plus a deep default %TEMP% path exceed the 248-byte NTFS
        # long-path threshold on a machine with long paths disabled (extract.rs's check_output_path).
        cls.temp = tempfile.TemporaryDirectory()
        cls.image = Path(cls.temp.name) / "disk.raw"
        # WHY: one seeded NTFS volume covers ordinary, fragmented, sparse, resident and
        # LZNT1-compressed data-run byte layouts (tests/ntfs_volume_gen.py's module docstring).
        info = build_disk_image(cls.image, bulk_files=120, bulk_dirs=4, seed=11)
        cls.partition_offset = PARTITION_SECTOR * SECTOR
        cls.partition_size = info["volume_bytes"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _extract_tree(self) -> dict[str, tuple[int, str, str, bytes]]:
        """The existing Rust extraction walk's output tree: relative path -> (size, md5, sha256, head)."""
        # WHY: a short folder keeps the deepest extracted path under the Windows 248-character
        # limit; the test name made the Rust engine fall back (evidence: windows-long-path).
        out = Path(self.temp.name) / hashlib.md5(self._testMethodName.encode()).hexdigest()[:6]
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with patch.dict(os.environ, env):
            with patch.object(
                e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
            ):
                result = e01_native.extract_e01_native(
                    self.image, [self.image], out, include_deleted=False,
                )
        engine = result["extract_engine"]
        self.assertEqual((engine["requested"], engine["active"]), ("rust", "rust"))
        tree: dict[str, tuple[int, str, str, bytes]] = {}
        self.times: dict[str, tuple[int, int]] = {}
        for top, _dirnames, filenames in os.walk(out):
            for name in filenames:
                path = Path(top) / name
                rel = path.relative_to(out).as_posix()
                info = path.stat()
                self.times[rel] = (info.st_mtime_ns, info.st_atime_ns)
                data = path.read_bytes()
                tree[rel] = (
                    len(data),
                    hashlib.md5(data).hexdigest(),
                    hashlib.sha256(data).hexdigest(),
                    data[:HEAD_BYTES],
                )
        return tree

    def _catalog(self, **options: object) -> dict[str, dict]:
        """One JSON Lines row per file from ``catalog``, keyed by relative path."""
        module, _problem = e01_extract_engine.load_extract_extension()
        out_path = Path(self.temp.name) / f"{self._testMethodName}.jsonl"
        stats = module.catalog(
            segments=[str(self.image)],
            partition_offset=self.partition_offset,
            partition_size=self.partition_size,
            out_path=str(out_path),
            threads=4,
            **options,
        )
        self.assertEqual(stats["errors"], 0)
        rows: dict[str, dict] = {}
        for line in out_path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            rows[row["path"]] = row
        self.assertEqual(stats["files"], len(rows))
        return rows

    def test_same_paths_and_hashes_as_the_extraction_walk(self) -> None:
        extracted = self._extract_tree()
        cataloged = self._catalog()
        self.assertEqual(set(cataloged), set(extracted))
        for rel, (size, md5, sha256, head) in extracted.items():
            row = cataloged[rel]
            self.assertIsNone(row["error"], rel)
            self.assertEqual(row["size"], size, rel)
            self.assertEqual(row["md5"], md5, rel)
            self.assertEqual(row["sha256"], sha256, rel)
            self.assertEqual(row["head_hex"], head.hex(), rel)

    def test_files_past_the_hash_limit_keep_only_their_head(self) -> None:
        extracted = self._extract_tree()
        # WHY: past the NTFS resident-data size, so every file over the limit has a runlist and qualifies.
        limit = 4096
        self.assertTrue(any(size > limit for size, *_ in extracted.values()))
        cataloged = self._catalog(hash_limit=limit)
        self.assertEqual(set(cataloged), set(extracted))
        skipped = 0
        for rel, (size, md5, sha256, head) in extracted.items():
            row = cataloged[rel]
            self.assertEqual((row["size"], row["head_hex"]), (size, head.hex()), rel)
            if size > limit and row.get("hash_skipped"):
                skipped += 1
                self.assertEqual((row["md5"], row["sha256"]), ("", ""), rel)
            else:
                # WHY: a file at or under the limit, or one whose NTFS data needs the whole read
                # (compressed, resident, or runs past the volume), keeps its full digests.
                self.assertEqual((row.get("hash_skipped"), row["md5"], row["sha256"]), (None, md5, sha256), rel)
        self.assertGreater(skipped, 0)

    def _extract_tree_with_deleted(self) -> dict[str, tuple[int, str]]:
        """Like ``_extract_tree`` but with `include_deleted=True`: relative path -> (size, sha256)."""
        out = Path(self.temp.name) / (hashlib.md5((self._testMethodName + "-deleted").encode()).hexdigest()[:6])
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with patch.dict(os.environ, env):
            with patch.object(
                e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
            ):
                result = e01_native.extract_e01_native(
                    self.image, [self.image], out, include_deleted=True,
                )
        self.assertEqual(result["extract_engine"]["active"], "rust")
        tree: dict[str, tuple[int, str]] = {}
        for top, _dirnames, filenames in os.walk(out):
            for name in filenames:
                path = Path(top) / name
                rel = path.relative_to(out).as_posix()
                data = path.read_bytes()
                tree[rel] = (len(data), hashlib.sha256(data).hexdigest())
        return tree

    def _catalog_with_deleted(self) -> dict[str, dict]:
        module, _problem = e01_extract_engine.load_extract_extension()
        out_path = Path(self.temp.name) / f"{self._testMethodName}-deleted.jsonl"
        stats = module.catalog(
            segments=[str(self.image)],
            partition_offset=self.partition_offset,
            partition_size=self.partition_size,
            out_path=str(out_path),
            threads=4,
            include_deleted=True,
        )
        self.assertEqual(stats["errors"], 0)
        rows: dict[str, dict] = {}
        for line in out_path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            rows[row["path"]] = row
        self.assertEqual(stats["files"], len(rows))
        return rows

    def test_include_deleted_matches_extract_e01_native_names_and_hashes(self) -> None:
        extracted = self._extract_tree_with_deleted()
        deleted_names = [rel for rel in extracted if rel.startswith("_deleted_mft/")]
        self.assertTrue(deleted_names, "the synthetic volume's deleted-record sweep produced no rows")
        cataloged = self._catalog_with_deleted()
        self.assertEqual(set(cataloged), set(extracted))
        for rel, (size, sha256) in extracted.items():
            row = cataloged[rel]
            self.assertIsNone(row["error"], rel)
            self.assertEqual(row["size"], size, rel)
            self.assertEqual(row["sha256"], sha256, rel)

    def test_catalog_times_are_the_times_extraction_restores(self) -> None:
        extracted = self._extract_tree()
        cataloged = self._catalog()
        timed = [rel for rel in extracted if cataloged[rel]["modified_ticks"] is not None]
        self.assertTrue(timed)
        for rel in timed:
            row = cataloged[rel]
            restored = tuple(
                (row[key] - UNIX_EPOCH_TICKS) * 100 for key in ("modified_ticks", "accessed_ticks")
            )
            self.assertEqual(self.times[rel], restored, rel)


class PeHeadCatalogTests(unittest.TestCase):
    """The PE extended-head rule (``catalog.rs``'s ``Hashers``): a catalog row's ``head_hex``
    for an MZ file whose `e_lfanew` reaches past HEAD_BYTES must match collection_index.py's own
    read-path head exactly, and the row's ``pe_head`` flag must let ``_catalog_content`` serve it
    (an MZ row without that flag is never trusted, by `_catalog_content`'s own docstring)."""

    temp: tempfile.TemporaryDirectory
    stage: Path
    extract_dir: Path
    catalog_path: Path
    pe_relative = "PeFixture/sample.exe"

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        image = Path(cls.temp.name) / "disk.raw"
        build_disk_image(image, bulk_files=4, bulk_dirs=1, seed=23, pe_fixture=True)
        partition_offset = PARTITION_SECTOR * SECTOR
        partition_size = image.stat().st_size - partition_offset

        cls.stage = Path(cls.temp.name) / "stage"
        cls.extract_dir = cls.stage / "fs"
        cls.extract_dir.mkdir(parents=True)
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with patch.dict(os.environ, env), patch.object(
            e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
        ):
            result = e01_native.extract_e01_native(image, [image], cls.extract_dir, include_deleted=False)
        if result["extract_engine"]["active"] != "rust":
            raise unittest.SkipTest("Rust E01 extraction engine did not run on this image")
        cls.pe_path = cls.extract_dir / cls.pe_relative
        if not cls.pe_path.is_file():
            raise unittest.SkipTest("PE fixture was not extracted")

        cls.catalog_path = cls.stage / e01_extract_engine.E01_CATALOG_FILE_NAME
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}):
            catalog_status = e01_extract_engine.run_e01_catalog(
                segments=[image], byte_offset=partition_offset, size=partition_size, out_path=cls.catalog_path,
            )
        if not catalog_status["written"]:
            raise unittest.SkipTest(f"catalog pass did not run: {catalog_status}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _row(self) -> dict:
        for line in self.catalog_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("path") == self.pe_relative:
                return row
        self.fail(f"no catalog row for {self.pe_relative}")

    def _reference_head(self) -> bytes:
        """collection_index.py's ``_scan_file`` read-path head rule, reproduced byte for byte
        against the same extracted file (NTFS, PE, MZ header's `e_lfanew` at offset 0x3C)."""
        with self.pe_path.open("rb") as handle:
            head = handle.read(HEAD_BYTES)
            if head.startswith(b"MZ"):
                end = int.from_bytes(head[60:64], "little") + 4
                if len(head) == HEAD_BYTES and HEAD_BYTES < end <= 65540:
                    head += handle.read(end - len(head))
            return head

    def test_catalog_head_matches_the_read_path_extended_head(self) -> None:
        row = self._row()
        self.assertIsNone(row["error"])
        self.assertTrue(row.get("pe_head") is True)
        reference = self._reference_head()
        self.assertGreater(len(reference), HEAD_BYTES)
        self.assertEqual(bytes.fromhex(row["head_hex"]), reference)

    def test_catalog_content_serves_the_pe_head_row(self) -> None:
        index = collect.CollectionIndex(self.stage)
        self.addCleanup(index.close)
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}):
            index.build(
                lambda _path: False, scan_root=self.stage, known_good_limit=-1, media_hashes=True,
                files_enabled=True, scratch_dir=Path(self.temp.name),
            )
        record = index.content.get(str(self.pe_path))
        self.assertIsNotNone(record, "no Content synthesized for the PE-head catalog row")
        head = index.prefix(record, record.length)
        self.assertEqual(head, self._reference_head())


class CatalogImageTests(unittest.TestCase):
    """``rapid_extract_native.CatalogImage``: a single plan, reused across ``entries()``/``read()``
    calls (no re-walk, no second volume open), matching `extract_e01_native`'s own output exactly."""

    image: Path
    temp: tempfile.TemporaryDirectory
    partition_offset: int
    partition_size: int

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        cls.image = Path(cls.temp.name) / "disk.raw"
        build_disk_image(cls.image, bulk_files=40, bulk_dirs=3, seed=29)
        cls.partition_offset = PARTITION_SECTOR * SECTOR
        cls.partition_size = (cls.image.stat().st_size) - cls.partition_offset

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _extract_tree(self) -> dict[str, bytes]:
        out = Path(self.temp.name) / hashlib.md5(self._testMethodName.encode()).hexdigest()[:6]
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        with patch.dict(os.environ, env):
            with patch.object(
                e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
            ):
                result = e01_native.extract_e01_native(
                    self.image, [self.image], out, include_deleted=False,
                )
        self.assertEqual(result["extract_engine"]["active"], "rust")
        tree: dict[str, bytes] = {}
        self.dirs: set[str] = set()
        for top, dirnames, filenames in os.walk(out):
            for dirname in dirnames:
                rel = (Path(top) / dirname).relative_to(out).as_posix()
                self.dirs.add(rel)
            for name in filenames:
                path = Path(top) / name
                rel = path.relative_to(out).as_posix()
                tree[rel] = path.read_bytes()
        return tree

    def _catalog_image(self):
        module, _problem = e01_extract_engine.load_extract_extension()
        return module.CatalogImage(
            segments=[str(self.image)],
            partition_offset=self.partition_offset,
            partition_size=self.partition_size,
        )

    def test_write_mft_writes_the_bytes_the_python_dump_writes(self) -> None:
        out = Path(self.temp.name) / "mft"
        out.mkdir(exist_ok=True)
        written = self._catalog_image().write_mft(str(out / "rust.bin"))
        handle = e01_native.RawMediaHandle(self.image)
        self.addCleanup(handle.close)
        reader = e01_native.EwfSectorReader(handle, base=self.partition_offset, size=self.partition_size)
        fs = e01_native.NTFS(reader)
        stats = {"time_restore_skips": 0}
        expected = e01_native._dump_ntfs_system_record(fs.mft.get(0), out / "python.bin", stats)
        self.assertGreater(written, 0)
        self.assertEqual(written, expected)
        self.assertEqual((out / "rust.bin").read_bytes(), (out / "python.bin").read_bytes())

    def test_read_matches_extracted_bytes_whole_and_at_an_offset(self) -> None:
        extracted = self._extract_tree()
        image = self._catalog_image()
        for rel, data in extracted.items():
            whole = bytes(image.read(rel, 0, len(data)))
            self.assertEqual(whole, data, rel)
            if len(data) > 4:
                offset = len(data) // 2
                sliced = bytes(image.read(rel, offset, len(data) - offset))
                self.assertEqual(sliced, data[offset:], rel)

    def test_entries_list_every_extracted_file_and_directory(self) -> None:
        extracted = self._extract_tree()
        image = self._catalog_image()
        entries = image.entries()
        by_path = {path: (is_dir, size, modified, accessed) for path, is_dir, size, modified, accessed in entries}
        self.assertEqual({path for path, (is_dir, *_r) in by_path.items() if is_dir}, self.dirs)
        self.assertEqual({path for path, (is_dir, *_r) in by_path.items() if not is_dir}, set(extracted))
        for rel, data in extracted.items():
            is_dir, size, _modified, _accessed = by_path[rel]
            self.assertFalse(is_dir, rel)
            # WHY: `size` is the NTFS attribute's declared size (`Job::size`); a run that reaches
            # past the volume's end (NTFS truncation) produces fewer bytes than that, exactly as
            # `extract::copy_into` writes fewer bytes than the attribute declares.
            self.assertGreaterEqual(size, len(data), rel)

    def test_directories_are_listed_before_their_own_contents(self) -> None:
        self._extract_tree()
        image = self._catalog_image()
        seen_dirs: set[str] = set()
        for path, is_dir, _size, _modified, _accessed in image.entries():
            if is_dir:
                seen_dirs.add(path)
                continue
            parent = str(Path(path).parent.as_posix())
            if parent != ".":
                self.assertIn(parent, seen_dirs, path)


if __name__ == "__main__":
    unittest.main()
