"""Stage S1: ``collection_index`` reads a prepare-stage E01 catalog instead of opening each
extracted file, behind ``RAPIDTRIAGE_E01_CATALOG`` (default off).

Builds one synthetic NTFS volume (``tests/ntfs_volume_gen.py``), extracts it with the Rust
engine into ``<stage>/fs`` and writes ``<stage>/catalog.jsonl`` next to it (the same layout
``e01.py``'s prepare stage produces), then builds ``CollectionIndex`` over ``stage`` with the
flag on and off and compares.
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
COLLECT_ENGINE_ENV = "RAPIDTRIAGE_COLLECT_ENGINE"


def _missing() -> str:
    if e01_native.NTFS is None:
        return "dissect.ntfs is not installed"
    module, problem = e01_extract_engine.load_extract_extension()
    return "" if module is not None else f"rapid_extract_native unavailable: {problem}"


class CatalogBackedIndexTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory
    stage: Path
    extract_dir: Path
    catalog_path: Path

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        image = Path(cls.temp.name) / "disk.raw"
        build_disk_image(image, bulk_files=24, bulk_dirs=3, seed=7)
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

        cls.catalog_path = cls.stage / e01_extract_engine.E01_CATALOG_FILE_NAME
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}):
            catalog_status = e01_extract_engine.run_e01_catalog(
                segments=[image], byte_offset=partition_offset, size=partition_size, out_path=cls.catalog_path,
            )
        if not catalog_status["written"] or catalog_status["files"] == 0:
            raise unittest.SkipTest(f"catalog pass did not produce rows: {catalog_status}")
        cls.catalog_files = catalog_status["files"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _build_index(self, *, catalog_flag: bool, count_reads: list[str] | None = None) -> collect.CollectionIndex:
        index = collect.CollectionIndex(self.stage)
        self.addCleanup(index.close)
        env = {e01_extract_engine.E01_CATALOG_ENV: "1"} if catalog_flag else {}
        # WHY: forcing the executor's ``_scan_file`` loop (never the native scan module) means
        # ``count_reads`` sees every byte-read open the index itself performs.
        env[COLLECT_ENGINE_ENV] = "python"
        patches = [patch.dict(os.environ, env)]
        if count_reads is not None:
            real_scan_file = collect._scan_file

            def counting(job, native_reader=None):
                count_reads.append(str(job[0]))
                return real_scan_file(job, native_reader)

            patches.append(patch.object(collect.index, "_scan_file", counting))
        with patches[0], (patches[1] if len(patches) > 1 else _noop()):
            index.build(
                lambda _path: False, scan_root=self.stage, known_good_limit=-1, media_hashes=True,
                files_enabled=True, scratch_dir=Path(self.temp.name),
            )
        return index

    def _content_snapshot(self, index: collect.CollectionIndex) -> dict[str, tuple]:
        snapshot = {}
        for path, record in index.content.items():
            if not str(Path(path)).startswith(str(self.extract_dir)):
                continue
            head = index.prefix(record, record.length)
            snapshot[path] = (record.length, record.head_error, record.hash_error, head)
        return snapshot

    def test_catalog_present_matches_catalog_absent(self) -> None:
        with_catalog = self._build_index(catalog_flag=True)
        without_catalog = self._build_index(catalog_flag=False)
        self.assertEqual(self._content_snapshot(with_catalog), self._content_snapshot(without_catalog))
        for path, record in without_catalog.content.items():
            if record.hashes is not None and path in with_catalog.content:
                self.assertEqual(with_catalog.content[path].hashes, record.hashes)

    def test_catalog_records_carry_the_file_digests_even_unrequested(self) -> None:
        index = self._build_index(catalog_flag=True)
        records = {path: record for path, record in index.content.items() if path.startswith(str(self.extract_dir))}
        self.assertTrue(records)
        for path, record in records.items():
            data = Path(path).read_bytes()
            self.assertEqual(
                record.hashes,
                (
                    hashlib.md5(data, usedforsecurity=False).hexdigest(),
                    hashlib.sha1(data, usedforsecurity=False).hexdigest(),
                    hashlib.sha256(data).hexdigest(),
                ),
                path,
            )

    def test_a_row_extraction_did_not_write_stays_absent_without_selective(self) -> None:
        original = self.catalog_path.read_bytes()
        self.addCleanup(self.catalog_path.write_bytes, original)
        row = json.loads(original.splitlines()[0])
        row["path"] = "never-written/too-long.bin"
        self.catalog_path.write_bytes(original + json.dumps(row).encode() + b"\n")
        index = self._build_index(catalog_flag=True)
        self.assertIsNone(index.entry_for(str(self.extract_dir / "never-written" / "too-long.bin")))
        self.assertEqual(index.catalog_only, {})

    def test_heads_past_the_head_store_limit_come_from_the_catalog(self) -> None:
        without_catalog = self._content_snapshot(self._build_index(catalog_flag=False))
        with patch.object(collect.index, "MEMORY_HEAD_LIMIT", 0), patch.object(collect.index, "SCRATCH_HEAD_LIMIT", 0):
            index = self._build_index(catalog_flag=True)
            spilled = [
                record for path, record in index.content.items()
                if path.startswith(str(self.extract_dir)) and record.length
            ]
            self.assertTrue(spilled)
            self.assertTrue(all(isinstance(record.head, collect.CatalogHead) for record in spilled))
            self.assertEqual(self._content_snapshot(index), without_catalog)

    def test_catalog_covered_files_are_not_reread(self) -> None:
        reads_without: list[str] = []
        self._build_index(catalog_flag=False, count_reads=reads_without)
        reads_with: list[str] = []
        self._build_index(catalog_flag=True, count_reads=reads_with)
        extract_reads_without = [p for p in reads_without if p.startswith(str(self.extract_dir))]
        extract_reads_with = [p for p in reads_with if p.startswith(str(self.extract_dir))]
        self.assertGreater(len(extract_reads_without), 0)
        self.assertEqual(extract_reads_with, [])

    def test_flag_off_ignores_an_existing_catalog_file(self) -> None:
        # WHY: the catalog JSONL file is on disk throughout this test class; off by default must
        # still mean every file is read, proving the flag -- not the JSONL's mere presence -- gates it.
        reads: list[str] = []
        self._build_index(catalog_flag=False, count_reads=reads)
        extract_reads = [p for p in reads if p.startswith(str(self.extract_dir))]
        self.assertEqual(len(extract_reads), self.catalog_files)

    def test_size_mismatch_and_error_rows_fall_back_to_reading(self) -> None:
        rows = [json.loads(line) for line in self.catalog_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(rows), 2)
        mismatched_row, error_row = rows[0], rows[1]
        mutated = dict(mismatched_row)
        mutated["size"] = mutated["size"] + 1
        errored = dict(error_row)
        errored["error"] = "synthetic read error"
        other_rows = rows[2:]
        tampered = Path(self.temp.name) / "tampered-catalog.jsonl"
        tampered.write_text(
            "\n".join(json.dumps(row) for row in (mutated, errored, *other_rows)) + "\n", encoding="utf-8",
        )
        original = self.catalog_path.read_bytes()
        self.catalog_path.write_bytes(tampered.read_bytes())
        try:
            reads: list[str] = []
            self._build_index(catalog_flag=True, count_reads=reads)
        finally:
            self.catalog_path.write_bytes(original)
        extract_reads = {Path(p).relative_to(self.extract_dir).as_posix() for p in reads if p.startswith(str(self.extract_dir))}
        self.assertIn(mismatched_row["path"], extract_reads)
        self.assertIn(error_row["path"], extract_reads)
        # WHY: every untouched catalog JSONL row stayed catalog-covered; only the two tampered
        # rows triggered a read, pinning that the fallback is row-scoped, not all-or-nothing.
        self.assertEqual(len(extract_reads), 2)


class _noop:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False


if __name__ == "__main__":
    unittest.main()
