"""``collection_index`` takes heads and hashes from the plan of an on-demand E01 tree instead of opening each file.

Builds one synthetic NTFS volume (``tests/ntfs_volume_gen.py``), extracts it with the Rust
engine into ``<stage>/fs`` and writes the catalog and plan of an on-demand tree next to it, then builds
``CollectionIndex`` over ``stage`` with an on-demand tree requested and not, and compares.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import collection_index as collect
from rapidtriage.core import (
    e01_extract_engine,
    e01_lazy,
    e01_native,
    native_engines,
)
from tests.ntfs_volume_gen import PARTITION_SECTOR, SECTOR, build_disk_image

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1"
COLLECT_ENGINE_ENV = "RAPIDTRIAGE_COLLECT_ENGINE"


def _missing() -> str:
    module, problem = e01_extract_engine.load_extract_extension()
    return "" if module is not None else f"rapid_extract_native unavailable: {problem}"


def _contents(index: collect.CollectionIndex) -> dict[str, collect.index.Content]:
    """What the index says of each file; that of an on-demand tree is not kept, only looked up."""
    found = ((entry.path, index.content.get(entry.path)) for entry in index.glob_entries())
    return {path: record for path, record in found if record is not None}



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
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust", native_engines.E01_MATERIALIZE_ENV: "full"}
        with patch.dict(os.environ, env), patch.object(
            e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
        ):
            result = e01_native.extract_e01_native(image, [image], cls.extract_dir, include_deleted=False)
        if result["extract_engine"]["active"] != "rust":
            raise unittest.SkipTest("Rust E01 extraction engine did not run on this image")

        cls.catalog_path = cls.stage / e01_extract_engine.E01_CATALOG_FILE_NAME
        catalog_status = e01_extract_engine.run_e01_catalog(
            segments=[image], byte_offset=partition_offset, size=partition_size, out_path=cls.catalog_path,
        )
        if not catalog_status["written"] or catalog_status["files"] == 0:
            raise unittest.SkipTest(f"catalog pass did not produce rows: {catalog_status}")
        cls.catalog_files = catalog_status["files"]
        cls.write_plan()

    @classmethod
    def write_plan(cls, change=lambda entry: entry) -> None:
        entries = e01_lazy.plan_entries([], e01_lazy.catalog_rows(cls.catalog_path))
        e01_lazy.write_plan(e01_lazy.plan_path_for(cls.extract_dir), filter(None, map(change, entries)), {})

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _build_index(self, *, on_demand: bool, count_reads: list[str] | None = None) -> collect.CollectionIndex:
        index = collect.CollectionIndex(self.stage)
        self.addCleanup(index.close)
        # WHY: forcing the executor's ``_scan_file`` loop (never the native scan module) means
        # ``count_reads`` sees every byte-read open the index itself performs.
        patches = [patch.dict(os.environ, {COLLECT_ENGINE_ENV: "python"})]
        if not on_demand:
            patches.append(patch.object(collect.index, "plan_path_for", lambda folder: folder / "no plan"))
        if count_reads is not None:
            real_scan_file = collect._scan_file

            def counting(job, native_reader=None):
                count_reads.append(str(job[0]))
                return real_scan_file(job, native_reader)

            patches.append(patch.object(collect.index, "_scan_file", counting))
        with contextlib.ExitStack() as stack:
            for item in patches:
                stack.enter_context(item)
            index.build(
                lambda _path: False, scan_root=self.stage, known_good_limit=-1, media_hashes=True,
                files_enabled=True, scratch_dir=Path(self.temp.name),
            )
        return index

    def _content_snapshot(self, index: collect.CollectionIndex) -> dict[str, tuple]:
        snapshot = {}
        for path, record in _contents(index).items():
            if not str(Path(path)).startswith(str(self.extract_dir)):
                continue
            head = index.prefix(record, record.length)
            snapshot[path] = (record.length, record.head_error, record.hash_error, head)
        return snapshot

    def test_catalog_present_matches_catalog_absent(self) -> None:
        with_catalog = self._build_index(on_demand=True)
        without_catalog = self._build_index(on_demand=False)
        self.assertEqual(self._content_snapshot(with_catalog), self._content_snapshot(without_catalog))
        planned = _contents(with_catalog)
        for path, record in _contents(without_catalog).items():
            if record.hashes is not None and path in planned:
                self.assertEqual(planned[path].hashes, record.hashes)

    def test_catalog_records_carry_the_file_digests_even_unrequested(self) -> None:
        index = self._build_index(on_demand=True)
        records = {path: record for path, record in _contents(index).items() if path.startswith(str(self.extract_dir))}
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

    def test_heads_come_from_the_catalog_and_stay_out_of_memory(self) -> None:
        without_catalog = self._content_snapshot(self._build_index(on_demand=False))
        index = self._build_index(on_demand=True)
        spilled = [
            record for path, record in _contents(index).items() if path.startswith(str(self.extract_dir)) and record.length
        ]
        self.assertTrue(spilled)
        self.assertTrue(all(isinstance(record.head, e01_lazy.StoredHead) for record in spilled))
        self.assertEqual(self._content_snapshot(index), without_catalog)

    def test_catalog_covered_files_are_not_reread(self) -> None:
        reads_without: list[str] = []
        self._build_index(on_demand=False, count_reads=reads_without)
        reads_with: list[str] = []
        self._build_index(on_demand=True, count_reads=reads_with)
        extract_reads_without = [p for p in reads_without if p.startswith(str(self.extract_dir))]
        extract_reads_with = [p for p in reads_with if p.startswith(str(self.extract_dir))]
        self.assertGreater(len(extract_reads_without), 0)
        self.assertEqual(extract_reads_with, [])

    def test_a_file_of_another_size_or_outside_the_plan_is_read(self) -> None:
        entries = [entry for entry in e01_lazy.plan_entries([], e01_lazy.catalog_rows(self.catalog_path)) if not entry.is_dir]
        resized, unplanned = entries[0].relpath, entries[1].relpath
        self.addCleanup(self.write_plan)
        self.write_plan(
            lambda entry: None if entry.relpath == unplanned
            else entry._replace(size=entry.size + 1) if entry.relpath == resized else entry
        )
        reads: list[str] = []
        self._build_index(on_demand=True, count_reads=reads)
        read = {Path(p).relative_to(self.extract_dir).as_posix() for p in reads if p.startswith(str(self.extract_dir))}
        self.assertEqual(read, {resized, unplanned})


if __name__ == "__main__":
    unittest.main()
