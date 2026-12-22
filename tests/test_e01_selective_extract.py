"""Stages S2+S3: selective E01 extraction (``RAPIDTRIAGE_E01_SELECTIVE``, default off, implies
``RAPIDTRIAGE_E01_CATALOG``).

Builds one synthetic NTFS volume (``tests/ntfs_volume_gen.py``) and extracts it with the Rust
engine twice: once with the flag off (today's full extraction, the reference) and once with it
on (``.exe``/``.dll``/``.sys``/``.mui`` files never written to ``fs/``, catalog-only). Compares the
two through ``CollectionIndex`` -- the shared choke point every collector's listing and content
read goes through (``rapidtriage/core/files.py``) -- rather than re-opening files directly, so a
regression in the catalog-only listing/content path shows up the same way it would for a real
collector.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import filesystem as fs_collectors
from rapidtriage.core import collection_index as collect
from rapidtriage.core import e01_extract_engine, e01_native
from rapidtriage.core import files as files_module
from tests.collection_patch import patch_lookup
from tests.ntfs_volume_gen import PARTITION_SECTOR, SECTOR, build_disk_image

NEVER_SKIP_NAMES = e01_extract_engine.SELECTIVE_EXTRACT_NEVER_SKIP_NAMES

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1"


def _missing() -> str:
    if e01_native.NTFS is None:
        return "dissect.ntfs is not installed"
    module, problem = e01_extract_engine.load_extract_extension()
    return "" if module is not None else f"rapid_extract_native unavailable: {problem}"


class SelectiveExtractTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory
    image: Path
    partition_offset: int
    partition_size: int
    full_stage: Path
    selective_stage: Path

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        cls.image = Path(cls.temp.name) / "disk.raw"
        build_disk_image(cls.image, bulk_files=16, bulk_dirs=2, seed=9, selective_extract_fixtures=True)
        cls.partition_offset = PARTITION_SECTOR * SECTOR
        cls.partition_size = cls.image.stat().st_size - cls.partition_offset

        cls.full_stage = Path(cls.temp.name) / "full"
        cls.selective_stage = Path(cls.temp.name) / "selective"
        cls.full_result = cls._extract(cls.full_stage, selective=False)
        cls.selective_result = cls._extract(cls.selective_stage, selective=True)
        if cls.full_result["extract_engine"]["active"] != "rust":
            raise unittest.SkipTest("Rust E01 extraction engine did not run on this image")
        if not cls.selective_result["extract_engine"]["active"] == "rust":
            raise unittest.SkipTest("Rust E01 extraction engine did not run on the selective image")
        if int(cls.selective_result["stats"].get("skipped_files") or 0) == 0:
            raise unittest.SkipTest("selective extraction skipped nothing on this image (nothing to pin)")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    @classmethod
    def _extract(cls, stage: Path, *, selective: bool) -> dict:
        extract_dir = stage / "fs"
        extract_dir.mkdir(parents=True)
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}
        if selective:
            env[e01_extract_engine.E01_SELECTIVE_ENV] = "1"
        with patch.dict(os.environ, env), patch.object(
            e01_native.extraction, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
        ):
            result = e01_native.extract_e01_native(cls.image, [cls.image], extract_dir, include_deleted=False)
        if selective and result["extract_engine"]["active"] == "rust":
            catalog_path = stage / e01_extract_engine.E01_CATALOG_FILE_NAME
            with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}):
                catalog_status = e01_extract_engine.run_e01_catalog(
                    segments=[cls.image], byte_offset=cls.partition_offset, size=cls.partition_size,
                    out_path=catalog_path,
                )
            assert catalog_status["written"], catalog_status
            collect.register_e01_image_source(
                stage, segments=[cls.image], partition_offset=cls.partition_offset,
                partition_size=cls.partition_size,
            )
        return result

    def _build_index(self, stage: Path, *, selective: bool) -> collect.CollectionIndex:
        index = collect.CollectionIndex(stage)
        self.addCleanup(index.close)
        env = {e01_extract_engine.E01_CATALOG_ENV: "1"}
        if selective:
            env[e01_extract_engine.E01_SELECTIVE_ENV] = "1"
        with patch.dict(os.environ, env):
            index.build(
                lambda _path: False, scan_root=stage, known_good_limit=-1, media_hashes=True,
                files_enabled=True, scratch_dir=Path(self.temp.name),
            )
        return index

    def _relative_snapshot(self, index: collect.CollectionIndex, extract_dir: Path) -> dict[str, tuple]:
        snapshot = {}
        for path, record in index.content.items():
            path_obj = Path(path)
            if not str(path_obj).startswith(str(extract_dir)):
                continue
            relative = path_obj.relative_to(extract_dir).as_posix()
            head = index.prefix(record, record.length)
            snapshot[relative] = (record.length, record.hashes, head)
        return snapshot

    def test_a_skipped_files_absent_from_fs_but_listed_with_identical_metadata(self) -> None:
        full_index = self._build_index(self.full_stage, selective=False)
        selective_index = self._build_index(self.selective_stage, selective=True)
        full_snapshot = self._relative_snapshot(full_index, self.full_stage / "fs")
        selective_snapshot = self._relative_snapshot(selective_index, self.selective_stage / "fs")
        # WHY: pins the listing/content parity the task requires -- a real assertion that fails
        # the moment a catalog-only row's size/digest/head diverge from full extraction's.
        self.assertEqual(selective_snapshot, full_snapshot)

        skip_extensions = e01_extract_engine.SELECTIVE_EXTRACT_SKIP_EXTENSIONS
        skipped_relative = [
            relative for relative in full_snapshot
            if Path(relative).suffix.lower() in skip_extensions and Path(relative).name.lower() not in NEVER_SKIP_NAMES
        ]
        self.assertTrue(skipped_relative, "fixture volume must contain a catalog-only extension")
        for relative in skipped_relative:
            on_disk = self.selective_stage / "fs" / relative
            self.assertFalse(on_disk.exists(), f"{relative} must not be written to fs/ when selective")
            full_on_disk = self.full_stage / "fs" / relative
            self.assertTrue(full_on_disk.is_file(), f"{relative} must exist in the full-extraction reference")

    def test_b_evidence_file_listing_is_identical_on_and_off(self) -> None:
        self._build_index(self.full_stage, selective=False)
        selective_index = self._build_index(self.selective_stage, selective=True)
        full_root = self.full_stage / "fs"
        selective_root = self.selective_stage / "fs"
        full_paths = {
            path.relative_to(full_root).as_posix()
            for path in files_module.iter_evidence_files(full_root)
        }
        with patch_lookup("index_for", lambda path, _idx=selective_index: (
            _idx if str(path).startswith(str(selective_root)) else None
        )):
            selective_paths = {
                path.relative_to(selective_root).as_posix()
                for path in files_module.iter_evidence_files(selective_root)
            }
        self.assertTrue(full_paths)
        # WHY: a provider's file inventory (sorted_evidence_files/iter_evidence_files) must see
        # the same set of relative paths whether or not selective extraction skipped the bytes.
        self.assertEqual(selective_paths, full_paths)

    def test_c_on_demand_read_matches_full_extraction_bytes(self) -> None:
        selective_index = self._build_index(self.selective_stage, selective=True)
        extract_dir = self.selective_stage / "fs"
        skip_extensions = e01_extract_engine.SELECTIVE_EXTRACT_SKIP_EXTENSIONS
        matched = False
        for key, (relative, _size) in selective_index.catalog_only.items():
            if Path(relative).suffix.lower() not in skip_extensions:
                continue
            full_path = self.full_stage / "fs" / relative
            if not full_path.is_file():
                continue
            expected = full_path.read_bytes()
            actual = selective_index.read_catalog_only(key)
            self.assertEqual(actual, expected, relative)
            matched = True
        self.assertTrue(matched, "at least one catalog-only file must be checked against the reference")
        selective_path = next(
            extract_dir / relative for _key, (relative, _size) in selective_index.catalog_only.items()
        )
        with patch_lookup("index_for", lambda _path, _idx=selective_index: _idx):
            data = collect.catalog_only_bytes(selective_path)
        self.assertIsNotNone(data)
        self.assertEqual(data, (self.full_stage / "fs" / selective_path.relative_to(extract_dir)).read_bytes())

    def test_d_flag_off_extracts_every_file_unchanged(self) -> None:
        stats = self.full_result["stats"]
        self.assertEqual(stats.get("skipped_files"), 0)
        self.assertEqual(stats.get("skipped_bytes"), 0)
        self.assertFalse(self.full_result["extract_engine"].get("notice_ko"))
        skip_extensions = e01_extract_engine.SELECTIVE_EXTRACT_SKIP_EXTENSIONS
        full_root = self.full_stage / "fs"
        on_disk = {path.suffix.lower() for path in full_root.rglob("*") if path.is_file()}
        self.assertTrue(on_disk & skip_extensions, "the reference extraction must include every extension")

    def test_e_disk_memory_files_are_extracted_in_both_modes(self) -> None:
        # WHY: pagefile.sys/hiberfil.sys/swapfile.sys are scanned in full by
        # rapidtriage.artifacts.memory, kakaotalk_residue_memory and the indicator/media
        # collectors by walking fs/ directly (not through collection_index), so selective
        # extraction must never keep them catalog-only even though their extension otherwise is.
        for stage in (self.full_stage, self.selective_stage):
            fs_root = stage / "fs"
            for name in NEVER_SKIP_NAMES:
                matches = list(fs_root.rglob(name))
                self.assertTrue(matches, f"{name} must be extracted to fs/ under {stage.name}")
                for path in matches:
                    self.assertGreater(path.stat().st_size, 0, f"{name} under {stage.name} must carry its real bytes")

    def test_f_signature_mismatch_collector_yields_identical_rows(self) -> None:
        # WHY: a .dll with no PE structure (``kernel-sample.dll``, random bytes) and a .txt
        # carrying a PE magic it never expects (``renamed-binary.txt``) are both catalog-only
        # under selective extraction; collect_signature_mismatch_artifacts must report the same
        # mismatch rows whether or not the flag kept their bytes out of fs/.
        full_index = self._build_index(self.full_stage, selective=False)
        selective_index = self._build_index(self.selective_stage, selective=True)
        full_root = self.full_stage / "fs"
        selective_root = self.selective_stage / "fs"

        def mismatch_keys(root, index):
            with patch_lookup("index_for", lambda p, _i=index: (
                _i if str(p).startswith(str(root)) else None
            )):
                records = list(fs_collectors.collect_signature_mismatch_artifacts(root))
            keys = set()
            for record in records:
                relative = Path(record.path).relative_to(root.resolve()).as_posix()
                keys.add((relative, record.details["mismatch_direction"], record.details["detected_signature_kind"]))
            return keys

        full_keys = mismatch_keys(full_root, full_index)
        selective_keys = mismatch_keys(selective_root, selective_index)
        self.assertTrue(full_keys, "the fixture volume must contain at least one signature mismatch")
        fixture_names = {"kernel-sample.dll", "renamed-binary.txt"}
        self.assertTrue(
            any(Path(key[0]).name in fixture_names for key in full_keys),
            "the fixture volume must include the pinned skipped-extension mismatch fixtures",
        )
        # WHY: pins the artifact regression this stage introduced -- a catalog-only file's
        # unguarded path.stat() aborted the whole scan, losing every mismatch row after it.
        self.assertEqual(selective_keys, full_keys)


if __name__ == "__main__":
    unittest.main()
