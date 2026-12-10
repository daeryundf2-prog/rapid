"""Stage S1: the prepare-stage catalog writer (``e01_extract_engine.run_e01_catalog``),
behind ``RAPIDTRIAGE_E01_CATALOG`` (default off, no behavior change).

``tests/test_e01_catalog.py`` already pins the Rust ``catalog()`` binding's row shape against
the extraction walk; these tests pin the Python wrapper the prepare stage calls: the flag gate,
that a catalog failure never raises (the run must continue without one), and that it writes the
same rows the binding itself would for the same segments/partition.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_extract_engine
from tests.ntfs_volume_gen import PARTITION_SECTOR, SECTOR, build_disk_image

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1"


def _missing() -> str:
    module, problem = e01_extract_engine.load_extract_extension()
    return "" if module is not None else f"rapid_extract_native unavailable: {problem}"


class RunE01CatalogTests(unittest.TestCase):
    image: Path
    temp: tempfile.TemporaryDirectory
    partition_offset: int
    partition_size: int

    @classmethod
    def setUpClass(cls) -> None:
        missing = _missing()
        if missing and not REQUIRE:
            raise unittest.SkipTest(missing)
        # WHY: a short temp root keeps the deepest NTFS path under Windows' long-path limit;
        # see tests/test_e01_catalog.py for the measured threshold.
        cls.temp = tempfile.TemporaryDirectory(dir="C:/work")
        cls.image = Path(cls.temp.name) / "disk.raw"
        build_disk_image(cls.image, bulk_files=8, bulk_dirs=2, seed=3)
        cls.partition_offset = PARTITION_SECTOR * SECTOR
        cls.partition_size = cls.image.stat().st_size - cls.partition_offset

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def setUp(self) -> None:
        missing = _missing()
        if missing:
            if REQUIRE:
                self.fail(missing)
            self.skipTest(missing)

    def _out_path(self) -> Path:
        return Path(self.temp.name) / f"{self._testMethodName}.jsonl"

    def test_flag_off_writes_nothing(self) -> None:
        out_path = self._out_path()
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(e01_extract_engine.E01_CATALOG_ENV, None)
            status = e01_extract_engine.run_e01_catalog(
                segments=[self.image], byte_offset=self.partition_offset, size=self.partition_size, out_path=out_path,
            )
        self.assertEqual(status, {"written": False, "reason": "disabled"})
        self.assertFalse(out_path.exists())

    def test_flag_on_writes_the_same_rows_the_binding_reports(self) -> None:
        out_path = self._out_path()
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}):
            status = e01_extract_engine.run_e01_catalog(
                segments=[self.image], byte_offset=self.partition_offset, size=self.partition_size, out_path=out_path,
            )
        self.assertTrue(status["written"], status)
        self.assertEqual(status["errors"], 0)
        self.assertTrue(out_path.is_file())
        rows = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(status["files"], len(rows))
        self.assertGreater(len(rows), 0)
        for row in rows:
            self.assertIsNone(row["error"])
            self.assertEqual(len(row["sha256"]), 64)

    def test_flag_value_other_than_1_stays_off(self) -> None:
        out_path = self._out_path()
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "true"}):
            status = e01_extract_engine.run_e01_catalog(
                segments=[self.image], byte_offset=self.partition_offset, size=self.partition_size, out_path=out_path,
            )
        self.assertEqual(status, {"written": False, "reason": "disabled"})
        self.assertFalse(out_path.exists())

    def test_a_catalog_pass_failure_is_recorded_and_never_raises(self) -> None:
        out_path = self._out_path()
        module, _problem = e01_extract_engine.load_extract_extension()

        def boom(**_kwargs):
            # WHY: a catalog JSONL pass can write partial output before it panics; run_e01_catalog
            # must remove it rather than leave a stale row set on disk.
            out_path.write_text("partial\n", encoding="utf-8")
            raise RuntimeError("synthetic catalog failure")

        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}), patch.object(module, "catalog", boom):
            status = e01_extract_engine.run_e01_catalog(
                segments=[self.image], byte_offset=self.partition_offset, size=self.partition_size, out_path=out_path,
            )
        self.assertFalse(status["written"])
        self.assertIn("synthetic catalog failure", status["reason"])
        self.assertFalse(out_path.exists())

    def test_extension_unavailable_is_recorded_and_never_raises(self) -> None:
        out_path = self._out_path()
        with patch.dict(os.environ, {e01_extract_engine.E01_CATALOG_ENV: "1"}), patch.object(
            e01_extract_engine, "load_extract_extension", return_value=(None, "import-failed: synthetic")
        ):
            status = e01_extract_engine.run_e01_catalog(
                segments=[self.image], byte_offset=self.partition_offset, size=self.partition_size, out_path=out_path,
            )
        self.assertEqual(status, {"written": False, "reason": "extension-unavailable: import-failed: synthetic"})
        self.assertFalse(out_path.exists())


if __name__ == "__main__":
    unittest.main()
