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
        cls.temp = tempfile.TemporaryDirectory(dir="C:/work")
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
                e01_native, "open_ewf_segments", lambda segs: e01_native.RawMediaHandle(segs[0])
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

    def _catalog(self) -> dict[str, dict]:
        """One JSON Lines row per file from ``catalog``, keyed by relative path."""
        module, _problem = e01_extract_engine.load_extract_extension()
        out_path = Path(self.temp.name) / f"{self._testMethodName}.jsonl"
        stats = module.catalog(
            segments=[str(self.image)],
            partition_offset=self.partition_offset,
            partition_size=self.partition_size,
            out_path=str(out_path),
            threads=4,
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


if __name__ == "__main__":
    unittest.main()
