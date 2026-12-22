"""A recovered file with fewer bytes than its $DATA attribute states is counted and disclosed, in both engines."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.e01.native_extraction import _native_coverage_warnings
from rapidtriage.core.e01_extract_engine import load_extract_extension
from tests.ntfs_volume_gen import CLUSTER, VolumeBuilder, encode_runs

BODY = bytes(range(256)) * 16


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ShortFileTests(unittest.TestCase):
    """NTFS: the attribute states the real size; an image cut at the end of its partition lacks the last clusters."""

    def image(self, directory: str) -> tuple[Path, int]:
        volume = VolumeBuilder()
        volume.alloc(300)  # so that both cluster numbers take two bytes in the run list
        volume.add_file(volume.root, "whole.txt", b"whole")
        volume.add_file(volume.root, "cut.bin", BODY * 8)
        data = bytearray(volume.build_volume())
        # WHY: the last run of the file is moved to the clusters behind the volume, as after a cut acquisition.
        clusters = len(BODY) * 8 // CLUSTER
        old = encode_runs([(data.index(BODY * 2) // CLUSTER, clusters)])
        end = len(data) // CLUSTER
        new = encode_runs([(end - 3, clusters)])
        position = data.index(old)
        self.assertEqual(len(old), len(new))
        data[position : position + len(old)] = new
        data[(end - 3) * CLUSTER :] = (BODY * 8)[: 3 * CLUSTER]
        path = Path(directory) / "volume.raw"
        path.write_bytes(bytes(data))
        return path, 3 * CLUSTER

    def test_short_copy_is_not_a_complete_recovery(self) -> None:
        engines = ["python"]
        module, _problem = load_extract_extension()
        if module is not None:
            engines.append("rust")
        for engine in engines:
            for threads in ("1", "4"):
                with (
                    self.subTest(engine=engine, threads=threads), tempfile.TemporaryDirectory() as temp,
                    patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine, "RAPIDTRIAGE_E01_EXTRACT_THREADS": threads}),
                    patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
                ):
                    image, available = self.image(temp)
                    result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs", include_deleted=False)
                    self.assertEqual((Path(temp) / "fs" / "cut.bin").read_bytes(), (BODY * 8)[:available])
                    self.assertEqual(result["stats"]["short_files"], 1)
                    if engine == "rust":
                        self.assertEqual(result["extract_engine"]["active"], "rust")
        warnings = _native_coverage_warnings(result["stats"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("1 recovered files are shorter than", warnings[0])


if __name__ == "__main__":
    unittest.main()
