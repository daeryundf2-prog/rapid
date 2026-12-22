"""NTFS valid data length: the bytes of a file behind it were never written and read as zeros.

[MS-FSCC] 2.4.49 FileValidDataLengthInformation, libfsntfs "Non-resident MFT attribute" (initialized data size at
offset 56) and The Sleuth Kit (``tsk_fs_attr_read``, ``nrd.initsize``): a reader returns zeros from there to the end
of the file, whatever the clusters held before.
"""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.e01.native_extraction import _native_coverage_warnings
from rapidtriage.core.e01_extract_engine import load_extract_extension
from tests.ntfs_volume_gen import CLUSTER, RECORD, VolumeBuilder

OLD = b"deleted mail of an earlier file "


def limit_valid_length(volume: bytearray, size: int, valid: int, *, copies: int = 1) -> None:
    """Change the initialized size (offset 0x38) of the attribute with this real size (offset 0x30)."""
    allocated = struct.pack("<q", size) if size % CLUSTER == 0 else b""
    states = allocated + struct.pack("<qq", size, size)
    assert volume.count(states) == copies, size
    volume[:] = volume.replace(states, allocated + struct.pack("<qq", size, valid))


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ValidDataLengthTests(unittest.TestCase):
    FILES = (
        ("contiguous.bin", "contiguous", 40_001, 5_000),
        ("never-written.bin", "contiguous", 30_002, 0),
        ("fragmented.bin", "fragmented", 50_003, 12_288),
        ("compressed.bin", "compressed", 150_004, 70_000),
        ("extents.bin", "attrlist", 20_005, 9_000),
        ("complete.bin", "contiguous", 25_006, 25_006),
    )

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        builder = VolumeBuilder()
        self.content = {}
        for name, layout, size, valid in self.FILES:
            data = (OLD * (size // len(OLD) + 1))[:size]
            builder.add_file(builder.root, name, data, layout=layout)
            self.content[name] = data[:valid] + bytes(size - valid)
        self.gone = builder.add_file(builder.root, "gone.bin", (OLD * 2000)[:35_007], deleted=True)
        self.content[f"_deleted_mft/{self.gone}-gone.bin"] = (OLD * 2000)[:3_000] + bytes(32_007)
        following = builder.next_record
        builder.next_record += 5
        self.earlier = builder.add_file(builder.root, "earlier-volume.bin", OLD * 100, deleted=True)
        builder.next_record = following
        volume = bytearray(builder.build_volume())
        for _name, _layout, size, valid in self.FILES:
            limit_valid_length(volume, size, valid)
        limit_valid_length(volume, 35_007, 3_000)
        mft_start = struct.unpack_from("<Q", volume, 0x30)[0] * CLUSTER
        self.mft_size = struct.unpack_from("<q", volume, mft_start + volume[mft_start : mft_start + RECORD].index(b"\x80\0\0\0") + 0x30)[0]
        limit_valid_length(volume, self.mft_size, self.earlier * RECORD, copies=2)
        self.image = self.temp / "volume.raw"
        self.image.write_bytes(bytes(volume))

    def extract(self, engine: str, threads: int, out: Path) -> dict:
        environment = {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine, "RAPIDTRIAGE_E01_EXTRACT_THREADS": str(threads)}
        with (
            patch.dict(os.environ, environment),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            return e01_native.extract_e01_native(self.image, [self.image], out / "fs", system_dir=out / "system")

    def test_copies_hold_zeros_and_name_the_files(self) -> None:
        runs = [("python", 1)]
        module, _problem = load_extract_extension()
        if module is not None:
            runs += [("rust", 1), ("rust", 4)]
        tails = {}
        for engine, threads in runs:
            out = self.temp / f"{engine}{threads}"
            result = self.extract(engine, threads, out)
            if engine == "rust":
                self.assertEqual(result["extract_engine"]["active"], "rust")
            for name, expected in self.content.items():
                with self.subTest(engine=engine, threads=threads, name=name):
                    copy = (out / "fs" / name).read_bytes()
                    self.assertEqual(len(copy), len(expected))
                    self.assertEqual(hashlib.sha256(copy).hexdigest(), hashlib.sha256(expected).hexdigest())
            with self.subTest(engine=engine, threads=threads, name="$MFT"):
                self.assertEqual([p.name for p in (out / "fs" / "_deleted_mft").iterdir() if "earlier" in p.name], [])
                mft = (out / "system" / "MFT.bin").read_bytes()
                self.assertEqual(len(mft), self.mft_size)
                self.assertEqual(mft[self.gone * RECORD :][:4], b"FILE")
                self.assertFalse(any(mft[self.earlier * RECORD :]))
            tails[engine, threads] = result["uninitialized_tails"]
            stated = {row["source_name"]: (row["source_path"], row["size"], row["valid_data_length"]) for row in result["uninitialized_tails"]}
            self.assertEqual(
                stated,
                {name: (name, size, valid) for name, _layout, size, valid in self.FILES if valid < size}
                | {"gone.bin": (None, 35_007, 3_000), "$MFT": ("$MFT", self.mft_size, self.earlier * RECORD)},
            )
            self.assertEqual(result["stats"]["uninitialized_tail_files"], 7)
            self.assertTrue(any("7 recovered files are longer than" in text for text in _native_coverage_warnings(result["stats"])))
        self.assertEqual(len({json.dumps(rows) for rows in tails.values()}), 1)

    def test_catalog_hashes_and_reads_are_those_of_the_copies(self) -> None:
        module, problem = load_extract_extension()
        if module is None:
            self.skipTest(problem)
        catalog = self.temp / "catalog.jsonl"
        size = self.image.stat().st_size
        module.catalog([str(self.image)], 0, size, str(catalog), 2, True, None)
        rows = {row["path"].replace("\\", "/"): row for row in map(json.loads, catalog.read_text(encoding="utf-8").splitlines())}
        for name, expected in self.content.items():
            with self.subTest(name=name):
                self.assertEqual(rows[name]["sha256"], hashlib.sha256(expected).hexdigest())
                if not name.startswith("_deleted"):
                    data = module.read_cataloged([str(self.image)], 0, size, name, 2_990, 9_020)
                    self.assertEqual(data, expected[2_990 : 2_990 + 9_020])


if __name__ == "__main__":
    unittest.main()
