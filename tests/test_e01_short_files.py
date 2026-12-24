"""A recovered file with fewer bytes than its $DATA attribute states is counted and disclosed, in both engines."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.deleted_storage import storage_reuse
from rapidtriage.core.e01.native_extraction import (
    native_coverage_notes,
    native_recovered_manifest,
)
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native.ntfs_deleted import _ClusterUse
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.extraction_failures import load_deleted_listing
from tests.ntfs_volume_gen import CLUSTER, VolumeBuilder, encode_runs

BODY = bytes(range(256)) * 16


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ShortFileTests(unittest.TestCase):
    """NTFS: the attribute states the real size; an image cut at the end of its partition lacks the last clusters."""

    def image(self, directory: str) -> tuple[Path, int]:
        volume = VolumeBuilder()
        volume.alloc(300)
        volume.add_file(volume.root, "whole.txt", b"whole")
        volume.add_file(volume.root, "cut.bin", BODY * 8)
        data = bytearray(volume.build_volume())
        # WHY: a cut acquisition: the last run of the file reaches past the end of the evidence volume.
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
        missing, reading = native_coverage_notes(result["stats"])
        self.assertEqual((len(missing), reading), (1, []))
        self.assertIn("파일 1개는 기록된 크기보다 짧게", missing[0])


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ReusedClusterTests(unittest.TestCase):
    def test_deleted_file_whose_clusters_hold_another_file_is_named(self) -> None:
        """In the CFReDS 2015 "Data Leakage Case" 60 of 912 deleted files had clusters in use again; a deleted cloud
        database came back with the bytes of a Prefetch file."""
        volume = VolumeBuilder()
        for name, taken in (("reused.db", 3), ("partly.db", 1), ("free.db", 0)):
            volume.entries[volume.add_file(volume.root, name, name.encode() * 1000, deleted=True)].reused_clusters = taken
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(volume.build_volume())
            result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            manifest = native_recovered_manifest(Path(temp) / "fs", result, [])
            copies = {path.name.partition("-")[2]: storage_reuse(path) for path in (Path(temp) / "fs" / "_deleted_mft").iterdir()}
            listed = [json.loads(line) for line in load_deleted_listing(Path(temp) / "fs").rows.values()]
        self.assertEqual(copies, {"reused.db": "start", "partly.db": "start", "free.db": ""})
        self.assertEqual(
            [(row["source_path"], row["content"], row["content_clusters"], row["reused_clusters"], row["start_reused"]) for row in listed],
            [("reused.db", "reused", 3, 3, True), ("partly.db", "partly-reused", 3, 1, True), ("free.db", "free", 2, 0, False)],
        )
        counts = manifest["deleted_files"]["counts"]
        self.assertEqual((counts["content-reused"], counts["content-partly-reused"]), (1, 1))
        [note] = [note for note in manifest["extraction_notes_ko"] if "다른 파일이 쓰는" in note]
        self.assertIn("전체를 지금 다른 파일이 쓰는 것이 1개, 일부를 쓰는 것이 1개", note)

    def test_a_run_whose_later_clusters_were_taken_still_starts_with_its_own_bytes(self) -> None:
        volume = VolumeBuilder()
        volume.entries[volume.add_file(volume.root, "tail.db", b"tail.db" * 1000, deleted=True)].reused_clusters = 2
        data = bytearray(volume.build_volume())
        (bitmap, _length), *_rest = NtfsMetadataStreams(io.BytesIO(bytes(data))).open_stream(6).runs
        first = data.index(b"tail.db" * 100) // CLUSTER
        data[bitmap * CLUSTER + first // 8] &= ~(1 << first % 8)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(bytes(data))
            e01_native.extract_e01_native(image, [image], Path(temp) / "fs", system_dir=Path(temp) / "_system")
            [copy] = (Path(temp) / "fs" / "_deleted_mft").iterdir()
            self.assertEqual(storage_reuse(copy), "part")

    def test_a_damaged_run_longer_than_the_volume_has_no_count(self) -> None:
        clusters = _ClusterUse(NtfsMetadataStreams(io.BytesIO(VolumeBuilder().build_volume())))
        self.assertEqual(clusters.used(4, 8), 8)
        self.assertEqual([clusters.used(4, 1 << 60), clusters.used(-3, 2), clusters.used(1 << 50, 9)], [None, None, None])


if __name__ == "__main__":
    unittest.main()
