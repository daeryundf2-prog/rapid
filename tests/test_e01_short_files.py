"""A recovered file with fewer bytes than its $DATA attribute states is counted and disclosed, in both engines."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.deleted_storage import storage_reuse
from rapidtriage.core.e01.native_extraction import (
    _native_coverage_warnings,
    native_recovered_manifest,
)
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native.damaged_files import _used_clusters
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from tests.ntfs_volume_gen import (
    BASE_TIME,
    CLUSTER,
    VolumeBuilder,
    encode_runs,
    nonresident_attr,
)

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
        warnings = _native_coverage_warnings(result["stats"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("1 recovered files are shorter than", warnings[0])


@unittest.skipIf(e01_native.NTFS is None, "dissect.ntfs is not installed")
class ReusedClusterTests(unittest.TestCase):
    def test_deleted_file_whose_clusters_hold_another_file_is_named(self) -> None:
        """In the CFReDS 2015 "Data Leakage Case" 60 of 912 deleted files had clusters in use again; a deleted cloud
        database came back with the bytes of a Prefetch file. The $Bitmap of the test volume starts with every cluster in use."""
        volume = VolumeBuilder()
        for name in ("reused.db", "partly.db", "free.db"):
            volume.add_file(volume.root, name, name.encode() * 1000, deleted=True)
        data = bytearray(volume.build_volume())
        streams = NtfsMetadataStreams(io.BytesIO(bytes(data)))
        (bitmap, _length), *_rest = streams.open_stream(6).runs
        for name, kept in (("partly.db", 1), ("free.db", 0)):
            first = data.index(name.encode() * 100) // CLUSTER
            for cluster in range(first + kept, first + -(-len(name) * 1000 // CLUSTER)):
                data[bitmap * CLUSTER + cluster // 8] &= ~(1 << cluster % 8)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(bytes(data))
            result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs")
            manifest = native_recovered_manifest(Path(temp) / "fs", result, [])
            copies = {path.name.partition("-")[2]: storage_reuse(path) for path in (Path(temp) / "fs" / "_deleted_mft").iterdir()}
        self.assertEqual(copies, {"reused.db": "start", "partly.db": "start", "free.db": ""})
        reused = manifest["deleted_reused"]
        self.assertEqual((reused["count"], reused["wholly_reused"]), (2, 1))
        self.assertEqual(
            [(row["name"].partition("-")[2], row["clusters"], row["reused_clusters"]) for row in reused["files"]],
            [("reused.db", 3, 3), ("partly.db", 3, 1)],
        )
        self.assertIn("삭제 파일 2개", manifest["extraction_notes_ko"][0])

    def reused(self, volume: VolumeBuilder) -> dict[str, dict[str, object]]:
        """Rows of the reuse list by file name, on a volume whose $Bitmap has every cluster free."""
        data = bytearray(volume.build_volume())
        (bitmap, length), *_rest = NtfsMetadataStreams(io.BytesIO(bytes(data))).open_stream(6).runs
        data[bitmap * CLUSTER : (bitmap + length) * CLUSTER] = bytes(length * CLUSTER)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(bytes(data))
            result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs")
        return {str(row["name"]).partition("-")[2]: row for row in result["deleted_reused"].get("files", [])}

    def test_clusters_a_later_deleted_file_had_are_not_the_content(self) -> None:
        """The $Bitmap calls them free, yet they hold the later file: 68 more deleted files of the NIST "Data Leakage Case"."""
        volume = VolumeBuilder()
        order = {"first.png": 0, "second.pf": 60, "alone.bin": 0, "same-time.bin": 0}
        numbers = {name: volume.add_file(volume.root, name, name[:1].encode() * 9000, deleted=True) for name in order}
        for name, number in numbers.items():
            volume.entries[number].times = (BASE_TIME + order[name] * 10_000_000,) * 4
        shared = {"first.png": 16 + 4, "second.pf": 16 + 5, "same-time.bin": 16 + 2}
        volume.alloc(40)
        place = volume._stream_attrs

        def stream_attrs(entry, name, data, layout, instance):  # type: ignore[no-untyped-def]
            file = entry.links[0].name
            if name or file not in shared:
                return place(entry, name, data, layout, instance)
            return [nonresident_attr(0x80, [(shared[file], 3)], len(data), instance=instance)]

        with patch.object(volume, "_stream_attrs", stream_attrs):
            rows = self.reused(volume)
        self.assertEqual(set(rows), {"first.png"})
        first = rows["first.png"]
        self.assertEqual((first["clusters"], first["reused_clusters"], first["start_reused"]), (3, 2, False))
        self.assertEqual(first["later_deleted_segments"], [numbers["second.pf"]])

    def test_a_compressed_deleted_file_is_checked_too(self) -> None:
        volume = VolumeBuilder()
        volume.add_file(volume.root, "packed.db", b"packed" * 8000, layout="compressed", deleted=True)
        with (
            tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "python"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            image = Path(temp) / "volume.raw"
            image.write_bytes(volume.build_volume())
            result = e01_native.extract_e01_native(image, [image], Path(temp) / "fs")
        self.assertEqual([row["start_reused"] for row in result["deleted_reused"]["files"]], [True])

    def test_a_damaged_run_longer_than_the_volume_counts_only_real_clusters(self) -> None:
        self.assertEqual(_used_clusters(b"\xff\x0f", 4, 1 << 60).bit_count(), 8)
        self.assertEqual((_used_clusters(b"\xff", -3, 2), _used_clusters(b"\xff", 1 << 50, 9)), (0, 0))


if __name__ == "__main__":
    unittest.main()
