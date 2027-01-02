"""NTFS valid data length: the bytes of a file behind it were never written and read as zeros.

[MS-FSCC] 2.4.49 FileValidDataLengthInformation, libfsntfs "Non-resident MFT attribute" (initialized data size at
offset 56) and The Sleuth Kit (``tsk_fs_attr_read``, ``nrd.initsize``): a reader returns zeros from there to the end
of the file, whatever the clusters held before.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
from itertools import product
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01 import extract_e01_to_directory
from rapidtriage.core.e01.contract import E01_STAGE_CHECKPOINT_NAME
from rapidtriage.core.e01.native_extraction import native_coverage_notes
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native.ntfs_named_streams import recover_named_streams
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from rapidtriage.core.extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from rapidtriage.core.ntfs_metadata import extract_ntfs_metadata_native
from tests.ewf_writer import CHUNK, ewf_segments, write_e01
from tests.ntfs_volume_gen import (
    BASE_TIME,
    CLUSTER,
    PARTITION_SECTOR,
    RECORD,
    SECTOR,
    Link,
    VolumeBuilder,
    build_disk_image,
    mft_record,
    nonresident_attr,
    resident_attr,
    standard_information,
)

OLD = b"deleted mail of an earlier file "


def limit_valid_length(volume: bytearray, size: int, valid: int, *, copies: int = 1) -> None:
    """Change the initialized size (offset 0x38) of the attribute with this real size (offset 0x30)."""
    allocated = struct.pack("<q", size) if size % CLUSTER == 0 else b""
    states = allocated + struct.pack("<qq", size, size)
    assert volume.count(states) == copies, size
    volume[:] = volume.replace(states, allocated + struct.pack("<qq", size, valid))


def _without_the_warning(record: Any) -> Any:
    if isinstance(record, dict):
        return {key: _without_the_warning(value) for key, value in record.items() if key != "records_not_in_place"}
    if isinstance(record, list):
        return [_without_the_warning(value) for value in record if "그 자리에 없습니다" not in str(value)]
    return record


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
            self.assertTrue(any("파일 7개는 기록된 크기의 뒷부분에" in text for text in native_coverage_notes(result["stats"])[1]))
        self.assertEqual(len({json.dumps(rows) for rows in tails.values()}), 1)

    def test_single_streams_hold_zeros_too(self) -> None:
        builder = VolumeBuilder()
        written = (OLD * 400)[:9_001]
        host = builder.add_file(builder.root, "host.txt", b"text", ads={"later": written, "whole": b"x" * 700})
        volume = bytearray(builder.build_volume())
        limit_valid_length(volume, len(written), 4_100)
        reader = io.BytesIO(bytes(volume))
        streams = NtfsMetadataStreams(reader)
        payload = recover_named_streams(streams, self.temp / "stage")
        rows = {row["stream_name"]: row for row in payload["streams"] if row["inode"] == host}
        self.assertEqual(Path(rows["later"]["recovered_path"]).read_bytes(), written[:4_100] + bytes(4_901))
        self.assertEqual(Path(rows["whole"]["recovered_path"]).read_bytes(), b"x" * 700)
        stream = streams.open_stream(host, "later")
        self.assertEqual(streams.cluster_bytes(stream, 6_000), written[:6_000])

    def test_damaged_mft_length_keeps_the_table(self) -> None:
        """$MFT whose own record states no valid data: both dumps of it hold its records."""
        volume = bytearray(self.image.read_bytes())
        limit = struct.pack("<qq", self.mft_size, self.earlier * RECORD)
        self.assertEqual(volume.count(limit), 2)
        volume[:] = volume.replace(limit, struct.pack("<qq", self.mft_size, 0))
        self.image.write_bytes(bytes(volume))
        manifest = extract_ntfs_metadata_native(self.image, self.temp / "meta")
        self.assertEqual(Path(manifest["outputs"]["mft"]["path"]).read_bytes()[self.gone * RECORD :][:4], b"FILE")

    def test_an_mft_size_beyond_its_clusters_ends_with_them(self) -> None:
        whole = self.image.read_bytes()
        huge = 1 << 36
        start = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER
        data = start + whole[start : start + RECORD].index(b"\x80\0\0\0")
        runs = data + struct.unpack_from("<H", whole, data + 0x20)[0]
        self.assertEqual((whole[runs], whole[runs + 3], whole[runs + 6]), (0x11, 0x11, 0))
        damages = {
            "size": lambda volume: struct.pack_into("<q", volume, data + 0x30, huge),
            "all three sizes": lambda volume: struct.pack_into("<qqq", volume, data + 0x28, huge, huge, huge),
            "size and length of the last run": lambda volume: (struct.pack_into("<q", volume, data + 0x30, huge), struct.pack_into("B", volume, runs + 4, 0x7F)),
        }
        module, _problem = load_extract_extension()
        for engine in ("python", "rust") if module is not None else ("python",):
            expected = self.extract(engine, 1, self.temp / f"{engine}-whole")
            self.assertNotIn("mft_records_not_there", expected["stats"])
            for name, damage in damages.items():
                with self.subTest(engine=engine, damage=name):
                    volume = bytearray(whole)
                    damage(volume)
                    self.image.write_bytes(bytes(volume))
                    out = self.temp / f"{engine}-{name}"
                    result = self.extract(engine, 1, out)
                    # WHY: format: only the valid length told the record of an earlier volume, and "all three sizes" lost it.
                    files = expected["stats"]["files"] + (name == "all three sizes")
                    self.assertEqual((result["stats"]["files"], result["stats"]["disk_space_skips"]), (files, 0))
                    for file, content in self.content.items():
                        self.assertEqual((out / "fs" / file).read_bytes(), content)
                    self.assertLessEqual((out / "system" / "MFT.bin").stat().st_size, len(whole))
                    self.assertTrue(any("$MFT" in text for text in native_coverage_notes(result["stats"])[0]))
            self.image.write_bytes(whole)

    def test_an_mft_never_ends_behind_its_volume(self) -> None:
        """A huge length of a run that another one follows, and a huge size: neither says where the table ends."""
        volume = bytearray(self.image.read_bytes())
        start = struct.unpack_from("<Q", volume, 0x30)[0] * CLUSTER
        data = start + volume[start : start + RECORD].index(b"\x80\0\0\0")
        struct.pack_into("<q", volume, data + 0x30, 1 << 36)
        runs = data + struct.unpack_from("<H", volume, data + 0x20)[0]
        _length, *first = volume[runs + 1 : runs + 6]
        volume[runs : runs + 8] = bytes([0x12, 0xFF, 0x7F, *first, 0])
        self.image.write_bytes(bytes(volume))
        module, _problem = load_extract_extension()
        for engine in ("python", "rust") if module is not None else ("python",):
            with self.subTest(engine):
                out = self.temp / engine
                result = self.extract(engine, 1, out)
                written = [path.stat().st_size for path in out.rglob("*") if path.is_file()]
                self.assertLessEqual(max(written), len(volume))
                self.assertGreater(result["stats"]["mft_records_not_there"], 0)

    def test_an_mft_never_ends_behind_its_image(self) -> None:
        """The size of the volume in the boot sector is as damaged as the run list and the size of the table."""
        volume = bytearray(self.image.read_bytes())
        start = struct.unpack_from("<Q", volume, 0x30)[0] * CLUSTER
        data = start + volume[start : start + RECORD].index(b"\x80\0\0\0")
        struct.pack_into("<Q", volume, 0x28, 1 << 20)
        struct.pack_into("<q", volume, data + 0x30, 1 << 28)
        runs = data + struct.unpack_from("<H", volume, data + 0x20)[0]
        _length, *first = volume[runs + 1 : runs + 6]
        disk = bytearray(2048 * 512)
        # WHY: format: the partition table states 512 MB as well.
        struct.pack_into("<B3xB3xII", disk, 0x1BE, 0, 7, 2048, 1 << 20)
        disk[510:512] = b"\x55\xaa"
        module, _problem = load_extract_extension()
        for name, damaged in {"a run before the last": bytes([0x12, 0, 0x40, *first, 0]), "the last run": bytes([0x12, 0, 0x40, first[0], 0])}.items():
            volume[runs : runs + 8] = damaged.ljust(8, b"\0")
            for place, image in {"volume": bytes(volume), "partition": bytes(disk) + bytes(volume)}.items():
                self.image.write_bytes(image)
                for engine in ("python", "rust") if module is not None else ("python",):
                    with self.subTest(name, place=place, engine=engine):
                        out = self.temp / f"{engine}-{place}-{len(name)}"
                        result = self.extract(engine, 1, out)
                        written = [path.stat().st_size for path in out.rglob("*") if path.is_file()]
                        self.assertLessEqual(max(written), len(volume) + CLUSTER)
                        self.assertGreater(result["stats"]["mft_records_not_there"], 0)

    def test_an_mft_copy_that_does_not_fit_on_the_drive_is_left_out_and_told(self) -> None:
        with patch.object(e01_native.limits.ExtractSpaceGuard, "_probe", return_value=self.mft_size - 1):
            result = self.extract("python", 1, self.temp / "full")
        self.assertFalse((self.temp / "full" / "system" / "MFT.bin").exists())
        self.assertNotIn("mft", result["system_artifacts"])
        self.assertTrue(any("$MFT" in text and "공간" in text for text in native_coverage_notes(result["stats"])[0]))

    def test_an_earlier_mft_copy_makes_room_for_the_new_one(self) -> None:
        out = self.temp / "again"
        self.extract("python", 1, out)
        with patch.object(e01_native.limits.ExtractSpaceGuard, "_probe", return_value=0):
            result = self.extract("python", 1, out)
        self.assertIn("mft", result["system_artifacts"])

    def test_an_unreadable_list_of_the_records_in_use_is_told(self) -> None:
        whole = self.image.read_bytes()
        start = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER
        bitmap = start + whole[start : start + RECORD].index(b"\xb0\0\0\0")
        self.assertEqual(whole[bitmap + 8], 1)
        runs = bitmap + struct.unpack_from("<H", whole, bitmap + 0x20)[0]
        size = struct.unpack_from("<I", whole, bitmap + 4)[0]
        damages = {"behind the end": b"\x21\x01\xff\x7f\0", "no runs": b"\0", "no list": None}
        for name, run in damages.items():
            with self.subTest(name):
                volume = bytearray(whole)
                if run is None:
                    volume[bitmap : bitmap + 4] = b"\xe0\0\0\0"
                else:
                    volume[runs : bitmap + size] = run.ljust(bitmap + size - runs, b"\0")
                self.image.write_bytes(bytes(volume))
                result = self.extract("python", 1, self.temp / name)
                notes = e01_native.existing_file_notes(result["existing_files"], {})
                self.assertTrue(any("확인하지 못했습니다" in text for text in notes), notes)
        self.image.write_bytes(whole)

    def test_a_missing_piece_of_the_table_does_not_hide_the_pieces_behind_it(self) -> None:
        """An image that ends early and is smaller than its $MFT, whose last piece lies before that end."""
        volume = bytearray(self.image.read_bytes())
        first, second = NtfsMetadataStreams(io.BytesIO(volume))._runs
        held = len(volume) // CLUSTER
        runs = [first, (held + 1_000, held + 50), second]
        size = sum(count for _place, count in runs) * CLUSTER
        attributes = [resident_attr(0x10, standard_information((BASE_TIME,) * 4)), nonresident_attr(0x80, runs, size, instance=2)]
        volume[first[0] * CLUSTER : first[0] * CLUSTER + RECORD] = mft_record(0, attributes, flags=1)
        struct.pack_into("<Q", volume, 0x28, 8 * (3 * held + 2_000))
        self.image.write_bytes(bytes(volume))
        behind = NtfsMetadataStreams(io.BytesIO(volume)).read_mft((first[1] + held + 50) * CLUSTER, RECORD)
        self.assertEqual(behind, volume[second[0] * CLUSTER :][:RECORD])
        module, _problem = load_extract_extension()
        for engine in ("python", "rust") if module is not None else ("python",):
            with self.subTest(engine):
                result = self.extract(engine, 1, self.temp / engine)
                self.assertNotIn("mft_records_not_there", result["stats"])
                self.assertIn("earlier-volume.bin", " ".join(path.name for path in (self.temp / engine / "fs" / "_deleted_mft").iterdir()))

    def test_the_file_lists_of_a_table_of_several_pieces_are_whole(self) -> None:
        """A stale folder index makes the table be read a second time."""
        builder = VolumeBuilder()
        gone = builder.add_file(builder.root, "gone.bin", b"x" * 700, deleted=True)
        builder.stale_index.append((gone, Link(builder.root, "gone.bin")))
        for number in range(40):
            builder.add_file(builder.root, f"{number}.txt", b"text")
        self.image.write_bytes(builder.build_volume())
        with patch.object(e01_native.ntfs_deleted, "_COPY_BYTES", 8 * RECORD):
            result = self.extract("python", 1, self.temp / "pieces")
        self.assertNotIn("error", result["existing_files"])
        self.assertGreaterEqual(result["existing_files"]["counts"]["files"], 40)
        self.assertEqual(result["deleted_files"]["counts"]["listed"], 1)

    def test_files_that_a_damaged_mft_hides_are_told(self) -> None:
        """Sizes and runs that are possible in themselves: the table is read as they say, and files are missing from it."""
        whole = self.image.read_bytes()
        start = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER
        data = start + whole[start : start + RECORD].index(b"\x80\0\0\0")
        runs = data + struct.unpack_from("<H", whole, data + 0x20)[0]
        first_length, distance = whole[runs + 1], whole[runs + 5]
        records = first_length * CLUSTER // RECORD
        damages = {
            "valid length below one record": lambda volume: struct.pack_into("<q", volume, data + 0x38, 512),
            "valid length": lambda volume: struct.pack_into("<q", volume, data + 0x38, 25 * RECORD),
            "size": lambda volume: struct.pack_into("<qqq", volume, data + 0x28, 28 * RECORD, 28 * RECORD, 28 * RECORD),
            "first run shorter": lambda volume: struct.pack_into("B", volume, runs + 1, first_length - 1),
            "first run longer": lambda volume: struct.pack_into("B", volume, runs + 1, first_length + 1),
            "place of the last run": lambda volume: struct.pack_into("B", volume, runs + 5, distance + 1),
        }
        self.assertGreater(records, 28)
        module, _problem = load_extract_extension()
        for engine in ("python", "rust") if module is not None else ("python",):
            healthy = self.extract(engine, 1, self.temp / f"{engine}-healthy")
            self.assertNotIn("records_not_in_place", healthy["existing_files"])
            self.assertNotIn("records_in_use_unread", healthy["existing_files"])
            for name, damage in damages.items():
                with self.subTest(engine=engine, damage=name):
                    volume = bytearray(whole)
                    damage(volume)
                    self.image.write_bytes(bytes(volume))
                    result = self.extract(engine, 1, self.temp / f"{engine}-{name}")
                    self.assertGreater(result["existing_files"]["records_not_in_place"], 0)
                    self.assertTrue(any("그 자리에 없습니다" in text for text in e01_native.existing_file_notes(result["existing_files"], {})))
            self.image.write_bytes(whole)

    def test_a_resumed_run_tells_what_an_earlier_version_did_not(self) -> None:
        """The earlier run was complete and had no word about the files that the damaged table hides."""
        disk = self.temp / "disk.dd"
        build_disk_image(disk, bulk_files=10, bulk_dirs=1, seed=4)
        media = bytearray(disk.read_bytes())
        start = PARTITION_SECTOR * SECTOR
        table = start + struct.unpack_from("<Q", media, start + 0x30)[0] * CLUSTER
        data = table + media[table : table + RECORD].index(b"\x80\0\0\0")
        struct.pack_into("<q", media, data + 0x38, 25 * RECORD)
        disk.write_bytes(media)
        ewf = self.temp / "disk.E01"
        write_e01(ewf, bytes(media))
        if e01_native.media.pyewf is None:
            class SyntheticHandle(io.BytesIO):
                def open(self, paths: list[str]) -> None:
                    assert [Path(path) for path in paths] == [ewf.resolve()]
                    assert ewf.read_bytes() == ewf_segments(bytes(media))[0]
                    self.write(media)
                    self.seek(0)

                def get_chunk_size(self) -> int:
                    return CHUNK

                def get_media_size(self) -> int:
                    return len(media)

            binding = SimpleNamespace(get_version=lambda: "synthetic", handle=SyntheticHandle)
            decoder = patch.object(e01_native.media, "pyewf", binding)
            decoder.start()
            self.addCleanup(decoder.stop)
        for image, extract, status in (
            (disk, extract_raw_image_to_directory, RAW_IMAGE_STAGE_STATUS_NAME),
            (ewf, extract_e01_to_directory, E01_STAGE_CHECKPOINT_NAME),
        ):
            with self.subTest(image.name):
                stage = self.temp / f"stage-{image.suffix}"
                extract(image, stage, tool_resolver=lambda _tool: None)
                checkpoint = stage / status
                before = json.loads(checkpoint.read_text(encoding="utf-8"))
                checkpoint.write_text(json.dumps(_without_the_warning(before)), encoding="utf-8")
                resumed = extract(image, stage, tool_resolver=lambda _tool: None)
                self.assertTrue(any("그 자리에 없습니다" in note for note in resumed.warnings), resumed.warnings)
                again = json.loads(checkpoint.read_text(encoding="utf-8"))
                self.assertEqual(again["recovered_inventory_fingerprint"], before["recovered_inventory_fingerprint"])

    def test_a_damaged_length_of_an_mft_run_is_read_alike_by_both_engines(self) -> None:
        if load_extract_extension()[0] is None:
            self.skipTest("Rust engine not built")
        whole = self.image.read_bytes()
        start = struct.unpack_from("<Q", whole, 0x30)[0] * CLUSTER
        data = start + whole[start : start + RECORD].index(b"\x80\0\0\0")
        runs = data + struct.unpack_from("<H", whole, data + 0x20)[0]
        for length, size in product((0, 1, 0x80, 0xFF), (None, 1 << 36)):
            with self.subTest(length_of_the_last_run=length, size=size):
                volume = bytearray(whole)
                volume[runs + 4] = length
                if size is not None:
                    struct.pack_into("<q", volume, data + 0x30, size)
                self.image.write_bytes(bytes(volume))
                found = []
                for engine in ("python", "rust"):
                    out = self.temp / f"{engine}-{length}-{size}"
                    result = self.extract(engine, 1, out)
                    self.assertEqual(result.get("extract_engine", {"active": "python"})["active"], engine)
                    files = [*(path for path in (out / "fs").rglob("*") if path.is_file()), out / "system" / "MFT.bin"]
                    stats = {key: value for key, value in result["stats"].items() if key != "free_bytes_at_start"}
                    found.append(({str(path.relative_to(out)): path.read_bytes() for path in files}, stats))
                self.assertEqual(found[0], found[1])

    def test_catalog_hashes_and_reads_are_those_of_the_copies(self) -> None:
        module, problem = load_extract_extension()
        if module is None:
            self.skipTest(problem)
        catalog = self.temp / "catalog.jsonl"
        size = self.image.stat().st_size
        module.catalog([str(self.image)], 0, size, str(catalog), 2, True, None)
        rows = {row["path"].replace("\\", "/"): row for row in map(json.loads, catalog.read_text(encoding="utf-8").splitlines())}
        image = module.CatalogImage([str(self.image)], 0, size)
        for name, expected in self.content.items():
            with self.subTest(name=name):
                self.assertEqual(rows[name]["sha256"], hashlib.sha256(expected).hexdigest())
                self.assertEqual(image.read(rows[name]["record"], 2_990, 9_020), expected[2_990 : 2_990 + 9_020])


if __name__ == "__main__":
    unittest.main()
