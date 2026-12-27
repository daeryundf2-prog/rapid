"""Damaged chunks and acquisition read errors of an EWF image are named with their sectors and files.

libyal, "Expert Witness Compression Format": each chunk carries an Adler-32 or is a zlib stream; ``error2`` lists the
sectors EnCase could not read and filled with zeros ("version 2": sector table and error table). libewf, which reads
the files written here, returns zeros for a damaged chunk and no error.
"""

from __future__ import annotations

import os
import random
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import e01_hash, e01_native
from rapidtriage.core.e01 import E01ExtractionResult, extract_e01_to_directory
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native import compute_partition_gaps
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.ewf_chunks import EwfContainer
from rapidtriage.core.ntfs_metadata import extract_ntfs_metadata_native
from rapidtriage.core.ntfs_unalloc import open_unallocated_image
from tests.ewf_writer import CHUNK, ewf_segments, ex01_file
from tests.fat_volume_gen import FatBuilder
from tests.ntfs_volume_gen import VolumeBuilder

SECTOR = 512
MEDIA = random.Random(3).randbytes(CHUNK * 5 + 1024) + bytes(CHUNK * 2 - 1024) + random.Random(4).randbytes(CHUNK + SECTOR * 3)


class DamageCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, name: str, *segments: bytes) -> Path:
        for number, data in enumerate(segments, start=1):
            (self.root / f"{name[:-1]}{number}").write_bytes(data)
        return self.root / name


@unittest.skipIf(e01_native.pyewf is None, "pyewf is not installed")
class ChunkChecksumTests(DamageCase):
    WRITERS = (("disk.E01", lambda **options: ewf_segments(MEDIA, **options)), ("disk.Ex01", lambda **options: [ex01_file(MEDIA, **options)]))

    def test_media_hash_names_the_sectors_that_read_as_zeros(self) -> None:
        for name, writer in self.WRITERS:
            for chunk, expected in ((None, []), (2, [(128, 64)]), (3, [(192, 64)]), (8, [(512, 3)])):
                with self.subTest(name=name, chunk=chunk):
                    payload = e01_hash.run_e01_streaming_hash(
                        source_path=self.write(name, *writer(damaged_chunk=chunk)), output_dir=self.root / f"{name}{chunk}"
                    )
                    media = payload["media"]
                    self.assertEqual([tuple(row.values()) for row in media["damaged_sector_ranges"]], expected)
                    self.assertEqual(media["damaged_sector_count"], sum(count for _start, count in expected))
                    self.assertEqual(media["unverified_zero_chunk_count"], 0)
                    self.assertEqual(media["digests"]["md5"] == media["embedded_hashes"]["md5"], chunk is None)

    def test_a_later_segment_file(self) -> None:
        source = self.write("disk.E01", *ewf_segments(MEDIA, chunks_per_segment=3, damaged_chunk=4))
        media = e01_hash.run_e01_streaming_hash(source_path=source, output_dir=self.root / "out")["media"]
        self.assertEqual(media["damaged_sector_ranges"], [{"start_sector": 256, "sector_count": 64}])

    def test_acquisition_errors_are_shown(self) -> None:
        errors = [(400, 1), (320, 2), (322, 3)]
        for name, writer in self.WRITERS:
            with self.subTest(name=name):
                source = self.write(name, *writer(read_errors=errors))
                expected = [{"start_sector": 320, "sector_count": 5}, {"start_sector": 400, "sector_count": 1}]
                media = e01_hash.run_e01_streaming_hash(source_path=source, output_dir=self.root / f"{name}errors")["media"]
                self.assertEqual((media["acquisition_error_sector_count"], media["acquisition_error_ranges"]), (6, expected))
                evidence = identify_evidence(source).to_dict()
                self.assertEqual(evidence["segment_set_profile"]["acquisition_error_ranges"], expected)
                self.assertTrue([text for text in evidence["warnings"] if "could not read 6 sectors" in text and "320+5, 400+1" in text])

    def test_partition_gap_with_a_damaged_chunk_is_not_empty(self) -> None:
        media = bytes(CHUNK) + MEDIA[:CHUNK] + bytes(2 * CHUNK)
        for chunk, expected in ((None, (False, 0)), (1, (None, 64))):
            with self.subTest(chunk=chunk):
                content = media if chunk else bytes(len(media))
                source = self.write("gap.E01", *ewf_segments(content, damaged_chunk=chunk))
                (gap, _after) = compute_partition_gaps(source, [{"start_sector": 192, "sector_count": 32}], SECTOR)
                self.assertEqual((gap["start_sector"], gap["sector_count"]), (1, 191))
                self.assertEqual((gap["has_data"], gap["unread_sector_count"]), expected)


class ContainerTests(DamageCase):
    def test_damaged_tables_fall_back_and_unknown_stays_unknown(self) -> None:
        """EWF 1: ``table2`` repeats ``table``; a chunk without a usable entry is unknown, not intact."""
        data = bytearray(ewf_segments(MEDIA, damaged_chunk=2, read_errors=[(5, 1)])[0])
        first = data.index(b"table\0") + 76 + 24
        second = data.index(b"table2\0") + 76 + 24
        states = []
        for offset in (first, second):
            data[offset] ^= 0x01
            container = EwfContainer([self.write("disk.E01", bytes(data))])
            states.append([container.chunk_intact(chunk, CHUNK) for chunk in (1, 2, 3)])
            container.close()
            self.assertEqual((container.acquisition_errors, container.problem), ([(5, 1)], ""))
        self.assertEqual(states, [[True, False, True], [None, None, None]])

    def test_a_cut_container_is_a_problem_not_a_clean_result(self) -> None:
        data = ewf_segments(MEDIA, read_errors=[(5, 1)])[0]
        container = EwfContainer([self.write("disk.E01", data[: data.index(b"error2\0") + 30])])
        container.close()
        self.assertEqual(container.acquisition_errors, [])
        self.assertIn("disk.E01", container.problem)


@unittest.skipIf(e01_native.pyewf is None, "pyewf is not installed")
class ExtractionTests(DamageCase):
    def setUp(self) -> None:
        super().setUp()
        builder = VolumeBuilder()
        folder = builder.add_dir(builder.root, "Users")
        self.data = {name: random.Random(name).randbytes(size) for name, size in (("big.bin", 200_000), ("intact.bin", 90_000), ("gone.bin", 70_000), ("host.txt", 40_000))}
        stream = random.Random("ads").randbytes(100_000)
        builder.add_file(folder, "big.bin", self.data["big.bin"])
        builder.add_file(folder, "intact.bin", self.data["intact.bin"])
        self.gone = builder.add_file(folder, "gone.bin", self.data["gone.bin"], deleted=True)
        builder.add_file(folder, "host.txt", self.data["host.txt"], ads={"hidden": stream})
        self.volume = builder.build_volume()
        self.volume += bytes(-len(self.volume) % CHUNK)
        self.start = {name: self.volume.index(data[:4096]) for name, data in self.data.items()}

    def extract(self, engine: str, image: Path) -> E01ExtractionResult:
        with patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine}):
            return extract_e01_to_directory(image, self.root / engine, engine="native")

    def test_files_on_damaged_and_unread_sectors_are_named(self) -> None:
        damaged = self.start["big.bin"] // CHUNK + 2
        error = self.start["gone.bin"] // SECTOR + 3
        image = self.write("disk.E01", *ewf_segments(self.volume, damaged_chunk=damaged, read_errors=[(error, 2)]))
        module, _problem = load_extract_extension()
        engines = [engine for engine, usable in (("python", e01_native.NTFS), ("rust", module)) if usable is not None]
        for engine in engines:
            with self.subTest(engine=engine):
                result = self.extract(engine, image)
                report = result.recovered_root_manifest["container_damage"]
                self.assertEqual(report["damaged_sector_ranges"], [{"start_sector": damaged * 64, "sector_count": 64}])
                self.assertEqual(report["acquisition_error_ranges"], [{"start_sector": error, "sector_count": 2}])
                rows = {(row["cause"], row["path"], row["stream"], row["deleted"], row["damaged_bytes"]) for row in report["affected_streams"]}
                self.assertEqual(
                    rows,
                    {("chunk-checksum", "Users/big.bin", "$DATA", False, CHUNK), ("acquisition-error", "Users/gone.bin", "$DATA", True, 1024)},
                )
                self.assertEqual(report["affected_stream_count"], 2)
                copy = (result.extract_dir / "Users" / "big.bin").read_bytes()
                offset = damaged * CHUNK - self.start["big.bin"]
                self.assertEqual(copy[offset : offset + CHUNK], bytes(CHUNK))
                text = "\n".join(result.warnings)
                self.assertIn("64 sectors of the E01 container are damaged", text)
                self.assertIn("Files with data there: Users/big.bin.", text)
                self.assertIn("Files with data there: Users/gone.bin (deleted).", text)

    def test_the_sleuth_kit_path_says_what_it_does_not_check(self) -> None:
        image = self.write("disk.E01", *ewf_segments(self.volume, damaged_chunk=3, read_errors=[(900, 2)]))

        def tool(command: list[str]) -> subprocess.CompletedProcess[str]:
            output = "Units are in 512-byte sectors\n002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)\n"
            return subprocess.CompletedProcess(command, 0, output if command[0] == "mmls" else "", "")

        result = extract_e01_to_directory(
            image, self.root / "tsk", engine="external", runner=tool, tool_resolver=lambda name: None if name == "ewfmount" else name
        )
        report = result.recovered_root_manifest["container_damage"]
        self.assertEqual((report["chunk_check"], report["acquisition_error_ranges"]), ("not-checked", [{"start_sector": 900, "sector_count": 2}]))
        self.assertTrue([text for text in result.warnings if "does not check" in text])
        self.assertTrue([text for text in result.warnings if "could not read 2 sectors of the original disk" in text])

    def test_unallocated_scan_counts_the_damaged_sectors(self) -> None:
        image = self.write("disk.E01", *ewf_segments(self.volume, damaged_chunk=self.start["gone.bin"] // CHUNK + 1))
        for path, expected in ((image, 64), (self.root / "raw.dd", 0)):
            if expected == 0:
                path.write_bytes(self.volume)
            with self.subTest(expected=expected), open_unallocated_image(path, work_dir=self.root, tool_resolver=lambda _name: None) as source:
                reader = source.reader
                reader.seek(0)
                while reader.read(1 << 20):
                    pass
                self.assertEqual(source.damaged_sector_count, expected)

    def test_single_metadata_streams_and_a_fat_card(self) -> None:
        """The built-in readers of one stream (``ntfs-meta``) and of FAT get the same zeros from libewf."""
        mft = int.from_bytes(self.volume[0x30:0x38], "little") * 4096
        image = self.write("disk.E01", *ewf_segments(self.volume, damaged_chunk=mft // CHUNK + 1))
        manifest = extract_ntfs_metadata_native(image, self.root / "meta")
        self.assertIn("$MFT", {row["path"] for row in manifest["container_damage"]["affected_streams"]})
        self.assertTrue([text for text in manifest["limitations"] if "64 sectors of the E01 container are damaged" in text])

        card = FatBuilder(16, 5000)
        content = random.Random(9).randbytes(300_000)
        card.add(card.root, "big.bin", content)
        volume = card.image()
        damaged = volume.index(content[:4096]) // CHUNK + 2
        result = self.extract("python", self.write("card.E01", *ewf_segments(volume, damaged_chunk=damaged)))
        report = result.recovered_root_manifest["container_damage"]
        self.assertEqual(report["damaged_sector_ranges"], [{"start_sector": damaged * 64, "sector_count": 64}])
        self.assertEqual([(row["path"], row["damaged_bytes"]) for row in report["affected_streams"]], [("big.bin", 32768)])
        self.assertTrue([text for text in result.warnings if "64 sectors of the E01 container are damaged" in text])

    def test_an_intact_image_gives_no_warning(self) -> None:
        image = self.write("disk.E01", *ewf_segments(self.volume))
        result = self.extract("python" if e01_native.NTFS is not None else "rust", image)
        report = result.recovered_root_manifest["container_damage"]
        self.assertEqual((report["damaged_sector_count"], report["unverified_zero_chunk_count"], report["affected_streams"]), (0, 0, []))
        self.assertEqual([text for text in result.warnings if "container" in text], [])


if __name__ == "__main__":
    unittest.main()
