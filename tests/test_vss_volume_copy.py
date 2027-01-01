"""The shadow copy catalog and stores of an image are read from the volume, not through their NTFS files.

Windows writes both below NTFS, so their MFT records keep an initialized size of 0 and every file view holds zeros:
CFReDS 2015 "Data Leakage Case" PC image, MFT records 75496 (catalog) and 75487/75087 (stores), where ``icat``
returns zeros and ``icat -s`` the VSS blocks. libvshadow "Volume Shadow Snapshot (VSS) format" states where they
are: the volume header at 0x1E00 holds the catalog's volume offset, a catalog block (record type 0x02) its own and the
next block's volume offset, and a catalog entry of type 0x03 the volume offset of the store header.
"""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.artifacts.windows.filesystem.provider import JOURNAL_ABSENT_NOTE
from rapidtriage.artifacts.windows.vss import CATALOG_TYPE, SHADOW_COPY_TYPE
from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native import vss_volume
from tests import vss_fixtures as fx
from tests.ntfs_volume_gen import CLUSTER, PARTITION_SECTOR, SECTOR, VolumeBuilder

HEADER = 0x1E00
CREATED = "2024-03-01T09:30:15.0000000Z"
CREATED_SECOND = "2024-05-20T22:05:00.0000000Z"


def vss_volume_bytes(*, header: bool = True) -> bytes:
    """An NTFS volume with two shadow copies, one per catalog block; both VSS files keep an initialized size of 0."""
    builder = VolumeBuilder()
    folder = builder.add_dir(builder.root, "System Volume Information")
    marks = {}
    files = {
        fx.CATALOG_FILE_NAME: 2 * fx.BLOCK_BYTES + 1,
        fx.store_file_name(fx.STORE_A): 3 * fx.BLOCK_BYTES,
        fx.store_file_name(fx.STORE_B): 3 * fx.BLOCK_BYTES + 2,
    }
    for name, size in files.items():
        marks[name] = os.urandom(32)
        builder.add_file(folder, name, marks[name].ljust(size, b"\x55"), layout="contiguous")
    builder.add_file(builder.root, "other.bin", b"x" * 9_000)
    volume = bytearray(builder.build_volume())
    place = {name: volume.index(mark) for name, mark in marks.items()}
    catalog = place[fx.CATALOG_FILE_NAME]
    second = catalog + fx.BLOCK_BYTES
    for own, following, store, created in (
        (catalog, second, fx.STORE_A, fx.CREATED_A),
        (second, 0, fx.STORE_B, fx.CREATED_B),
    ):
        block = bytearray(
            fx.catalog_block(
                [
                    fx.catalog_entry_type_2(store, volume_size=len(volume), created=created),
                    fx.catalog_entry_type_3(store, header_offset=place[fx.store_file_name(store)] + fx.BLOCK_BYTES),
                ],
                next_offset=following,
            )
        )
        struct.pack_into("<Q", block, 32, own)
        volume[own : own + fx.BLOCK_BYTES] = block
        content = fx.store_file(
            copy_identifier=store, copy_set_identifier=fx.STORE_B, header_block_index=1, blocks=3, operating_machine="PC-1"
        )
        start = place[fx.store_file_name(store)]
        volume[start : start + len(content)] = content
    for size in files.values():
        allocated = -(-size // CLUSTER) * CLUSTER
        states = struct.pack("<qqq", allocated, size, size)
        assert volume.count(states) == 1
        volume[:] = volume.replace(states, struct.pack("<qqq", allocated, size, 0))
    if header:
        volume[HEADER : HEADER + fx.RECORD_BYTES] = fx.vss_volume_header(catalog_offset=catalog)
    return bytes(volume)


def partition_sector(sectors: int) -> bytes:
    """An MBR with one NTFS partition."""
    sector = bytearray(SECTOR)
    struct.pack_into("<4xB3xII", sector, 0x1BE, 0x07, PARTITION_SECTOR, sectors)
    sector[510:512] = b"\x55\xaa"
    return bytes(sector)


class VssOfAnImageTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)

    def native(self, volume: bytes, engine: str) -> Path:
        image = self.temp / "volume.raw"
        image.write_bytes(volume)
        stage = self.temp / engine
        with (
            patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
        ):
            result = e01_native.extract_e01_native(image, [image], stage / "fs", system_dir=stage / "_system")
        self.assertEqual(dict(result.get("extract_engine") or {}).get("active", "python"), engine)
        return stage / "fs"

    def engines(self) -> list[str]:
        available = ["python"] if e01_native.NTFS is not None else []
        return available + (["rust"] if load_extract_extension()[0] is not None else [])

    def rows(self, root: Path) -> tuple[list[dict], list[dict], list[str]]:
        provider = WindowsFilesystemProvider()
        rows = list(provider.collect(root))
        catalogs, copies = ([r.details for r in rows if r.artifact_type == kind] for kind in (CATALOG_TYPE, SHADOW_COPY_TYPE))
        return catalogs, copies, [note for note in provider.collection_notes if note != JOURNAL_ABSENT_NOTE]

    def assert_both_shadow_copies(self, root: Path) -> dict:
        catalogs, copies, notes = self.rows(root)
        self.assertEqual([c["catalog_parse_status"] for c in catalogs], ["parsed"])
        self.assertEqual([c["shadow_copy_created_at"] for c in copies], [CREATED, CREATED_SECOND])
        self.assertEqual([c["store_information_status"] for c in copies], ["parsed", "parsed"])
        self.assertEqual({c["operating_machine"] for c in copies}, {"PC-1"})
        self.assertEqual([c["shadow_copy_identifier"] for c in copies], [fx.STORE_A, fx.STORE_B])
        self.assertEqual(notes, [])
        for copy in copies:
            source = Path(copy["source_path"]).read_bytes()
            entry = source[copy["source_offset"] : copy["source_offset"] + 32]
            self.assertEqual(entry[16:32], fx.guid_bytes(copy["store_identifier"]))
        return catalogs[0]

    def test_volume_blocks_belong_only_to_the_recorded_tree(self) -> None:
        import io

        root = self.temp / "fs"
        root.mkdir()
        other = self.temp / "filesystem"
        other.mkdir()
        vss_volume.write_vss_volume_copy(root, lambda: io.BytesIO(vss_volume_bytes()))
        self.assert_both_shadow_copies(root)
        self.assertEqual(self.rows(other), ([], [], []))

    def test_legacy_volume_copy_uses_the_stage_when_both_root_names_exist(self):
        import io
        import json

        from rapidtriage.core.extraction_failures.stage_files import (
            RAW_IMAGE_STAGE_STATUS_NAME,
        )
        from rapidtriage.core.vss_store import VSS_COPY_INDEX_NAME, vss_copy_folder

        root = self.temp / "filesystem"
        root.mkdir()
        vss_volume.write_vss_volume_copy(root, lambda: io.BytesIO(vss_volume_bytes()))
        index = vss_copy_folder(root) / VSS_COPY_INDEX_NAME
        data = json.loads(index.read_text(encoding="utf-8"))
        del data["extract_root"]
        index.write_text(json.dumps(data), encoding="utf-8")
        self.assert_both_shadow_copies(root)
        other = self.temp / "fs"
        other.mkdir()
        for recorded in (str(root), "C:\\cases\\run\\_raw\\filesystem", "/mnt/cases/run/_raw/filesystem"):
            with self.subTest(recorded):
                checkpoint = {"recovered_root_manifest": {"root": recorded}}
                (self.temp / RAW_IMAGE_STAGE_STATUS_NAME).write_text(json.dumps(checkpoint), encoding="utf-8")
                self.assert_both_shadow_copies(root)
                self.assertEqual(self.rows(other), ([], [], []))

    def test_catalog_found_by_the_volume_header(self) -> None:
        volume = vss_volume_bytes()
        for engine in self.engines():
            with self.subTest(engine=engine):
                root = self.native(volume, engine)
                view = root / "System Volume Information" / fx.CATALOG_FILE_NAME
                self.assertFalse(any(view.read_bytes()))
                catalog = self.assert_both_shadow_copies(root)
                self.assertEqual(catalog["catalog_path"], str(view.resolve()))
                self.assertEqual(catalog["catalog_content_source"], "volume-clusters")
                offset = catalog["catalog_volume_offset"]
                self.assertEqual(offset, catalog["vss_catalog_offset"])
                self.assertEqual(Path(catalog["source_path"]).read_bytes(), volume[offset : offset + 2 * fx.BLOCK_BYTES])

    def test_catalog_found_by_its_clusters_when_the_volume_header_is_gone(self) -> None:
        volume = vss_volume_bytes(header=False)
        for engine in self.engines():
            with self.subTest(engine=engine):
                catalog = self.assert_both_shadow_copies(self.native(volume, engine))
                self.assertEqual(catalog["catalog_location_method"], "file-clusters")

    def test_unreadable_catalog_states_why(self) -> None:
        volume = bytearray(vss_volume_bytes())
        offset = struct.unpack_from("<Q", volume, HEADER + 48)[0]
        volume[offset : offset + 2 * fx.BLOCK_BYTES] = bytes(2 * fx.BLOCK_BYTES)
        for engine in self.engines():
            with self.subTest(engine=engine):
                catalogs, copies, notes = self.rows(self.native(bytes(volume), engine))
                self.assertEqual(copies, [])
                self.assertEqual(len(notes), 1)
                self.assertIn(str(offset), notes[0])
                self.assertIn(str(offset), catalogs[0]["catalog_unread_reason"])

    def test_folder_copy_says_its_zeros_are_not_an_empty_list(self) -> None:
        root = self.temp / "copy"
        folder = root / "System Volume Information"
        folder.mkdir(parents=True)
        (folder / fx.CATALOG_FILE_NAME).write_bytes(bytes(65_536))
        catalogs, copies, notes = self.rows(root)
        self.assertEqual(copies, [])
        self.assertEqual(catalogs[0]["catalog_parse_status"], "content-all-zero")
        self.assertIsNone(catalogs[0]["shadow_copy_count"])
        self.assertIn("원본 디스크 이미지", catalogs[0]["catalog_unread_reason"])
        self.assertEqual(len(notes), 1)

    def test_blocks_of_an_earlier_image_do_not_stay(self) -> None:
        for engine in self.engines():
            with self.subTest(engine=engine):
                shutil.rmtree(self.native(vss_volume_bytes(), engine))
                root = self.native(VolumeBuilder().build_volume(), engine)
                self.assertFalse((root.parent / "_system" / "vss").exists())

    def test_sleuth_kit_recovery_of_a_raw_image(self) -> None:
        volume = vss_volume_bytes()
        image = self.temp / "disk.dd"
        image.write_bytes(bytes(PARTITION_SECTOR * SECTOR) + volume)
        sectors = len(volume) // SECTOR

        def runner(command: list[str]) -> subprocess.CompletedProcess:
            output = ""
            if command[0] == "mmls":
                output = (
                    "DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
                    "      Slot      Start        End          Length       Description\n"
                    f"002:  000:000   {PARTITION_SECTOR:010d}   {PARTITION_SECTOR + sectors - 1:010d}   {sectors:010d}   NTFS / exFAT (0x07)\n"
                )
            elif command[0] == "tsk_recover":
                folder = Path(command[-1]) / "System Volume Information"
                folder.mkdir()
                (folder / fx.CATALOG_FILE_NAME).write_bytes(bytes(2 * fx.BLOCK_BYTES + 1))
            return subprocess.CompletedProcess(command, 0, output, "")

        result = extract_raw_image_to_directory(image, self.temp / "stage", runner=runner, tool_resolver=lambda name: name)
        self.assert_both_shadow_copies(result.extract_dir)

    def test_raw_image_without_sleuth_kit(self) -> None:
        volume = vss_volume_bytes()
        image = self.temp / "disk.dd"
        image.write_bytes(partition_sector(len(volume) // SECTOR).ljust(PARTITION_SECTOR * SECTOR, b"\0") + volume)
        for engine in self.engines():
            with self.subTest(engine=engine), patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": engine}):
                result = extract_raw_image_to_directory(image, self.temp / engine, tool_resolver=lambda _name: None)
                self.assertFalse(any((result.extract_dir / "System Volume Information" / fx.CATALOG_FILE_NAME).read_bytes()))
                self.assert_both_shadow_copies(result.extract_dir)
                tails = result.recovered_root_manifest["native_uninitialized_tails"]
                self.assertEqual({row["valid_data_length"] for row in tails}, {0})
                self.assertEqual(len(tails), 3)

    def test_volume_read_through_blkcat(self) -> None:
        volume = vss_volume_bytes()

        def stream(command: list[str], output: Path) -> None:
            first, count = (int(part) * CLUSTER for part in command[-2:])
            output.write_bytes(volume[first : first + count])

        root = self.temp / "stage" / "fs"
        root.mkdir(parents=True)
        vss_volume.write_vss_volume_copy(root, lambda: vss_volume.blkcat_volume(["blkcat", "image.E01"], stream))
        self.assert_both_shadow_copies(root)


if __name__ == "__main__":
    unittest.main()
