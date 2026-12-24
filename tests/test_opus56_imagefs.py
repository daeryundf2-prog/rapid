"""Evidence image and carving regressions of the opus-5.6 review: undisclosed extraction gaps, files whose
content is elsewhere, hidden partitions, encryption hints and carve caps."""

from __future__ import annotations

import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import collection_index, e01, e01_extract_engine
from rapidtriage.core.carving import run_bounded_carving
from rapidtriage.core.collection_index import image_sources
from rapidtriage.core.e01 import extraction as e01_extraction
from rapidtriage.core.e01_native import limits as e01_limits
from rapidtriage.core.e01_native import media as e01_media
from rapidtriage.core.e01_native import ntfs_walk, partitions
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.input_root import detect_input_root_kind
from tests import ntfs_volume_gen

SECTOR = 512
PARTITION = 2048


def write_ewf(path: Path, media: bytes) -> Path:
    """One-segment EnCase-style E01 of ``media``: stored chunks, ``sectors`` + ``table`` sections."""
    media = media.ljust(-(-len(media) // SECTOR) * SECTOR, b"\0")
    chunk_size = 64 * SECTOR
    chunks = [media[at : at + chunk_size] for at in range(0, len(media), chunk_size)]
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<HH", 1, 0))

    def checked(data: bytes) -> bytes:
        return data + struct.pack("<I", zlib.adler32(data))

    def section(kind: bytes, body: bytes) -> None:
        start = len(out)
        size = 76 + len(body)
        following = start if kind == b"done" else start + size
        out.extend(checked(kind.ljust(16, b"\0") + struct.pack("<QQ", following, size) + bytes(40)) + body)

    header = zlib.compress(b"1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\n1\t1\ts\ts\t\t1\t1\t2020 1 1 0 0 0\t2020 1 1 0 0 0\t0\n\n")
    volume = bytearray(1048)
    struct.pack_into("<BxxxIIIQ", volume, 0, 1, len(chunks), 64, SECTOR, len(media) // SECTOR)
    volume[36] = 1
    struct.pack_into("<I", volume, 56, 64)
    section(b"header", header)
    section(b"header", header)
    section(b"volume", checked(bytes(volume)))
    base = len(out) + 76
    body = bytearray()
    offsets = []
    for chunk in chunks:
        offsets.append(base + len(body))
        body += checked(chunk)
    section(b"sectors", bytes(body))
    table = checked(struct.pack("<I4xQ4x", len(offsets), 0)) + checked(struct.pack(f"<{len(offsets)}I", *offsets))
    section(b"table", table)
    section(b"table2", table)
    section(b"done", b"")
    path.write_bytes(out)
    return path


def mbr(*entries: tuple[int, int, int]) -> bytes:
    sector = bytearray(SECTOR)
    for index, (kind, start, count) in enumerate(entries):
        struct.pack_into("<BxxxBxxxII", sector, 0x1BE + 16 * index, 0, kind, start, count)
    sector[510:512] = b"\x55\xaa"
    return bytes(sector)


class Volume(ntfs_volume_gen.VolumeBuilder):
    """``initialized``: MFT record -> initialized size of its unnamed stream. ``elsewhere``: MFT record ->
    reparse tag of a file whose unnamed stream is one hole."""

    def __init__(self, seed: int = 1) -> None:
        super().__init__(seed)
        self.initialized: dict[int, int] = {}
        self.elsewhere: dict[int, int] = {}

    def _file_record(self, entry):
        tag = self.elsewhere.get(entry.record)
        if tag is None:
            return super()._file_record(entry)
        size = len(entry.data)
        hole = [(None, -(-size // ntfs_volume_gen.CLUSTER))]
        attrs = [
            ntfs_volume_gen.resident_attr(0x10, ntfs_volume_gen.standard_information(entry.times), instance=0),
            *(ntfs_volume_gen.resident_attr(0x30, value, instance=1) for _link, value in self._fn_values(entry)),
            ntfs_volume_gen.nonresident_attr(0x80, hole, size, instance=2),
            ntfs_volume_gen.resident_attr(0xC0, struct.pack("<IHH", tag, 16, 0) + bytes(16), instance=3),
        ]
        return ntfs_volume_gen.mft_record(entry.record, attrs, flags=1, sequence=entry.sequence)

    def _stream_attrs(self, entry, name, data, layout, instance):
        attrs = super()._stream_attrs(entry, name, data, layout, instance)
        if not name and entry.record in self.initialized:
            attr = bytearray(attrs[0])
            struct.pack_into("<Q", attr, 0x38, self.initialized[entry.record])
            attrs[0] = bytes(attr)
        return attrs


def volume_with(folder: str, name: str, data: bytes) -> bytes:
    builder = Volume(3)
    builder.add_file(builder.makedirs("Users", folder), name, data)
    return bytes(builder.build_volume())


def disk(*volumes: bytes) -> bytes:
    entries = []
    start = PARTITION
    for volume in volumes:
        entries.append((0x07, start, len(volume) // SECTOR))
        start += len(volume) // SECTOR
    return mbr(*entries).ljust(PARTITION * SECTOR, b"\0") + b"".join(volumes)


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()


@unittest.skipUnless(e01_media.native_e01_available(), "pyewf + dissect.ntfs required")
class NativeE01Tests(TempCase):
    @staticmethod
    def available_engines() -> list[str]:
        return ["python", *(["rust"] if e01_extract_engine.load_extract_extension()[0] is not None else [])]

    def setUp(self) -> None:
        super().setUp()
        env = patch.dict(os.environ, {e01_limits.NATIVE_MIN_FREE_GB_ENV: "0"})
        env.start()
        self.addCleanup(env.stop)

    def image(self, name: str, media: bytes) -> Path:
        return write_ewf(self.root / f"{name}.E01", media)

    def extract(self, image: Path, stage: str = "stage", **options) -> e01.E01ExtractionResult:
        return e01_extraction.extract_e01_to_directory(image, self.root / stage, engine="native", **options)

    def test_unreadable_live_entries_are_disclosed(self) -> None:
        builder = Volume(3)
        builder.broken_fixup.add(builder.add_file(builder.makedirs("Docs"), "damaged.txt", b"text"))
        result = self.extract(self.image("damaged", disk(bytes(builder.build_volume()))))
        self.assertTrue(any(item.startswith("할당된 파일 트리의 항목 1개를 읽지 못해") for item in result.warnings))

    def test_record_count_uses_the_volume_record_size(self) -> None:
        volume = SimpleNamespace(mft=SimpleNamespace(fh=SimpleNamespace(size=4096 * 100)), _record_size=4096)
        self.assertEqual(ntfs_walk._mft_record_count(volume), 100)

    def test_deleted_sweep_that_stops_early_is_disclosed(self) -> None:
        builder = Volume(3)
        folder = builder.makedirs("Docs")
        builder.broken_fixup.update(builder.add_file(folder, f"{index}.txt", b"x") for index in range(20))
        builder.add_file(folder, "late.txt", b"late", deleted=True)
        image = self.image("gap", disk(bytes(builder.build_volume())))
        with (
            patch.object(ntfs_walk, "MAX_CONSECUTIVE_MISSING_RECORDS", 10),
            patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "python"}),
        ):
            result = self.extract(image)
        self.assertGreater(result.recovered_root_manifest["native_extraction_stats"]["deleted_sweep_unread_records"], 0)
        self.assertTrue(any("삭제 파일 검색을 멈췄습니다" in item for item in result.warnings))

    def test_files_whose_content_is_elsewhere_are_listed(self) -> None:
        builder = Volume(3)
        folder = builder.makedirs("Windows")
        tags = {"compact.exe": 0x80000017, "online-only.docx": 0x9000001A}
        for name, tag in tags.items():
            builder.elsewhere[builder.add_file(folder, name, b"M" * 9000)] = tag
        builder.add_file(folder, "sparse.bin", b"M" * 40_000, layout="sparse")
        image = self.image("wof", disk(bytes(builder.build_volume())))
        for engine in self.available_engines():
            with self.subTest(engine=engine), patch.dict(
                os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: engine}
            ):
                result = self.extract(image, f"stage-{engine}")
                listed = result.recovered_root_manifest["native_content_unavailable"]
                self.assertEqual(
                    {row["source_path"]: row["reparse_tag"] for row in listed},
                    {f"Windows/{name}": f"0x{tag:08X}" for name, tag in tags.items()},
                )
                self.assertTrue(any(item.startswith("파일 2개는 내용 대신 0으로") for item in result.warnings))
        if "rust" in self.available_engines():
            env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust", e01_extract_engine.E01_SELECTIVE_ENV: "1"}
            with self.subTest("selective"), patch.dict(os.environ, env):
                result = self.extract(image, "stage-selective")
                self.assertFalse((result.extract_dir / "Windows/compact.exe").exists())
                self.assertTrue(any(item.startswith("파일 2개는 내용 대신 0으로") for item in result.warnings))

    def test_catalog_only_file_reads_back_under_the_run_index_root(self) -> None:
        if e01_extract_engine.load_extract_extension()[0] is None:
            self.skipTest("rapid-extract build required")
        body = b"MZ" + b"x" * 9000
        image = self.image("selective", disk(volume_with("alice", "tool.exe", body)))
        env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust", e01_extract_engine.E01_SELECTIVE_ENV: "1"}
        with patch.dict(os.environ, env):
            tree = self.extract(image).extract_dir
            index = collection_index.CollectionIndex(tree)
            self.addCleanup(index.close)
            index.build(
                lambda _path: False, scan_root=tree, known_good_limit=-1, media_hashes=False, files_enabled=True,
                scratch_dir=self.root,
            )
            self.assertEqual(index.read_catalog_only(str(tree / "Users" / "alice" / "tool.exe")), body)


class CatalogSourceTests(TempCase):
    def test_image_source_is_found_from_the_extraction_root(self) -> None:
        tree = self.root / "_e01" / "fs"
        tree.mkdir(parents=True)
        index = collection_index.CollectionIndex(tree)
        self.addCleanup(index.close)
        key = str(tree / "Windows" / "tool.exe")
        index.catalog_only[key] = ("Windows/tool.exe", 4)

        class Module:
            @staticmethod
            def read_cataloged(**request):
                return f"{request['relative_path']}@{request['partition_offset']}".encode()

        with (
            patch.dict(image_sources._E01_IMAGE_SOURCES, clear=True),
            patch("rapidtriage.core.collection_index.index._load_extract_module", lambda: (Module, "")),
        ):
            image_sources.register_e01_image_source(
                self.root / "_e01", segments=["x.E01"], partition_offset=7, partition_size=9
            )
            self.assertEqual(index.read_catalog_only(key), b"Windows/tool.exe@7")


class PartitionTests(TempCase):
    def test_hidden_ntfs_partition_is_recognized(self) -> None:
        path = self.root / "hidden.raw"
        path.write_bytes(mbr((0x17, PARTITION, 100)).ljust((PARTITION + 100) * SECTOR, b"\0"))
        with e01_media.open_image_media(path) as (handle, _kind):
            rows, _sector = partitions.native_partition_table(handle)
        self.assertEqual((rows[0]["description"], partitions.select_native_partition(rows)), ("Hidden NTFS / exFAT", PARTITION))


class CoverageDisclosureTests(TempCase):
    def test_plain_gpt_disk_is_not_called_encrypted(self) -> None:
        for name, data, expected in (("plain", b"EFI PART", False), ("locked", b"-FVE-FS-", True)):
            image = self.root / f"{name}.raw"
            image.write_bytes(mbr((0xEE, 1, 100)) + data + bytes(SECTOR))
            with self.subTest(name):
                profile = identify_evidence(image).image_stress_workflow_profile
                self.assertEqual(profile["unlock_policy"]["suspected_encryption"], expected)

    def test_folder_names_that_contain_the_letters_e01_or_ewf(self) -> None:
        for path, kind in (
            ("/mnt/case01", "mounted-image"), ("/data/brewfest", "folder"),
            ("/Volumes/e01-case-mount", "e01-derived"), ("/x/_ewfmount/ewf1", "e01-derived"),
        ):
            with self.subTest(path):
                self.assertEqual(detect_input_root_kind(Path(path)), kind)


class CarveDisclosureTests(TempCase):
    def source(self, name: str, data: bytes) -> Path:
        folder = self.root / "in"
        folder.mkdir()
        (folder / name).write_bytes(data)
        return folder

    def test_byte_cap_is_disclosed(self) -> None:
        folder = self.source("big.bin", bytes(5000) + b"%PDF-1.4\nLATE\n%%EOF")
        payload = run_bounded_carving(folder, self.root / "out", max_scan_bytes=4096)
        self.assertEqual(payload["summary"]["byte_capped_source_count"], 1)
        self.assertEqual(payload["byte_capped_sources"][0]["scanned_bytes"], 4096)

    def test_candidate_cap_inside_the_last_source_is_disclosed(self) -> None:
        folder = self.source("a.bin", b"%PDF-1.4\nA\n%%EOF.." * 5)
        self.assertTrue(run_bounded_carving(folder, self.root / "out", max_candidates=2)["summary"]["candidate_cap_reached"])

    def test_long_source_name_does_not_lose_its_candidates(self) -> None:
        folder = self.source("n" * 230 + ".bin", b"%PDF-1.4\nA\n%%EOF")
        payload = run_bounded_carving(folder, self.root / "out", extract=True)
        self.assertEqual((payload["status"], payload["summary"]["extracted_count"]), ("complete", 1))


if __name__ == "__main__":
    unittest.main()
