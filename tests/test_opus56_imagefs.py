"""Evidence image and carving regressions of the opus-5.6 review: stale extraction trees, NTFS
initialized size, volume images, logical partitions, cut images, carve boundaries and caps."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import (
    archive_image,
    carving_formats,
    collection_index,
    disk_image,
    e01,
    e01_extract_engine,
    e01_hash,
    e01_native,
    extraction_failures,
    virtual_disk,
)
from rapidtriage.core.carving import run_bounded_carving
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.input_root import detect_input_root_kind
from tests import ntfs_volume_gen

SECTOR = 512
PARTITION = 2048


def write_ewf(path: Path, media: bytes, *, closing: bytes = b"done") -> Path:
    """One-segment EnCase-style E01 of ``media``: stored chunks, ``sectors`` + ``table`` sections;
    ``closing=b"next"`` announces a further segment."""
    media = media.ljust(-(-len(media) // SECTOR) * SECTOR, b"\0")
    chunk_size = 64 * SECTOR
    chunks = [media[at : at + chunk_size] for at in range(0, len(media), chunk_size)]
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01" + struct.pack("<HH", 1, 0))

    def checked(data: bytes) -> bytes:
        return data + struct.pack("<I", zlib.adler32(data))

    def section(kind: bytes, body: bytes) -> None:
        start = len(out)
        size = 76 + len(body)
        following = start if kind == closing else start + size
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
    section(closing, b"")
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


@unittest.skipUnless(e01_native.native_e01_available(), "pyewf + dissect.ntfs required")
class NativeE01Tests(TempCase):
    @staticmethod
    def available_engines() -> list[str]:
        return ["python", *(["rust"] if e01_extract_engine.load_extract_extension()[0] is not None else [])]

    def setUp(self) -> None:
        super().setUp()
        env = patch.dict(os.environ, {e01_native.NATIVE_MIN_FREE_GB_ENV: "0"})
        env.start()
        self.addCleanup(env.stop)

    def image(self, name: str, media: bytes) -> Path:
        return write_ewf(self.root / f"{name}.E01", media)

    def extract(self, image: Path, stage: str = "stage", **options) -> e01.E01ExtractionResult:
        return e01.extract_e01_to_directory(image, self.root / stage, engine="native", **options)

    def test_bytes_past_the_initialized_size_are_zeros(self) -> None:
        builder = Volume(3)
        folder = builder.makedirs("Docs")
        data = b"LIVE" * 1024 + b"another file's deleted text " * 300
        record = builder.add_file(folder, "preallocated.bin", data)
        paging = builder.add_file(folder, "pagefile.sys", data)
        builder.initialized = {record: 4096, paging: 4096}
        image = self.image("vdl", disk(bytes(builder.build_volume())))
        for engine in self.available_engines():
            with self.subTest(engine=engine), patch.dict(
                os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: engine}
            ):
                tree = self.extract(image, f"stage-{engine}").extract_dir / "Docs"
                self.assertEqual((tree / "preallocated.bin").read_bytes(), data[:4096] + bytes(len(data) - 4096))
                self.assertEqual((tree / "pagefile.sys").read_bytes(), data)

    def test_a_file_cut_by_the_image_end_is_disclosed(self) -> None:
        builder = Volume(3)
        builder.add_file(builder.makedirs("Docs"), "past.bin", b"x" * 9000, layout="past-end")
        result = self.extract(self.image("cut", disk(bytes(builder.build_volume()))))
        self.assertEqual(result.recovered_root_manifest["native_extraction_stats"]["short_files"], 1)
        self.assertTrue(any("hold fewer bytes than their MFT record declares" in item for item in result.warnings))

    def test_unreadable_live_entries_are_disclosed(self) -> None:
        builder = Volume(3)
        builder.broken_fixup.add(builder.add_file(builder.makedirs("Docs"), "damaged.txt", b"text"))
        result = self.extract(self.image("damaged", disk(bytes(builder.build_volume()))))
        self.assertTrue(any(item.startswith("1 entries of the allocated tree") for item in result.warnings))

    def test_volume_image_without_a_partition_table(self) -> None:
        result = self.extract(self.image("volume", volume_with("alice", "a.txt", b"A" * 40)))
        self.assertEqual((result.extract_dir / "Users/alice/a.txt").read_bytes(), b"A" * 40)
        self.assertEqual(result.partition_selection["selected_start_sector"], 0)
        self.assertTrue(result.partition_selection["selected_supported_filesystem_hint"])

    def test_reused_stage_holds_only_the_selected_partition(self) -> None:
        first, second = volume_with("alice", "a.txt", b"A"), volume_with("bob", "b.txt", b"B")
        image = self.image("two", disk(first, second))
        stage = self.root / "stage"
        self.extract(image, partition_start_sector=PARTITION)
        (stage / "ads-map.json").write_text("{}", encoding="utf-8")
        result = self.extract(image, partition_start_sector=PARTITION + len(first) // SECTOR)
        self.assertFalse((result.extract_dir / "Users/alice").exists())
        self.assertTrue((result.extract_dir / "Users/bob/b.txt").is_file())
        self.assertFalse((stage / "ads-map.json").exists())
        moved = next((stage / "previous").iterdir())
        self.assertEqual((moved / "fs/Users/alice/a.txt").read_bytes(), b"A")
        self.assertTrue((moved / "ads-map.json").is_file())
        self.assertTrue(any(str(moved) in item for item in result.warnings))

    def test_reused_stage_holds_only_the_new_image(self) -> None:
        self.extract(self.image("one", disk(volume_with("alice", "a.txt", b"A"))))
        result = self.extract(self.image("other", disk(volume_with("bob", "b.txt", b"B"))))
        self.assertEqual([item.name for item in (result.extract_dir / "Users").iterdir()], ["bob"])

    def test_rerun_of_the_same_image_reuses_its_folder(self) -> None:
        image = self.image("one", disk(volume_with("alice", "a.txt", b"A")))
        self.extract(image)
        result = self.extract(image)
        self.assertTrue((result.extract_dir / "Users/alice/a.txt").is_file())
        self.assertFalse((self.root / "stage/previous").exists())

    def test_record_count_uses_the_volume_record_size(self) -> None:
        volume = SimpleNamespace(mft=SimpleNamespace(fh=SimpleNamespace(size=4096 * 100)), _record_size=4096)
        self.assertEqual(e01_native._mft_record_count(volume), 100)

    def test_deleted_sweep_that_stops_early_is_disclosed(self) -> None:
        builder = Volume(3)
        folder = builder.makedirs("Docs")
        builder.broken_fixup.update(builder.add_file(folder, f"{index}.txt", b"x") for index in range(20))
        builder.add_file(folder, "late.txt", b"late", deleted=True)
        image = self.image("gap", disk(bytes(builder.build_volume())))
        with (
            patch.object(e01_native, "MAX_CONSECUTIVE_MISSING_RECORDS", 10),
            patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "python"}),
        ):
            result = self.extract(image)
        self.assertGreater(result.recovered_root_manifest["native_extraction_stats"]["deleted_sweep_unread_records"], 0)
        self.assertTrue(any("later records were not checked" in item for item in result.warnings))

    def test_other_partitions_are_named(self) -> None:
        first, second = volume_with("alice", "a.txt", b"A"), volume_with("bob", "b.txt", b"B")
        result = self.extract(self.image("two", disk(first, second)))
        other = PARTITION + len(first) // SECTOR
        self.assertTrue(any("1 other partitions" in item and f"sector {other}" in item for item in result.warnings))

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
                    {row["output_path"]: row["reparse_tag"] for row in listed},
                    {f"Windows/{name}": f"0x{tag:08X}" for name, tag in tags.items()},
                )
                self.assertTrue(any(item.startswith("2 recovered files hold zeros") for item in result.warnings))
        if "rust" in self.available_engines():
            env = {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust", e01_extract_engine.E01_SELECTIVE_ENV: "1"}
            with self.subTest("selective"), patch.dict(os.environ, env):
                result = self.extract(image, "stage-selective")
                self.assertFalse((result.extract_dir / "Windows/compact.exe").exists())
                self.assertTrue(any(item.startswith("2 recovered files hold zeros") for item in result.warnings))

    def test_damaged_chunks_are_disclosed(self) -> None:
        if "rust" not in self.available_engines():
            self.skipTest("rapid-extract build required")
        body = hashlib.shake_256(b"body").digest(200_000)
        image = self.image("damaged-chunk", disk(volume_with("alice", "a.bin", body)))
        data = bytearray(image.read_bytes())
        data[data.index(body[90_000:90_064]) + 8] ^= 0xFF
        image.write_bytes(data)
        with patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}):
            result = self.extract(image)
        self.assertTrue(any("EWF chunks whose stored checksum" in item for item in result.warnings))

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
            patch.dict(collection_index._E01_IMAGE_SOURCES, clear=True),
            patch.object(collection_index, "_load_extract_module", lambda: (Module, "")),
        ):
            collection_index.register_e01_image_source(
                self.root / "_e01", segments=["x.E01"], partition_offset=7, partition_size=9
            )
            self.assertEqual(index.read_catalog_only(key), b"Windows/tool.exe@7")


class PartitionTests(TempCase):
    def test_hidden_ntfs_partition_is_recognized(self) -> None:
        path = self.root / "hidden.raw"
        path.write_bytes(mbr((0x17, PARTITION, 100)).ljust((PARTITION + 100) * SECTOR, b"\0"))
        with e01_native.open_image_media(path) as (handle, _kind):
            rows, _sector = e01_native.native_partition_table(handle)
        self.assertEqual((rows[0]["description"], e01_native.select_native_partition(rows)), ("Hidden NTFS / exFAT", PARTITION))

    def test_logical_partitions_are_listed_but_not_auto_selected(self) -> None:
        extended = PARTITION + 100
        media = bytearray(mbr((0x07, PARTITION, 100), (0x0F, extended, 2000)).ljust((extended + 2000) * SECTOR, b"\0"))
        media[extended * SECTOR : (extended + 1) * SECTOR] = mbr((0x07, 63, 400), (0x05, 1000, 900))
        second = extended + 1000
        media[second * SECTOR : (second + 1) * SECTOR] = mbr((0x07, 63, 800), (0x05, 0, 900))
        path = self.root / "disk.raw"
        path.write_bytes(media)
        handle = e01_native.RawMediaHandle(path)
        self.addCleanup(handle.close)
        rows, _sector = e01_native.native_partition_table(handle)
        self.assertEqual([row["start_sector"] for row in rows], [PARTITION, extended + 63, second + 63])
        self.assertEqual(e01_native.select_native_partition(rows), PARTITION)
        self.assertEqual(e01_native.select_native_partition(rows, preferred_start_sector=second + 63), second + 63)

    def test_gap_past_the_image_end_is_not_called_empty(self) -> None:
        total = 20_000
        media = bytearray(3000 * SECTOR)
        media[:SECTOR] = mbr((0xEE, 1, total - 1))
        media[SECTOR : SECTOR + 8] = b"EFI PART"
        struct.pack_into("<QQ", media, SECTOR + 40, 34, total - 34)
        struct.pack_into("<QII", media, SECTOR + 72, 2, 128, 128)
        media[1024:1040] = uuid.UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
        struct.pack_into("<QQ", media, 1024 + 32, 2048, 2999)
        path = self.root / "cut.raw"
        path.write_bytes(media)
        handle = e01_native.RawMediaHandle(path)
        self.addCleanup(handle.close)
        rows, _sector = e01_native.native_partition_table(handle)
        facts = e01_native.partition_gap_facts(path, rows)
        self.assertEqual(facts["gaps"][-1]["unread_sector_count"], total - 34 - 3000 + 1)
        self.assertIn("읽지 못함", facts["lines"][-1])

    def test_efi_partition_does_not_win_over_an_unnamed_larger_one(self) -> None:
        text = (
            "GUID Partition Table (EFI)\nUnits are in 512-byte sectors\n\n"
            "002:  000       0000002048   0000206847   0000204800   EFI system partition\n"
            "004:  002       0000239616   0976773119   0976533504   ?? ??? ???\n"
        )
        self.assertEqual(e01.mmls_first_filesystem(text), 239616)
        self.assertEqual(e01.mmls_first_filesystem(text.splitlines()[3]), 2048)


MMLS = (
    "DOS Partition Table\nUnits are in 512-byte sectors\n\n"
    "002:  000:000   0000002048   0000004095   0000002048   NTFS / exFAT (0x07)\n"
    "003:  000:001   0000004096   0000014095   0000010000   NTFS / exFAT (0x07)\n"
)


class ReusedStageTests(TempCase):
    def recovery_runner(self, command):
        if command[0] == "mmls":
            return subprocess.CompletedProcess(command, 0, MMLS, "")
        if command[0] == "tsk_recover" and "-o" in command:
            sector = command[command.index("-o") + 1]
            (Path(command[-1]) / f"from-{sector}.txt").write_text(sector, encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    def extract_raw(self, **options) -> disk_image.DiskImageExtractionResult:
        image = self.root / "disk.raw"
        if not image.exists():
            image.write_bytes(bytes(SECTOR * 8))
        return disk_image.extract_raw_image_to_directory(
            image, self.root / "stage", runner=self.recovery_runner, tool_resolver=lambda tool: tool, **options
        )

    def test_raw_image_stage_is_not_mixed_or_resumed_across_partitions(self) -> None:
        self.extract_raw(partition_start_sector=2048)
        automatic = self.extract_raw()
        self.assertEqual(automatic.partition_start_sector, 4096)
        self.assertEqual([item.name for item in automatic.extract_dir.iterdir()], ["from-4096.txt"])
        again = self.extract_raw()
        self.assertIn("resumed", again.warnings[0])
        self.assertEqual([item.name for item in (self.root / "stage/previous").rglob("*.txt")], ["from-2048.txt"])

    def test_raw_recovery_time_bound_follows_the_partition_size(self) -> None:
        bounds = []

        def bounded(command, *, timeout_seconds=None, **_options):
            if command[0] == "tsk_recover" and "-o" in command:
                bounds.append(timeout_seconds)
            text = MMLS.replace("0000010000", "0976533504") if command[0] == "mmls" else ""
            return subprocess.CompletedProcess(command, 0, text, "")

        image = self.root / "big.raw"
        image.write_bytes(bytes(SECTOR))
        with patch.object(disk_image, "run_bounded_command", bounded):
            disk_image.extract_raw_image_to_directory(image, self.root / "big", tool_resolver=lambda tool: tool)
        self.assertEqual(bounds, [e01.tsk_recover_timeout_seconds(976533504 * SECTOR)])

    def test_archive_image_stage_holds_only_the_new_image(self) -> None:
        def runner(command):
            if command[1] == "x":
                target = next(item[2:] for item in command if item.startswith("-o"))
                (Path(target) / f"{Path(command[-1]).stem}.txt").write_text("x", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")

        for name in ("a", "b"):
            image = self.root / f"{name}.iso"
            image.write_bytes(b"iso")
            result = archive_image.extract_archive_image_to_directory(
                image, self.root / "stage", runner=runner, tool_resolver=lambda tool: tool
            )
        self.assertEqual([item.name for item in result.extract_dir.iterdir()], ["b.txt"])
        self.assertEqual([item.name for item in (self.root / "stage/previous").rglob("*.txt")], ["a.txt"])


class VirtualDiskTests(TempCase):
    def recover(self, info: dict[str, object], *, chain: dict[str, object] | None = None, **options):
        folder = self.root / "vm"
        folder.mkdir()
        (folder / "base.vmdk").write_bytes(b"base")
        source = folder / "disk.vmdk"
        source.write_bytes(b"disk")
        self.commands = []

        def runner(command):
            self.commands.append(command)
            text = ""
            if command[:2] == ["qemu-img", "info"]:
                text = json.dumps(info if command[-1] == str(source) else chain or {})
            elif command[:2] == ["qemu-img", "convert"]:
                Path(command[-1]).write_bytes(bytes(SECTOR))
            elif command[0] == "mmls":
                text = MMLS
            return subprocess.CompletedProcess(command, 0, text, "")

        return virtual_disk.extract_virtual_disk_to_directory(
            source, self.root / "stage", runner=runner, tool_resolver=lambda tool: tool, **options
        )

    def test_disk_that_names_a_file_outside_its_folder_is_not_converted(self) -> None:
        for name, info, chain in (
            ("backing file", {"backing-filename": "/etc/passwd"}, None),
            ("protocol", {"backing-filename": "json:{\"file\":{}}"}, None),
            ("extent", {"format-specific": {"data": {"extents": [{"filename": "../../secret"}]}}}, None),
            ("second link of the chain", {"backing-filename": "base.vmdk"}, {"backing-filename": "/etc/passwd"}),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                self.root = Path(temp).resolve()
                with self.assertRaisesRegex(virtual_disk.VirtualDiskExtractionError, "outside its own folder"):
                    self.recover(info, chain=chain)
                self.assertFalse(any(command[:2] == ["qemu-img", "convert"] for command in self.commands))

    def test_parent_disk_in_the_same_folder_is_converted(self) -> None:
        self.recover({"backing-filename": "base.vmdk"})
        self.assertTrue(any(command[:2] == ["qemu-img", "convert"] for command in self.commands))

    def test_requested_partition_and_other_partitions_are_reported(self) -> None:
        result = self.recover({}, partition_start_sector=2048)
        self.assertEqual(result.raw_result.partition_start_sector, 2048)
        self.assertTrue(any("1 other partitions" in item and "sector 4096" in item for item in result.warnings))


class SplitRawTests(TempCase):
    def write_parts(self, *names: str) -> bytes:
        media = bytearray(8000 * SECTOR)
        media[:SECTOR] = mbr((0x07, 100, 2000))
        media[7000 * SECTOR] = 1
        for name, data in zip(names, (media[: 4000 * SECTOR], media[4000 * SECTOR :]), strict=True):
            (self.root / name).write_bytes(data)
        return bytes(media)

    def test_gap_report_reads_every_part(self) -> None:
        self.write_parts("s.001", "s.002")
        table = [{"start_sector": 100, "sector_count": 2000, "sector_size_bytes": SECTOR}]
        gaps = e01_native.partition_gap_facts(self.root / "s.001", table)["gaps"]
        self.assertEqual((gaps[-1]["sector_count"], gaps[-1]["first_nonzero_sector"]), (5900, 7000))

    def test_reads_cross_the_part_boundary(self) -> None:
        media = self.write_parts("s.001", "s.002")
        with e01_native.open_image_media(self.root / "s.001") as (handle, _kind):
            handle.seek(4000 * SECTOR - 10)
            self.assertEqual(handle.read(3000 * SECTOR + 20), media[4000 * SECTOR - 10 : 7000 * SECTOR + 10])
            self.assertEqual(handle.get_media_size(), len(media))

    def test_bytes_after_a_missing_part_are_not_read_at_a_wrong_offset(self) -> None:
        self.write_parts("s.001", "s.003")
        with e01_native.open_image_media(self.root / "s.001") as (handle, _kind):
            self.assertEqual(handle.get_media_size(), 4000 * SECTOR)


class CoverageDisclosureTests(TempCase):
    def test_plain_gpt_disk_is_not_called_encrypted(self) -> None:
        for name, data, expected in (("plain", b"EFI PART", False), ("locked", b"-FVE-FS-", True)):
            image = self.root / f"{name}.raw"
            image.write_bytes(mbr((0xEE, 1, 100)) + data + bytes(SECTOR))
            with self.subTest(name):
                profile = identify_evidence(image).image_stress_workflow_profile
                self.assertEqual(profile["unlock_policy"]["suspected_encryption"], expected)

    def test_oversized_alternate_streams_are_disclosed(self) -> None:
        listing = b"r/r 40-128-3:\ta.txt:big\t" + b"\t".join([b"2020-01-01 00:00:00 (UTC)"] * 4) + b"\t9999999\t0\t0\n"

        def stream(command, target):
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(listing if command[0] == "fls" else b"")
            return subprocess.CompletedProcess(command, 0, b"", "")

        (self.root / "fs").mkdir()
        summary = extraction_failures.run_extraction_gap_recovery(
            stage=self.root, extract_dir=self.root / "fs", image="image", offset_sector=0, stream_runner=stream
        )
        self.assertTrue(any(item.startswith("1 alternate data streams larger") for item in summary["warnings"]))

    def test_missing_last_ewf_segment_is_noticed(self) -> None:
        whole = write_ewf(self.root / "whole.E01", bytes(SECTOR))
        cut = write_ewf(self.root / "cut.E01", bytes(SECTOR), closing=b"next")
        self.assertEqual(e01.build_e01_segment_set_profile(whole)["warnings"], [])
        self.assertIn("pointer to a further segment", e01.build_e01_segment_set_profile(cut)["warnings"][0])

    def test_container_hashes_survive_an_unreadable_media_stream(self) -> None:
        class Handle:
            def open(self, _names):
                self.reads = 0

            def get_hash_values(self):
                return {"MD5": "0" * 32}

            def get_media_size(self):
                return 100

            def read(self, _size):
                self.reads += 1
                if self.reads > 1:
                    raise OSError("missing segment file")
                return b"x" * 50

            def close(self):
                pass

        source = self.root / "cut.E01"
        source.write_bytes(b"container")
        with (
            patch.object(e01_hash, "pyewf", SimpleNamespace(glob=lambda path: [path], handle=Handle)),
            self.assertRaisesRegex(e01_hash.E01StreamingHashError, "50/100"),
        ):
            e01_hash.run_e01_streaming_hash(source_path=source, output_dir=self.root / "out")
        saved = json.loads((self.root / "out/e01-streaming-hash.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["digests"]["sha256"], hashlib.sha256(b"container").hexdigest())
        self.assertEqual((saved["media"]["available"], saved["media"]["digests"]), (False, {}))

    def test_folder_names_that_contain_the_letters_e01_or_ewf(self) -> None:
        for path, kind in (
            ("/mnt/case01", "mounted-image"), ("/data/brewfest", "folder"),
            ("/Volumes/e01-case-mount", "e01-derived"), ("/x/_ewfmount/ewf1", "e01-derived"),
        ):
            with self.subTest(path):
                self.assertEqual(detect_input_root_kind(Path(path)), kind)


def jpeg(*segments: bytes, scan: bytes = b"\x12\xff\x00\x34\xff\xd0\x56" * 9) -> bytes:
    return b"\xff\xd8" + b"".join(segments) + b"\xff\xda\x00\x02" + scan + b"\xff\xd9"


def segment(marker: int, body: bytes) -> bytes:
    return bytes((0xFF, marker)) + struct.pack(">H", len(body) + 2) + body


class CarveBoundaryTests(TempCase):
    def carve(self, data: bytes, **options) -> dict:
        source = self.root / "in" / "unallocated.bin"
        source.parent.mkdir()
        source.write_bytes(data)
        return run_bounded_carving(source.parent, self.root / "out", **options)

    def assert_carved(self, body: bytes, kind: str) -> None:
        payload = self.carve(body + bytes(700), kinds=[kind])
        entry = next(item for item in payload["entries"] if item["offset"] == 0)
        self.assertEqual((entry["size"], entry["status"]), (len(body), "footer-validated"))
        self.assertEqual(entry["sha256"], hashlib.sha256(body).hexdigest())

    def test_photo_does_not_end_at_its_exif_thumbnail(self) -> None:
        thumbnail = jpeg(segment(0xDB, bytes(65)))
        self.assert_carved(jpeg(segment(0xE1, b"Exif\0\0" + thumbnail), segment(0xDB, bytes(65)), scan=b"\x77" * 5000), "jpeg")

    def test_photo_longer_than_the_window_is_not_reported_as_complete(self) -> None:
        photo = jpeg(segment(0xE1, b"Exif\0\0" + jpeg()), scan=b"\x77" * 5000)
        payload = self.carve(photo, kinds=["jpeg"], max_carve_bytes=2000)
        self.assertEqual(payload["entries"][0]["status"], "bounded-no-footer")

    def test_gif_does_not_end_at_the_first_semicolon_byte(self) -> None:
        table = b"\x3b" * 12
        image = b"\x2c" + bytes(8) + b"\x81" + table + b"\x02" + b"\x03\x3b\x3b\x3b" + b"\x00"
        extension = b"\x21\xf9\x04\x00\x3b\x00\x00\x00"
        self.assert_carved(b"GIF89a" + b"\x10\x00\x10\x00\x81\x00\x00" + table + (extension + image) * 2 + b"\x3b", "gif")

    def test_pdf_keeps_its_incremental_update(self) -> None:
        first = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\nstartxref\n9\n%%EOF\r\n"
        self.assert_carved(first + b"5 0 obj\n<</Added true>>\nendobj\nxref\nstartxref\n60\n%%EOF", "pdf")

    def test_adjacent_pdfs_stay_separate(self) -> None:
        one = b"%PDF-1.4\nA\n%%EOF"
        payload = self.carve(one + b"\n" + one, kinds=["pdf"])
        self.assertEqual([item["size"] for item in payload["entries"]], [len(one), len(one)])

    def test_random_bytes_never_break_the_walkers(self) -> None:
        for seed in range(200):
            noise = hashlib.shake_256(str(seed).encode()).digest(400)
            for start, walk in (
                (b"\xff\xd8\xff", carving_formats.jpeg_footer_start),
                (b"GIF89a", carving_formats.gif_footer_start),
                (b"%PDF-1.4", carving_formats.pdf_footer_start),
            ):
                for size in (0, 1, 7, 400):
                    self.assertGreaterEqual(walk(start + noise[:size]), 0)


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
