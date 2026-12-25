"""RAW and virtual disks extracted with Sleuth Kit: what tsk_recover leaves out or cuts is recovered or disclosed."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import tempfile
import unittest
from collections.abc import Mapping
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.filesystem import collect_recovered_ads_artifacts
from rapidtriage.core import disk_image, e01, e01_native, virtual_disk
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01.native_extraction import native_start_sector
from rapidtriage.core.extraction_failures import parse_tsk_recover_stderr
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.run.source import build_run_source_record
from rapidtriage.core.virtual_disk import (
    VirtualDiskExtractionError,
    extract_virtual_disk_to_directory,
)
from rapidtriage.core.virtual_disk_references import disk_references
from tests.fat_volume_gen import SECTOR, FatBuilder, mbr
from tests.test_rapidtriage_extraction_gaps import fls_row, stream_runner_factory
from tests.test_vhd_parent_disk import vhd, vhdx

ZONE_LISTING = b"".join((
    fls_row("r/r 0-128-1", "$MFT", 4096),
    fls_row("r/r 64-128-4", "Users/setup.exe", 2),
    fls_row("r/r 64-128-5", "Users/setup.exe:Zone.Identifier", 92),
    fls_row("r/r 65-128-4", "Users/report.docx", 297_000),
    fls_row("r/r 66-128-4", "Users/short.docx", 10),
    fls_row("r/r 71-128-4", "Users/empty.docx", 0),
))


class ImageCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.image = self.root / "disk.001"
        self.image.write_bytes(b"part1")
        self.commands: list[list[str]] = []
        self.absent: set[str] = set()

    def tool(self, command) -> subprocess.CompletedProcess[str]:
        command = [str(part) for part in command]
        self.commands.append(command)
        output = stderr = ""
        if command[1:] == ["--version"]:
            output = f"{command[0]} 1.0"
        elif command[0] == "mmls":
            output = "001: 0000002048 0000020000 NTFS\n"
        elif command[0] == "tsk_recover":
            users = Path(command[-1]) / "Users"
            users.mkdir(parents=True, exist_ok=True)
            (users / "setup.exe").write_bytes(b"MZ")
            (users / "report.docx").write_bytes(b"")
            (users / "short.docx").write_bytes(b"cut")
            stderr = (
                f"Error writing file: {command[-1]}//Users/report.docx\n"
                "Error extracting file from image (ntfs_uncompress_compunit: Trying to write past end) "
                "(65 - type: 128  id: 4 Status: Allocated)\n"
            )
        elif command[:2] == ["qemu-img", "convert"]:
            Path(command[-1]).write_bytes(b"raw")
        elif command[0] == "qemu-img":
            output = "{}"
        return subprocess.CompletedProcess(command, 0, output, stderr)

    def resolve(self, name: str) -> str | None:
        return None if name in self.absent else f"/usr/bin/{name}"

    def extract(self, listing: bytes = ZONE_LISTING, content: Mapping[str, bytes] | None = None):
        """``content``: what icat gives for a record number."""
        tools = stream_runner_factory(listing, self.commands)

        def stream(command, dest: Path) -> subprocess.CompletedProcess:
            result = tools(command, dest)
            if command[0] == "icat" and command[-1] in (content or {}):
                Path(dest).write_bytes(content[command[-1]])
            return result

        return extract_raw_image_to_directory(
            self.image, self.root / "stage", runner=self.tool, tool_resolver=self.resolve, stream_runner=stream
        )

    def workflow(self) -> list[str]:
        return [command[0] for command in self.commands if command[1:] != ["--version"]]


class RawGapTests(ImageCase):
    def test_download_source_is_recovered_as_from_an_e01_image(self) -> None:
        (self.root / "disk.002").write_bytes(b"part2")
        result = self.extract()
        rows = list(collect_recovered_ads_artifacts(result.extract_dir))
        self.assertEqual([(row.artifact_type, row.details["host_url"]) for row in rows], [("zone-identifier", "https://dl.example/a.zip")])
        names = {row["name"] for row in run_files_scan(result.extract_dir, categories=["documents"])["candidates"]}
        self.assertIn("empty.docx", names)
        parts = [str(self.image), str(self.root / "disk.002")]
        self.assertIn(["icat", "-o", "2048", *parts, "64-128-5"], self.commands)
        self.assertEqual(next(command for command in self.commands if command[0] == "fls")[-4:], ["-o", "2048", *parts])

    def test_what_was_not_looked_for_is_said_in_the_run_source(self) -> None:
        self.absent = {"fls", "icat"}
        result = self.extract()
        source = build_run_source_record(InputRoot(str(self.image), result.extract_dir, "disk-image-derived"), image_result=result)
        note = " ".join(source["extraction_notes"])
        self.assertIn("Zone.Identifier", note)
        self.assertIn("확인하지 못했습니다", note)
        self.assertIn("fls, icat 없음", note)

    def test_a_failed_listing_is_no_empty_result(self) -> None:
        def broken(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).write_bytes(b"")
            return subprocess.CompletedProcess(command, 1, b"", "Cannot determine file system type")

        result = extract_raw_image_to_directory(
            self.image, self.root / "stage", runner=self.tool, tool_resolver=self.resolve, stream_runner=broken
        )
        self.assertTrue([text for text in result.warnings if "확인하지 못했습니다" in text and "Cannot determine file system type" in text])

    def test_resume_looks_once_for_what_an_older_run_left_out_and_keeps_the_notes(self) -> None:
        self.extract()
        status = self.root / "stage" / "rapidtriage-raw-image-stage-status.json"
        older = json.loads(status.read_text(encoding="utf-8"))
        del older["stages"]
        status.write_text(json.dumps(older), encoding="utf-8")
        self.commands.clear()
        second = self.extract()
        self.assertEqual(self.workflow(), ["fls", "icat"])
        self.assertEqual(len(list(collect_recovered_ads_artifacts(second.extract_dir))), 1)
        self.commands.clear()
        third = self.extract()
        self.assertEqual(self.workflow(), [])
        self.assertTrue([text for text in third.warnings if "report.docx" in text])

    def test_time_limit_grows_with_the_partition(self) -> None:
        limits: dict[str, object] = {}

        def bounded(command, *, timeout_seconds=None, encoding=None):
            if command[1:] != ["--version"]:
                limits[command[0]] = timeout_seconds
            result = self.tool(command)
            if command[0] == "mmls":
                result.stdout = "Units are in 512-byte sectors\n002:  000:000   0000002048   0246095871   0246093824   NTFS / exFAT (0x07)\n"
            return result

        with mock.patch("rapidtriage.core.e01.tools.run_bounded_command", bounded), mock.patch.dict(
            os.environ, {"RAPIDTRIAGE_CHILD_TIMEOUT_SECONDS": "", "RAPIDTRIAGE_E01_GAP_RECOVERY": "0"}
        ):
            extract_raw_image_to_directory(self.image, self.root / "stage", tool_resolver=self.resolve)
        self.assertEqual(limits["tsk_recover"], 246_093_824 * 512 // (5 << 20) + 600)


class IncompleteCopyTests(ImageCase):
    def test_a_file_that_was_not_read_is_no_empty_file(self) -> None:
        result = self.extract()
        rows = {row["name"]: row for row in run_files_scan(result.extract_dir, categories=["documents"])["candidates"]}
        for name, status, listed in (("report.docx", "write-failed", 297_000), ("short.docx", "size-mismatch", 10)):
            with self.subTest(name=name):
                recovery = rows[name]["recovery"]
                self.assertEqual((recovery["content_status"], recovery["listing_size"], recovery["confidence"]), (status, listed, "low"))
                self.assertIn("확인 못 함", " ".join(recovery["limitations"]))
        self.assertNotIn("content_status", rows["empty.docx"]["recovery"])
        note = next(text for text in result.recovered_root_manifest["extraction_notes_ko"] if "끝까지 꺼내지 못했습니다" in text)
        self.assertIn("파일 2개", note)
        self.assertIn("Users/report.docx", note)
        self.assertIn(note, result.warnings)

    def test_a_deleted_file_that_failed_does_not_mark_the_complete_file_of_its_path(self) -> None:
        listing = ZONE_LISTING.replace(b"r/r 65-128-4:\tUsers/report.docx\t", b"r/r * 65-128-4:\tUsers/setup.exe\t")

        def tool(command):
            result = ImageCase.tool(self, command)
            result.stderr = result.stderr.replace("report.docx", "setup.exe").replace("Allocated", "Deleted")
            return result

        with mock.patch.object(self, "tool", tool):
            result = self.extract(listing, {"64": b"MZ"})
        rows = {row["name"]: row for row in run_files_scan(result.extract_dir, categories=["executables"])["candidates"]}
        self.assertNotIn("content_status", rows["setup.exe"]["recovery"])

    def test_a_file_read_again_whole_is_complete_and_the_result_is_resumed(self) -> None:
        """tsk_recover cut the existing file and wrote a deleted one of the same path over it; icat reads each whole."""
        listing = b"".join((
            fls_row("r/r 64-128-4", "Users/setup.exe", 2),
            fls_row("r/r 65-128-4", "Users/report.docx", 8),
            fls_row("r/r * 66-128-4", "Users/report.docx", 14),
        ))
        content = {"65": b"existing", "66": b"old and longer"}

        result = self.extract(listing, content)
        payload = run_files_scan(result.extract_dir, categories=["documents"])
        rows = {row["relative_path"]: row for row in payload["candidates"]}
        self.assertEqual((result.extract_dir / "Users" / "report.docx").read_bytes(), b"existing")
        for name, deleted in (("Users/report.docx", False), ("_deleted_mft/66-report.docx", True)):
            with self.subTest(name=name):
                self.assertIs(rows[name]["is_deleted"], deleted)
                self.assertNotIn("content_status", rows[name]["recovery"])
        self.assertNotIn("report.docx", " ".join(result.recovered_root_manifest["extraction_notes_ko"]))
        recorded = {Path(row["relative_path"]).as_posix(): row["sha256"] for row in result.recovered_root_manifest["files"]}
        self.assertEqual(recorded["Users/report.docx"], hashlib.sha256(b"existing").hexdigest())
        self.commands.clear()
        self.extract(listing, content)
        self.assertEqual(self.workflow(), [])

    def test_a_deleted_file_that_was_cut_keeps_both_marks(self) -> None:
        listing = ZONE_LISTING.replace(b"r/r 65-128-4:\t", b"r/r * 65-128-4:\t")

        def tool(command):
            result = ImageCase.tool(self, command)
            result.stderr = result.stderr.replace("Allocated", "Deleted")
            return result

        with mock.patch.object(self, "tool", tool):
            result = self.extract(listing)
        rows = {row["name"]: row for row in run_files_scan(result.extract_dir, categories=["documents"])["candidates"]}
        row = rows["report.docx"]
        self.assertIs(row["is_deleted"], True)
        self.assertEqual((row["recovery"]["source_id"], row["recovery"]["content_status"]), ("fls-deleted-name", "write-failed"))

    def test_messages_of_both_tsk_builds(self) -> None:
        """tsk_recover.cpp prints ``Error writing file: <output folder>/<path>``; the win32 build has no colon."""
        detail = "Error extracting file from image (x) (65 - type: 128  id: 4 Status: Allocated)"
        for text in (f"Error writing file: /out/fs//Users/a.log\n{detail}\n", f"Error writing file /out/fs/Users/a.log\n{detail}\n"):
            with self.subTest(text=text):
                (row,) = parse_tsk_recover_stderr(text, extract_root="/out/fs")
                self.assertEqual((row["relative_path"], row["reason"], row["inode"]), ("Users/a.log", "write-failed", 65))


class OneImagePerFolderTests(ImageCase):
    """An output folder keeps the files of one image and partition."""

    def run_tools(self, image: Path, **options):
        extract = e01.extract_e01_to_directory if image.suffix == ".E01" else extract_raw_image_to_directory
        with mock.patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=False):
            return extract(
                image, self.root / "stage", runner=self.tool, tool_resolver=self.resolve,
                stream_runner=stream_runner_factory(b"", self.commands), **options,
            )

    def tree(self) -> dict[str, bytes]:
        return {path.relative_to(self.root).as_posix(): path.read_bytes() for path in (self.root / "stage").rglob("*") if path.is_file()}

    def test_another_image_is_refused_and_the_first_result_stays(self) -> None:
        for suffix in (".dd", ".E01"):
            with self.subTest(suffix=suffix), mock.patch.object(self, "root", self.root / suffix[1:]):
                self.root.mkdir()
                first, second = self.root / f"a{suffix}", self.root / f"b{suffix}"
                first.write_bytes(b"EVF first")
                second.write_bytes(b"EVF second")
                self.absent = {"ewfmount"}
                self.run_tools(first)
                before = self.tree()
                self.commands.clear()
                with self.assertRaisesRegex((e01.E01ExtractionError, disk_image.DiskImageExtractionError), "다른 이미지.*섞이기"):
                    self.run_tools(second)
                self.assertNotIn("tsk_recover", self.workflow())
                self.assertEqual(self.tree(), before)
                with self.assertRaisesRegex((e01.E01ExtractionError, disk_image.DiskImageExtractionError), "다른 파티션"):
                    self.run_tools(first, partition_start_sector=4096)
                self.run_tools(first)
                self.assertNotIn("tsk_recover", self.workflow())

    def test_files_of_an_interrupted_extraction_are_not_taken_for_another_image(self) -> None:
        other = self.root / "other.dd"
        other.write_bytes(b"other")
        with mock.patch("rapidtriage.core.disk_image.extraction.build_recovered_root_manifest", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_tools(self.image)
        with self.assertRaisesRegex(disk_image.DiskImageExtractionError, "다른 이미지"):
            self.run_tools(other)
        self.assertTrue(self.run_tools(self.image).extract_dir.is_dir())

    def test_a_changed_image_starts_in_an_empty_folder(self) -> None:
        self.run_tools(self.image)
        (self.root / "stage" / "filesystem" / "only-before.txt").write_text("x", encoding="utf-8")
        self.image.write_bytes(b"changed content")
        result = self.run_tools(self.image)
        self.assertFalse((result.extract_dir / "only-before.txt").exists())
        self.assertTrue((self.root / "stage-previous-1" / "filesystem" / "only-before.txt").is_file())
        self.assertIn("stage-previous-1", result.warnings[0])

    def two_partitions(self) -> tuple[bytes, int]:
        """An MBR disk with one file in each FAT partition, the first the larger, and the start sector of the second."""
        fat = FatBuilder(16, 9000)
        fat.add(fat.root, "P1_only.txt", b"x" * 2000)
        second = FatBuilder(16, 5000)
        second.add(second.root, "P2_only.txt", b"x" * 2000)
        first_volume = fat.image()
        return mbr([(6, first_volume), (6, second.image())]), 64 + len(first_volume) // SECTOR

    def names(self, folder: Path) -> list[str]:
        return sorted(path.name for path in folder.rglob("*_only.txt"))

    def test_two_partitions_of_a_raw_image_are_never_in_one_folder(self) -> None:
        data, second = self.two_partitions()
        self.image.write_bytes(data)
        self.absent = {"mmls", "tsk_recover"}
        stage = self.root / "stage"
        original = disk_image.extraction.recover_raw_image

        def cut(*args, **options):
            original(*args, **options)
            raise KeyboardInterrupt

        for label, interrupted, first, then in (
            ("named, then not named", False, second, None),
            ("not named, then named", False, None, second),
            ("interrupted, then named", True, second, 64),
            ("interrupted, then not named", True, second, None),
        ):
            with self.subTest(label):
                shutil.rmtree(stage, ignore_errors=True)
                if interrupted:
                    with mock.patch.object(disk_image.extraction, "recover_raw_image", cut), self.assertRaises(KeyboardInterrupt):
                        self.run_tools(self.image, partition_start_sector=first)
                else:
                    self.run_tools(self.image, partition_start_sector=first)
                before = self.tree()
                with self.assertRaisesRegex(disk_image.DiskImageExtractionError, "다른 파티션"):
                    self.run_tools(self.image, partition_start_sector=then)
                self.assertEqual(self.tree(), before)
                self.assertEqual(len(self.names(stage)), 1)
                self.assertEqual(self.names(self.run_tools(self.image, partition_start_sector=first).extract_dir), self.names(stage))

    def test_the_tools_may_not_pick_another_partition_than_the_built_in_reader(self) -> None:
        data, second = self.two_partitions()
        self.image.write_bytes(data)
        self.absent = {"mmls", "tsk_recover"}
        self.run_tools(self.image)
        self.absent = set()
        with mock.patch.object(self, "tool", self.table(second)), self.assertRaisesRegex(disk_image.DiskImageExtractionError, "다른 파티션"):
            self.run_tools(self.image)
        self.assertNotIn("tsk_recover", self.workflow())

    def table(self, start: int):
        def tool(command):
            result = ImageCase.tool(self, command)
            if command[0] == "mmls" and result.stdout.startswith("001"):
                result.stdout = f"001: {start:010d} 0000020000 NTFS\n"
            return result

        return tool

    def test_a_result_an_earlier_version_took_from_the_efi_partition_is_not_resumed(self) -> None:
        def tool(command):
            result = ImageCase.tool(self, command)
            if command[0] == "mmls" and result.stdout.startswith("001"):
                result.stdout = (
                    "004:  000  0000002048  0000206847  0000204800  EFI system partition\n"
                    "006:  002  0000239616  0976773119  0976533504  ?? ??? ???\n"
                )
            return result

        e01_image = self.root / "disk.E01"
        e01_image.write_bytes(b"EVF")
        self.absent = {"ewfmount"}
        chosen = "mmls_first_filesystem"
        for image, module, refusal in (
            (self.image, disk_image.extraction, disk_image.DiskImageExtractionError),
            (e01_image, e01.partitions, e01.E01ExtractionError),
        ):
            with self.subTest(image.suffix), mock.patch.object(self, "tool", tool):
                shutil.rmtree(self.root / "stage", ignore_errors=True)
                with mock.patch.object(module, chosen, return_value=2048):
                    self.run_tools(image)
                with self.assertRaisesRegex(refusal, "다른 파티션"):
                    self.run_tools(image)
                if image is self.image:
                    self.run_tools(image, partition_start_sector=2048)

    def test_a_named_partition_is_resumed_when_it_is_also_the_default_one(self) -> None:
        self.run_tools(self.image, partition_start_sector=2048)
        self.commands.clear()
        self.run_tools(self.image)
        self.assertEqual(self.workflow(), ["mmls"])

    def test_an_e01_whose_engine_picks_another_partition_is_refused(self) -> None:
        image = self.root / "disk.E01"
        image.write_bytes(b"EVF")
        self.absent = {"ewfmount"}
        self.run_tools(image)
        (self.root / "stage" / "fs" / "Users" / "setup.exe").write_bytes(b"changed copy")
        before = self.tree()
        with mock.patch.object(self, "tool", self.table(4096)), self.assertRaisesRegex(e01.E01ExtractionError, "다른 파티션"):
            self.run_tools(image)
        self.assertEqual(self.tree(), before)

    def test_an_interrupted_built_in_e01_extraction_names_its_partition(self) -> None:
        data, second = self.two_partitions()
        image = self.root / "disk.E01"
        image.write_bytes(data)
        original = e01_native.extract_e01_native

        def cut(*args, **options):
            original(*args, **options)
            raise KeyboardInterrupt

        def run(sector: int | None):
            return e01.extract_e01_to_directory(
                image, self.root / "stage", partition_start_sector=sector, runner=self.tool, tool_resolver=lambda _name: None
            )

        def opened(paths):
            return e01_native.RawMediaHandle(*paths)

        with (
            mock.patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            mock.patch("rapidtriage.core.e01.extraction.open_ewf_segments", opened),
            mock.patch("rapidtriage.core.e01_native.extraction.open_ewf_segments", opened),
        ):
            with mock.patch.object(e01_native, "extract_e01_native", cut), self.assertRaises(KeyboardInterrupt):
                run(second)
            before = self.tree()
            with self.assertRaisesRegex(e01.E01ExtractionError, "다른 파티션"):
                run(None)
            self.assertEqual(self.tree(), before)
            self.assertEqual(self.names(run(second).extract_dir), ["P2_only.txt"])


    def test_a_result_of_a_machine_with_pyewf_is_resumed_without_it(self) -> None:
        self.assertIsNone(native_start_sector(mock.Mock(side_effect=RuntimeError("pyewf is not importable")), None))


def qcow2(backing: str = "", data_file: str = "") -> bytes:
    """Header of docs/interop/qcow2.txt, version 3."""
    name = backing.encode()
    extension = struct.pack(">II", 0x44415441, len(data_file)) + data_file.encode().ljust(-(-len(data_file) // 8) * 8, b"\0") if data_file else b""
    head = struct.pack(">4sIQI", b"QFI\xfb", 3, 512 if name else 0, len(name)).ljust(100, b"\0") + struct.pack(">I", 104)
    return (head + extension + bytes(8)).ljust(512, b"\0") + name


def vmdk(*extents: str, parent: str = "") -> bytes:
    lines = ["# Disk DescriptorFile", "version=1", *(f'parentFileNameHint="{parent}"' for _ in range(bool(parent)))]
    return "\n".join([*lines, *(f'RW 2048 FLAT "{name}" 0' for name in extents), ""]).encode()


class VirtualDiskTests(ImageCase):
    def convert(self, name: str, data: bytes):
        disk = self.root / name
        disk.write_bytes(data)
        self.commands.clear()
        return extract_virtual_disk_to_directory(disk, self.root / "vm", runner=self.tool, tool_resolver=self.resolve)

    def test_a_disk_that_names_a_file_outside_the_evidence_is_not_opened(self) -> None:
        for name, data, named in (
            ("a.qcow2", qcow2("/etc/hosts"), "/etc/hosts"),
            ("a.qcow2", qcow2("../other-case/base.qcow2"), "../other-case/base.qcow2"),
            ("a.qcow2", qcow2("nbd://192.0.2.1:10809/disk"), "nbd://192.0.2.1:10809/disk"),
            ("a.qcow2", qcow2("//192.0.2.1/share/base.qcow2"), "//192.0.2.1/share/base.qcow2"),
            ("a.qcow2", qcow2('json:{"driver":"nbd"}'), "json:"),
            ("a.qcow2", qcow2(data_file="/etc/hosts"), "/etc/hosts"),
            ("a.vmdk", vmdk("/etc/hosts"), "/etc/hosts"),
            ("a.vmdk", vmdk("a-flat.vmdk", parent="/vm/base.vmdk"), "/vm/base.vmdk"),
            ("a.vhd", vmdk("/etc/hosts"), "/etc/hosts"),
        ):
            with self.subTest(named=named, name=name):
                with self.assertRaisesRegex(VirtualDiskExtractionError, "변환하지 않았습니다") as raised:
                    self.convert(name, data)
                self.assertIn(named, str(raised.exception))
                self.assertNotIn("qemu-img", self.workflow())

    def test_a_chain_is_followed_inside_the_evidence_folder(self) -> None:
        (self.root / "base.qcow2").write_bytes(qcow2("/etc/hosts"))
        with self.assertRaisesRegex(VirtualDiskExtractionError, "/etc/hosts"):
            self.convert("snapshot.qcow2", qcow2("base.qcow2"))
        (self.root / "base.qcow2").write_bytes(qcow2())
        result = self.convert("snapshot.qcow2", qcow2("base.qcow2"))
        self.assertTrue([text for text in result.warnings if "base.qcow2" in text])
        self.assertEqual(self.workflow()[:2], ["qemu-img", "qemu-img"])

    def test_a_descriptor_qemu_reads_more_loosely_than_the_format_is_refused(self) -> None:
        """block/vmdk.c: sscanf takes a sign, any white space, a line break, no space before a quote and no closing quote."""
        head = b'# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType="monolithicFlat"\n'
        outside = str(self.root.parent).encode() + b"/hosts"
        lines = {
            "sign": b'RW +100 FLAT "%s" 0\n',
            "vertical tab": b'RW 100\x0bFLAT "%s" 0\n',
            "no space": b'RW 100 VMFSSPARSE"%s"\n',
            "joined size": b'RW 100FLAT "%s" 0\n',
            "line break": b'RW\n100 SPARSE "%s"\n',
            "quote on the next line": b'RW 100 SPARSE\n"%s"\n',
            "open quote": b'RW 100 SPARSE "%s\n',
            "carriage return": b'RW 100 SPARSE "%s\r"\n',
            "hint in a comment": b'#parentFileNameHint="%s"\n',
            "hint with another separator": b'parentFileNameHint:"%s"\n',
            "hint without an end": b'parentFileNameHint="%s\n',
        }

        def sparse(text: bytes, *, capacity: int = 0, at: int = 1, sectors: int = 0) -> bytes:
            header = struct.pack("<4sIIQQQQ", b"KDMV", 1, 3, capacity, 128, at, sectors).ljust(512, b"\0")
            return header + text.ljust(20 * 512, b"\0")

        flat, hint = head + lines["sign"].replace(b"+", b"") % outside, head + b'parentFileNameHint="%s"\n' % outside
        disks = {name: head + line % outside for name, line in lines.items()}
        disks["sparse, descriptor size 0"] = sparse(flat)
        disks["sparse, descriptor offset that overflows"] = sparse(flat, at=(1 << 55) + 1)
        disks["sparse, parent, descriptor size 0"] = sparse(hint, capacity=2048)
        disks["sparse, parent, descriptor elsewhere"] = sparse(hint, capacity=2048, at=900)
        disks["old sparse format, parent"] = b"COWD" + sparse(hint)[4:]
        for name, data in disks.items():
            with self.subTest(name):
                with self.assertRaisesRegex(VirtualDiskExtractionError, "변환하지 않았습니다"):
                    self.convert("a.vmdk", data)
                self.assertNotIn("qemu-img", self.workflow())

    def test_names_behind_a_link_are_read_from_the_folder_of_the_link(self) -> None:
        folder = self.root / "case" / "sub"
        folder.mkdir(parents=True)
        (folder / "base.qcow2").write_bytes(qcow2("../secret.qcow2"))
        (self.root / "case" / "secret.qcow2").write_bytes(qcow2())
        try:
            (self.root / "case" / "link.qcow2").symlink_to(folder / "base.qcow2")
        except OSError:
            self.skipTest("this account cannot create links")
        with self.assertRaisesRegex(VirtualDiskExtractionError, "secret.qcow2"):
            self.convert("case/a.qcow2", qcow2("link.qcow2"))

    def test_disks_of_common_programs_are_opened(self) -> None:
        """Descriptors as VMware, VirtualBox and qemu-img write them; VMware Virtual Disk Format 5.0, "Descriptor"."""
        vmware = (
            '# Disk DescriptorFile\nversion=1\nencoding="UTF-8"\nCID=a1b2c3d4\nparentCID=ffffffff\nisNativeSnapshot="no"\n'
            'createType="{kind}"\n\n# Extent description\n{extents}\n\n# Change Tracking File\nchangeTrackPath="vm-ctk.vmdk"\n\n'
            '# The Disk Data Base \n#DDB\n\nddb.adapterType = "lsilogic"\nddb.geometry.cylinders = "261"\n'
            'ddb.longContentID = "0123456789abcdef0123456789abcdef"\nddb.uuid = "60 00 C2 9c"\nddb.virtualHWVersion = "19"\n'
        )
        virtualbox = (
            '# Disk DescriptorFile\nversion=1\nCID=1f2e3d4c\nparentCID=ffffffff\ncreateType="monolithicSparse"\n\n'
            '# Extent description\nRW 4194304 SPARSE "disk.vmdk"\n\n# The disk Data Base \n#DDB\n\nddb.virtualHWVersion = "4"\n'
            'ddb.adapterType="ide"\nddb.uuid.image="0c0c0c0c-0000-0000-0000-000000000000"\nddb.comment=""\n'
        )
        for name in ("disk.vmdk", "disk-flat.vmdk", "disk-s001.vmdk", "disk-s002.vmdk", "한글 디스크-flat.vmdk", "base.vmdk", "base.qcow2"):
            (self.root / name).write_bytes(b"\xeb\x52\x90NTFS    ")

        def embedded(text: str) -> bytes:
            header = struct.pack("<4sIIQQQQ", b"KDMV", 1, 3, 4194304, 128, 1, 20).ljust(512, b"\0")
            return header + text.encode().ljust(20 * 512, b"\0") + b"\x15\x00\x00\x00RW x\n\xff" * 90

        split = 'RW 4192256 SPARSE "disk-s001.vmdk"\nRW 2048 SPARSE "disk-s002.vmdk"'
        child = vmware.replace("parentCID=ffffffff", 'parentCID=1f2e3d4c\nparentFileNameHint="base.vmdk"')
        table = struct.pack(">II", 0x6803F857, 48) + b"\0\0dirty bit".ljust(48, b"\0") + struct.pack(">II", 0xE2792ACA, 5) + b"qcow2\0\0\0"
        version2 = struct.pack(">4sIQI", b"QFI\xfb", 2, 0, 0).ljust(72, b"\0") + bytes(440)
        version3 = struct.pack(">4sIQI", b"QFI\xfb", 3, 400, 10).ljust(100, b"\0") + struct.pack(">I", 104) + table
        disks = {
            "flat.vmdk": (vmware.format(kind="monolithicFlat", extents='RW 4194304 FLAT "disk-flat.vmdk" 0').encode(), 1),
            "crlf.vmdk": (vmware.format(kind="twoGbMaxExtentSparse", extents=split).replace("\n", "\r\n").encode(), 2),
            "esx.vmdk": (vmware.format(kind="vmfs", extents='RW 4194304 VMFS "disk-flat.vmdk"').encode(), 1),
            "korean.vmdk": (vmware.format(kind="monolithicFlat", extents='RW 63 ZERO\nRW 9 FLAT "한글 디스크-flat.vmdk" 0').encode(), 1),
            "one-file.vmdk": (embedded(vmware.format(kind="monolithicSparse", extents='RW 4194304 SPARSE "one-file.vmdk"')), 0),
            "ova.vmdk": (embedded(vmware.format(kind="streamOptimized", extents='RDONLY 4194304 SPARSE "generated-stream.vmdk"')), 0),
            "snapshot.vmdk": (embedded(child.format(kind="monolithicSparse", extents='RW 4194304 SPARSE "snapshot.vmdk"')), 1),
            "virtualbox.vmdk": (virtualbox.encode(), 1),
            "qemu.vmdk": (embedded(virtualbox.replace("ddb.comment", "ddb.toolsVersion")), 0),
            "old.qcow2": (version2, 0),
            "new.qcow2": (version3.ljust(400, b"\0") + b"base.qcow2", 1),
            "disk.vdi": (b"<<< Oracle VM VirtualBox Disk Image >>>\n".ljust(64, b"\0") + struct.pack("<I", 0xBEDA107F) + bytes(444), 0),
            "dynamic.vhdx": (vhdx(0), 0),
            "fixed.vhd": (vhd(2), 0),
        }
        for name, (data, references) in disks.items():
            with self.subTest(name), tempfile.TemporaryDirectory(dir=self.root) as stage:
                disk = self.root / name
                disk.write_bytes(data)
                result = extract_virtual_disk_to_directory(disk, Path(stage), runner=self.tool, tool_resolver=self.resolve)
                self.assertTrue(result.converted_raw_path.is_file())
                self.assertEqual(len(disk_references(disk).inside), references)

    def test_a_result_of_an_older_version_is_not_said_to_be_of_a_changed_disk(self) -> None:
        disk = self.root / "vm.qcow2"
        self.convert(disk.name, qcow2())
        status = self.root / "vm" / "raw-extract" / "rapidtriage-raw-image-stage-status.json"
        older = json.loads(status.read_text(encoding="utf-8"))
        older["source_signature"]["parts"][0]["path"] = str(self.root / "vm" / "converted" / "vm.raw")
        status.write_text(json.dumps(older), encoding="utf-8")
        warning = extract_virtual_disk_to_directory(disk, self.root / "vm", runner=self.tool, tool_resolver=self.resolve).warnings[0]
        self.assertIn("raw-extract-previous-1", warning)
        self.assertIn("이전 버전의 기록으로는", warning)
        self.assertNotIn("달라", warning)

    def test_another_disk_of_the_same_name_is_refused_before_conversion(self) -> None:
        self.convert("vm.qcow2", qcow2())
        other = self.root / "other" / "vm.qcow2"
        other.parent.mkdir()
        other.write_bytes(qcow2())
        self.commands.clear()
        with self.assertRaisesRegex(VirtualDiskExtractionError, "다른 이미지"):
            extract_virtual_disk_to_directory(other, self.root / "vm", runner=self.tool, tool_resolver=self.resolve)
        self.assertNotIn("qemu-img", self.workflow())

    def test_output_that_is_not_utf8_does_not_stop_the_extraction(self) -> None:
        for module in (virtual_disk, disk_image, e01):
            with self.subTest(module=module.__name__):
                result = module.default_runner(["printf", r"NTFS \260\241"]) if os.name == "posix" else None
                if result is not None:
                    self.assertEqual(result.stdout, "NTFS \ufffd\ufffd")


if __name__ == "__main__":
    unittest.main()
