"""RAW and virtual disks extracted with Sleuth Kit: what tsk_recover leaves out or cuts is recovered or disclosed."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.filesystem import collect_recovered_ads_artifacts
from rapidtriage.core import disk_image, e01, virtual_disk
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.extraction_failures import parse_tsk_recover_stderr
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.run.source import build_run_source_record
from tests.test_rapidtriage_extraction_gaps import fls_row, stream_runner_factory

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

    def extract(self, listing: bytes = ZONE_LISTING):
        return extract_raw_image_to_directory(
            self.image, self.root / "stage", runner=self.tool, tool_resolver=self.resolve,
            stream_runner=stream_runner_factory(listing, self.commands),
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
            result = self.extract(listing)
        rows = {row["name"]: row for row in run_files_scan(result.extract_dir, categories=["executables"])["candidates"]}
        self.assertNotIn("content_status", rows["setup.exe"]["recovery"])

    def test_messages_of_both_tsk_builds(self) -> None:
        """tsk_recover.cpp prints ``Error writing file: <output folder>/<path>``; the win32 build has no colon."""
        detail = "Error extracting file from image (x) (65 - type: 128  id: 4 Status: Allocated)"
        for text in (f"Error writing file: /out/fs//Users/a.log\n{detail}\n", f"Error writing file /out/fs/Users/a.log\n{detail}\n"):
            with self.subTest(text=text):
                (row,) = parse_tsk_recover_stderr(text, extract_root="/out/fs")
                self.assertEqual((row["relative_path"], row["reason"], row["inode"]), ("Users/a.log", "write-failed", 65))


class ToolOutputTests(unittest.TestCase):
    def test_output_that_is_not_utf8_does_not_stop_the_extraction(self) -> None:
        for module in (virtual_disk, disk_image, e01):
            with self.subTest(module=module.__name__):
                result = module.default_runner(["printf", r"NTFS \260\241"]) if os.name == "posix" else None
                if result is not None:
                    self.assertEqual(result.stdout, "NTFS \ufffd\ufffd")


if __name__ == "__main__":
    unittest.main()
