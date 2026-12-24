"""Files the built-in image readers wrote are moved aside before Sleuth Kit extracts into the same folder."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import disk_image
from rapidtriage.core.disk_image import (
    DiskImageExtractionError,
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01 import E01ExtractionError, extract_e01_to_directory
from rapidtriage.core.e01.stage_folder import (
    OtherPartitionError,
    earlier_output,
    set_aside_earlier_output,
)
from rapidtriage.core.extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from tests.fat_volume_gen import FatBuilder, mbr
from tests.test_rapidtriage_stage3_integrity import _fake_e01_runner

FAT_LOG = Path("_system") / "fat_entries.jsonl"
CATALOG = "catalog.jsonl"
LAZY_PLAN = "rapidtriage-lazy-tree.sqlite"


def _idle_runner(command):
    return subprocess.CompletedProcess(command, 0, f"{command[0]} 1.0\n", "")


def _native_result() -> dict:
    partition = {
        "partition_number": 0,
        "start_sector": 2048,
        "sector_count": 4096,
        "size_bytes": 4096 * 512,
        "byte_offset": 2048 * 512,
        "sector_size_bytes": 512,
        "description": "Basic data partition",
        "filesystem_guess": "ntfs",
        "supported_filesystem_hint": True,
    }
    return {
        "media_size_bytes": 8192 * 512,
        "sector_size_bytes": 512,
        "partition_table": [partition],
        "selected_partition": partition,
        "selected_start_sector": 2048,
        "stats": {"files": 1, "bytes": 11, "errors": 0, "truncated": 0, "deleted_files": 0},
        "volume_name": "EVIDENCE",
        "serial": None,
    }


def _write_native_output(extract_dir: Path) -> None:
    (extract_dir / "_deleted_mft").mkdir(parents=True, exist_ok=True)
    (extract_dir / "_deleted_mft" / "evidence.txt").write_text("deleted copy", encoding="utf-8")
    (extract_dir / "~mft5").write_text("unnamed record", encoding="utf-8")
    log = extract_dir.parent / FAT_LOG
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text('{"output_path": "lost.txt", "status": "deleted-location-lost"}\n', encoding="utf-8")


def _write_plain_partial(extract_dir: Path) -> None:
    """Files of a built-in run with none of the names only the built-in readers write."""
    extract_dir.mkdir(parents=True, exist_ok=True)
    (extract_dir / "partial.txt").write_text("built-in copy", encoding="utf-8")


def _raw_image(base: Path) -> Path:
    volume = FatBuilder(16, 9000)
    volume.add(volume.root, "P1_only.txt", b"x" * 2000)
    image = base / "disk.001"
    image.write_bytes(mbr([(6, volume.image())]))
    return image


def _raw_tools(start_sector: int):
    def tools(command):
        command = [str(part) for part in command]
        if command[1:] == ["--version"]:
            return subprocess.CompletedProcess(command, 0, f"{command[0]} 1.0\n", "")
        if command[0] == "mmls":
            return subprocess.CompletedProcess(command, 0, f"001: {start_sector:010d} 0000020000 FAT16\n", "")
        if command[0] == "tsk_recover":
            Path(command[-1]).mkdir(parents=True, exist_ok=True)
            (Path(command[-1]) / "evidence.txt").write_text("sleuth kit copy", encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    return tools


def _all_tools(name: str) -> str:
    return f"/usr/bin/{name}"


class NativeOutputSetAsideTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.stage = self.base / "stage"
        self.aside = self.stage / "native-partial-1"
        environment = patch.dict(os.environ, {"RAPIDTRIAGE_E01_ENGINE": "auto"})
        environment.start()
        self.addCleanup(environment.stop)

    def assert_set_aside(self, result, folder: str) -> None:
        names = {path.name for path in result.extract_dir.iterdir()}
        self.assertIn("evidence.txt", names)
        self.assertFalse(names & {"_deleted_mft", "~mft5"})
        self.assertEqual((self.aside / folder / "~mft5").read_text(encoding="utf-8"), "unnamed record")
        self.assertTrue((self.aside / folder / "_deleted_mft" / "evidence.txt").is_file())
        self.assertTrue((self.aside / FAT_LOG).is_file())
        self.assertFalse((self.stage / FAT_LOG).exists())
        self.assertTrue(any(str(self.aside) in warning for warning in result.warnings))

    def assert_plain_partial_set_aside(self, result, folder: str) -> None:
        self.assertFalse((result.extract_dir / "partial.txt").exists())
        self.assertTrue((result.extract_dir / "evidence.txt").is_file())
        self.assertEqual((self.aside / folder / "partial.txt").read_text(encoding="utf-8"), "built-in copy")

    def test_a_failed_built_in_extraction_is_moved_aside_with_its_entry_log(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")

        def cut(_source, _segments, extract_dir, **_options):
            _write_native_output(extract_dir)
            raise RuntimeError("synthetic deleted-record sweep failure")

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=cut),
        ):
            result = extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        self.assert_set_aside(result, "fs")

    def test_an_earlier_built_in_e01_extraction_is_moved_aside_for_the_external_engine(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")

        def native(_source, _segments, extract_dir, **_options):
            _write_native_output(extract_dir)
            return _native_result()

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=native),
        ):
            extract_e01_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
        result = extract_e01_to_directory(
            image, self.stage, engine="external", runner=_fake_e01_runner([]), tool_resolver=_all_tools
        )
        self.assert_set_aside(result, "fs")

    def test_a_built_in_e01_attempt_blocked_by_missing_tools_is_moved_aside_later(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")

        def cut(_source, _segments, extract_dir, **_options):
            _write_plain_partial(extract_dir)
            raise RuntimeError("synthetic walk failure")

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=cut),
            self.assertRaises(E01ExtractionError),
        ):
            extract_e01_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
        with patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None):
            result = extract_e01_to_directory(
                image, self.stage, engine="external", runner=_fake_e01_runner([]), tool_resolver=_all_tools
            )
        self.assert_plain_partial_set_aside(result, "fs")

    def test_the_mark_survives_an_external_attempt_that_failed_before_the_move(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")

        def native(_source, _segments, extract_dir, **_options):
            _write_plain_partial(extract_dir)
            return _native_result()

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=native),
        ):
            extract_e01_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)

        def broken_mount(command):
            if command[0] == "ewfmount":
                return subprocess.CompletedProcess(command, 1, "", "synthetic mount failure")
            return _fake_e01_runner([])(command)

        with self.assertRaisesRegex(E01ExtractionError, "ewfmount failed"):
            extract_e01_to_directory(image, self.stage, engine="external", runner=broken_mount, tool_resolver=_all_tools)
        checkpoint = json.loads((self.stage / "rapidtriage-e01-stage-status.json").read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["earlier_output_pending"], "built-in")
        self.assertTrue((self.stage / "fs" / "partial.txt").is_file())
        result = extract_e01_to_directory(
            image, self.stage, engine="external", runner=_fake_e01_runner([]), tool_resolver=_all_tools
        )
        self.assert_plain_partial_set_aside(result, "fs")
        checkpoint = json.loads((self.stage / "rapidtriage-e01-stage-status.json").read_text(encoding="utf-8"))
        self.assertNotIn("earlier_output_pending", checkpoint)

    def test_an_earlier_built_in_raw_extraction_is_moved_aside_once_sleuth_kit_is_installed(self) -> None:
        image = _raw_image(self.base)
        first = extract_raw_image_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
        _write_native_output(first.extract_dir)
        result = extract_raw_image_to_directory(
            image, self.stage, runner=_raw_tools(first.partition_start_sector), tool_resolver=_all_tools
        )
        self.assert_set_aside(result, "filesystem")
        self.assertEqual([path.name for path in result.extract_dir.rglob("*_only.txt")], [])
        self.assertTrue((self.aside / "filesystem" / "P1_only.txt").is_file())

    def test_a_failed_built_in_raw_attempt_is_moved_aside_once_sleuth_kit_is_installed(self) -> None:
        image = _raw_image(self.base)

        def cut(_source, _parts, _stage, extract_dir, **_options):
            _write_plain_partial(extract_dir)
            raise DiskImageExtractionError("synthetic built-in reader failure")

        with (
            patch.object(disk_image.extraction, "recover_raw_image", side_effect=cut),
            self.assertRaises(DiskImageExtractionError),
        ):
            extract_raw_image_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
        started = json.loads((self.stage / RAW_IMAGE_STAGE_STATUS_NAME).read_text(encoding="utf-8"))
        result = extract_raw_image_to_directory(
            image, self.stage, runner=_raw_tools(int(started["partition_start_sector"])), tool_resolver=_all_tools
        )
        self.assert_plain_partial_set_aside(result, "filesystem")
        finished = json.loads((self.stage / RAW_IMAGE_STAGE_STATUS_NAME).read_text(encoding="utf-8"))
        self.assertNotIn("earlier_output_pending", finished)

    def test_files_whose_tool_no_record_names_are_moved_aside_and_called_unknown(self) -> None:
        image = _raw_image(self.base)
        tools = _raw_tools(64)
        first = extract_raw_image_to_directory(image, self.stage, runner=tools, tool_resolver=_all_tools)
        status = self.stage / RAW_IMAGE_STAGE_STATUS_NAME
        record = json.loads(status.read_text(encoding="utf-8"))
        # WHY: what an earlier version wrote before the evidence was extracted: image and partition, but no tool.
        kept = {key: record[key] for key in ("profile_version", "source_signature", "requested_start_sector", "partition_start_sector")}
        status.write_text(json.dumps({**kept, "completed": False}), encoding="utf-8")
        (first.extract_dir / "partial.txt").write_text("copy of an unknown tool", encoding="utf-8")
        result = extract_raw_image_to_directory(image, self.stage, runner=tools, tool_resolver=_all_tools)
        aside = self.stage / "earlier-partial-1"
        self.assertTrue((aside / "filesystem" / "partial.txt").is_file())
        self.assertFalse((result.extract_dir / "partial.txt").exists())
        self.assertTrue(any(str(aside) in warning and "기록으로 알 수 없는" in warning for warning in result.warnings))

    def test_a_move_that_stopped_part_way_is_finished_by_the_next_run(self) -> None:
        extract_dir = self.stage / "fs"
        _write_native_output(extract_dir)
        for name in (CATALOG, LAZY_PLAN):
            (self.stage / name).write_text("built-in record", encoding="utf-8")
        original = Path.rename

        def stop_at_catalog(path, target):
            if Path(path).name == CATALOG:
                raise PermissionError("synthetic: catalog in use")
            return original(path, target)

        with patch.object(Path, "rename", stop_at_catalog), self.assertRaisesRegex(E01ExtractionError, "다른 출력 폴더"):
            set_aside_earlier_output(self.stage, extract_dir, "built-in")
        self.assertTrue((self.aside / "fs" / "~mft5").is_file())
        self.assertTrue((self.stage / CATALOG).is_file())
        extract_dir.mkdir(exist_ok=True)
        self.assertEqual(earlier_output(self.stage, extract_dir, {}), "built-in")

        warnings = set_aside_earlier_output(self.stage, extract_dir, "built-in")
        self.assertTrue(any(str(self.aside) in warning for warning in warnings))
        self.assertTrue((self.aside / CATALOG).is_file())
        self.assertFalse((self.stage / CATALOG).exists())
        self.assertFalse((self.stage / "native-partial-2").exists())
        self.assertEqual([path.name for path in self.aside.iterdir() if path.name.startswith(".")], [])
        self.assertEqual(earlier_output(self.stage, extract_dir, {}), "")

    def test_a_sleuth_kit_result_is_never_taken_for_built_in_output(self) -> None:
        extract_dir = self.stage / "fs"
        # WHY: Sleuth Kit runs also write deleted evidence files of one path to this folder.
        (extract_dir / "_deleted_mft").mkdir(parents=True)
        (extract_dir / "_deleted_mft" / "64-report.docx").write_bytes(b"docx")
        (self.stage / "_system").mkdir()
        (self.stage / "_system" / "deleted_files.jsonl").write_text("{}\n", encoding="utf-8")
        for record, tool in (
            ({"tool_inputs": {"recovery_tool": "tsk_recover"}}, ""), ({"tool_inputs": {"partition_tool": "native-mbr-gpt"}}, "built-in"), ({}, "unknown"),
        ):
            self.assertEqual(earlier_output(self.stage, extract_dir, record), tool)

        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        with patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=False):
            first = extract_e01_to_directory(image, self.base / "tsk", runner=_fake_e01_runner([]), tool_resolver=_all_tools)
            (first.extract_dir / "evidence.txt").write_text("tampered copy!", encoding="utf-8")
            second = extract_e01_to_directory(image, self.base / "tsk", runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        self.assertFalse(list((self.base / "tsk").glob("native-partial-*")))
        self.assertFalse(any("native-partial" in warning for warning in second.warnings))

    def unresumable_sleuth_kit_result(self, image: Path):
        """A Sleuth Kit extraction of ``image`` in the stage whose tree changed since, so it is extracted again."""
        with patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=False):
            first = extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        (first.extract_dir / "evidence.txt").write_text("tampered copy!", encoding="utf-8")
        return first

    def test_a_built_in_attempt_that_wrote_nothing_leaves_a_sleuth_kit_result_in_place(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        self.unresumable_sleuth_kit_result(image)
        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=ValueError("unsupported filesystem: ext4")),
        ):
            result = extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        self.assertFalse(list(self.stage.glob("native-partial-*")))
        self.assertFalse(any("native-partial" in warning for warning in result.warnings))
        self.assertEqual((result.extract_dir / "evidence.txt").read_text(encoding="utf-8"), "recovered once")

    def test_a_failed_built_in_attempt_that_wrote_into_a_folder_of_the_earlier_result_is_noticed(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        first = self.unresumable_sleuth_kit_result(image)
        folder = first.extract_dir / "Users" / "a"
        folder.mkdir(parents=True)
        (folder / "kept.txt").write_text("sleuth kit copy", encoding="utf-8")

        def cut(_source, _segments, extract_dir, **_options):
            (extract_dir / "Users" / "a" / "built-in-only.txt").write_text("built-in copy", encoding="utf-8")
            raise RuntimeError("synthetic walk failure")

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=cut),
        ):
            result = extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        self.assertEqual(list(result.extract_dir.rglob("built-in-only.txt")), [])
        self.assertTrue(any("기록으로 알 수 없는" in warning for warning in result.warnings))

    def test_a_run_without_tools_leaves_the_record_of_the_sleuth_kit_result(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        self.unresumable_sleuth_kit_result(image)
        with patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=False):
            with self.assertRaises(E01ExtractionError):
                extract_e01_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
            result = extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
        self.assertEqual(list(self.stage.glob("*-partial-*")), [])
        self.assertFalse(any("옮기고" in warning for warning in result.warnings))

    def test_a_process_that_ends_after_a_failed_built_in_attempt_leaves_the_right_record(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        self.unresumable_sleuth_kit_result(image)
        checkpoint_path = self.stage / "rapidtriage-e01-stage-status.json"

        def wrote(_source, _segments, extract_dir, **_options):
            _write_plain_partial(extract_dir)
            raise RuntimeError("synthetic walk failure")

        for label, native, pending, recovery_tool in (
            ("wrote nothing", ValueError("unsupported filesystem: ext4"), False, "tsk_recover"),
            ("wrote a copy", wrote, True, None),
        ):
            with (
                self.subTest(label),
                patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
                patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
                patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=native),
                patch("rapidtriage.core.e01.extraction.extract_e01_external", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                extract_e01_to_directory(image, self.stage, runner=_fake_e01_runner([]), tool_resolver=_all_tools)
            record = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            self.assertEqual(bool(record.get("earlier_output_pending")), pending)
            if recovery_tool:
                self.assertEqual(record["tool_inputs"]["recovery_tool"], recovery_tool)

    def test_a_built_in_raw_attempt_that_wrote_nothing_keeps_the_sleuth_kit_record(self) -> None:
        image = _raw_image(self.base)
        tools = _raw_tools(64)
        first = extract_raw_image_to_directory(image, self.stage, runner=tools, tool_resolver=_all_tools)
        (first.extract_dir / "evidence.txt").write_text("tampered copy!", encoding="utf-8")
        with (
            patch.object(disk_image.extraction, "recover_raw_image", side_effect=DiskImageExtractionError("unsupported")),
            self.assertRaises(DiskImageExtractionError),
        ):
            extract_raw_image_to_directory(image, self.stage, runner=_idle_runner, tool_resolver=lambda _name: None)
        record = json.loads((self.stage / RAW_IMAGE_STAGE_STATUS_NAME).read_text(encoding="utf-8"))
        self.assertEqual(record["tool_inputs"]["recovery_tool"], "tsk_recover")
        self.assertNotIn("earlier_output_pending", record)
        result = extract_raw_image_to_directory(image, self.stage, runner=tools, tool_resolver=_all_tools)
        self.assertFalse(list(self.stage.glob("native-partial-*")))
        self.assertEqual((result.extract_dir / "evidence.txt").read_text(encoding="utf-8"), "sleuth kit copy")

    def test_a_refused_partition_keeps_the_mark_of_built_in_output(self) -> None:
        image = self.base / "case.E01"
        image.write_bytes(b"EVF")
        self.unresumable_sleuth_kit_result(image)

        def cut(_source, _segments, extract_dir, **_options):
            _write_plain_partial(extract_dir)
            raise RuntimeError("synthetic walk failure")

        def other_partition(command):
            if command[0] == "mmls":
                return subprocess.CompletedProcess(command, 0, "001: 0000004096 0000020000 NTFS\n", "")
            return _fake_e01_runner([])(command)

        with (
            patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            patch("rapidtriage.core.e01.extraction._native_start_sector", return_value=None),
            patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=cut),
            self.assertRaises(OtherPartitionError),
        ):
            extract_e01_to_directory(image, self.stage, runner=other_partition, tool_resolver=_all_tools)
        checkpoint = json.loads((self.stage / "rapidtriage-e01-stage-status.json").read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["earlier_output_pending"], "unknown")
        self.assertEqual(checkpoint["tool_inputs"]["recovery_tool"], "tsk_recover")
        self.assertTrue((self.stage / "fs" / "partial.txt").is_file())

    def test_built_in_stream_records_are_found_and_moved_but_sleuth_kit_ones_are_not_taken_for_them(self) -> None:
        extract_dir = self.stage / "fs"
        extract_dir.mkdir(parents=True)
        (extract_dir / "report.docx").write_bytes(b"docx")
        (self.stage / "ads").mkdir()
        (self.stage / "ads" / "64-128-5.bin").write_bytes(b"[ZoneTransfer]")
        ads_map = self.stage / "ads-map.json"
        ads_map.write_text(json.dumps({"profile_version": "x", "source_id": "ads-stream", "streams": []}), encoding="utf-8")
        sleuth_kit = {"tool_inputs": {"recovery_tool": "tsk_recover"}}
        self.assertEqual(earlier_output(self.stage, extract_dir, sleuth_kit), "")

        # WHY: the record names Sleuth Kit, and evidence records only the built-in readers write lie beside it.
        ads_map.write_text(json.dumps({"profile_version": "x", "source_id": "native-ads-stream", "streams": []}), encoding="utf-8")
        self.assertEqual(earlier_output(self.stage, extract_dir, sleuth_kit), "unknown")
        ads_map.unlink()
        (self.stage / CATALOG).write_text("built-in record", encoding="utf-8")
        self.assertEqual(earlier_output(self.stage, extract_dir, sleuth_kit), "unknown")
        (self.stage / CATALOG).unlink()
        (self.stage / "_system").mkdir()
        (self.stage / "_system" / "MFT.bin").write_bytes(b"FILE0")
        self.assertEqual(earlier_output(self.stage, extract_dir, sleuth_kit), "unknown")
        (self.stage / CATALOG).write_text("built-in record", encoding="utf-8")
        ads_map.write_text(json.dumps({"source_id": "native-ads-stream"}), encoding="utf-8")

        set_aside_earlier_output(self.stage, extract_dir, "built-in")
        for name in ("ads-map.json", "ads", CATALOG):
            with self.subTest(name):
                self.assertTrue((self.aside / name).exists())
                self.assertFalse((self.stage / name).exists())
        self.assertTrue((self.aside / "ads" / "64-128-5.bin").is_file())


if __name__ == "__main__":
    unittest.main()
