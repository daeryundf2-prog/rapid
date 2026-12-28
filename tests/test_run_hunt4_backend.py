"""Hunt4 backend regressions: timeline bound of image roots, virtual-disk extraction, macOS RSS, API carve coverage."""

from __future__ import annotations

import datetime as dt
import json
import mmap
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.core import carving
from rapidtriage.core.disk_image import DiskImageExtractionResult
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.run.memory import current_memory_rss_bytes
from rapidtriage.core.run.plan import REASON_NO_SPACE
from rapidtriage.core.run.source import build_run_source_record, extraction_left_out
from rapidtriage.core.timeline import run_timeline
from rapidtriage.core.virtual_disk import (
    VirtualDiskExtractionResult,
    extract_virtual_disk_to_directory,
)
from tests import carving_r3_fixtures as fx
from tests.test_vhd_parent_disk import vhd


class ImageRootTimelineBoundTests(unittest.TestCase):
    def test_image_volume_root_is_bounded_by_run_start_not_newest_mtime(self) -> None:
        """A file copied onto the volume keeps an old mtime; its $SI/$FN/USN copy-day times must stay in range."""
        start = dt.datetime(2026, 12, 25, tzinfo=dt.timezone.utc)
        newest_mtime = dt.datetime(2025, 1, 10, tzinfo=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = root / "files.json"
            copied = start - dt.timedelta(days=2)
            files.write_text(json.dumps({
                "command": "files", "summary": {"time_origin": "acquisition-copy"},
                "candidates": [{"path": str(root / "a"), "name": "a", "fs_created_at": copied.isoformat(), "fs_modified_at": newest_mtime.isoformat()}],
            }))
            for kind in ("e01-derived", "disk-image-derived", "archive-image-derived", "mounted-image", "folder"):
                with self.subTest(kind):
                    result = run_timeline(root=root, input_kind=kind, files_inputs=[files], reference_time=start)
                    self.assertIn(copied.isoformat(), [event["timestamp"] for event in result["events"]])


def _raw_result(root: Path, manifest: dict[str, object], sector: int | None = 2048) -> DiskImageExtractionResult:
    return DiskImageExtractionResult(
        source_path=root / "vm.raw",
        stage_dir=root / "raw-extract",
        extract_dir=root / "raw-extract" / "filesystem",
        image_paths=(root / "vm.raw",),
        partition_start_sector=sector,
        recovery_mode="partition-offset",
        recovered_root_manifest=manifest,
    )


class VirtualDiskExtractionTests(unittest.TestCase):
    def test_left_out_files_of_a_virtual_disk_are_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = _raw_result(
                root,
                {"native_extraction_stats": {"disk_space_skips": 3}, "extraction_reading_notes_ko": ["읽기 메모"]},
            )
            result = VirtualDiskExtractionResult(
                source_path=root / "vm.vhdx", stage_dir=root, converted_raw_path=root / "vm.raw", raw_result=raw, conversion_tool="qemu-img"
            )
            self.assertEqual(extraction_left_out(result), REASON_NO_SPACE)
            record = build_run_source_record(
                InputRoot(source_path=str(root / "vm.vhdx"), root_path=raw.extract_dir, kind="disk-image-derived"), image_result=result
            )
        self.assertEqual(record["extraction_left_out"], 3)
        self.assertEqual(record["extraction_reading_notes"], ["읽기 메모"])

    def test_requested_partition_and_progress_reach_the_raw_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            disk = Path(tmp) / "vm.vhd"
            disk.write_bytes(vhd(2))
            seen: dict[str, object] = {}

            def runner(command):
                if command[:2] == ["qemu-img", "convert"]:
                    Path(command[-1]).write_bytes(bytes(1024))
                return subprocess.CompletedProcess(command, 0, "{}", "")

            def fake_raw(image_path: Path, stage_dir: Path, **kwargs: object) -> DiskImageExtractionResult:
                seen.update(kwargs)
                return _raw_result(Path(tmp), {}, kwargs.get("partition_start_sector"))  # type: ignore[arg-type]

            def progress(*_args: object, **_kwargs: object) -> None:
                return None

            with unittest.mock.patch("rapidtriage.core.virtual_disk.extract_raw_image_to_directory", side_effect=fake_raw):
                result = extract_virtual_disk_to_directory(
                    disk,
                    Path(tmp) / "stage",
                    runner=runner,
                    tool_resolver=lambda name: f"/usr/bin/{name}",
                    partition_start_sector=206848,
                    on_progress=progress,
                )
        self.assertEqual(seen["partition_start_sector"], 206848)
        self.assertIs(seen["on_progress"], progress)
        self.assertEqual(result.raw_result.partition_start_sector, 206848)


@unittest.skipUnless(sys.platform == "darwin", "macOS reads the resident size through task_info")
class DarwinCurrentRssTests(unittest.TestCase):
    def test_rss_falls_after_memory_is_released(self) -> None:
        """ru_maxrss is the lifetime peak; the cap check needs the size held now."""
        size = 256 * 1024 * 1024
        before = current_memory_rss_bytes()
        block = mmap.mmap(-1, size)
        for offset in range(0, size, mmap.PAGESIZE):
            block[offset] = 1
        held = current_memory_rss_bytes()
        block.close()
        after = current_memory_rss_bytes()
        self.assertGreater(before, 0)
        self.assertGreater(held, before + size // 2)
        self.assertLess(after, held - size // 2)


class _FakeCarveContext:
    def __init__(self, directory: Path, options: object) -> None:
        self.directory = directory
        self.options = options
        self.summary: dict[str, object] = {}
        self._done = 0

    def set_total(self, total: int, **_kwargs: object) -> None:
        return None

    def check_cancel(self) -> None:
        return None

    def advance(self, *_args: object, **_kwargs: object) -> None:
        self._done += 1

    def progress_done(self) -> int:
        return self._done

    def set_message(self, _message: str) -> None:
        return None


class ApiCarveRejectionCapTests(unittest.TestCase):
    def test_a_kind_no_longer_checked_makes_coverage_partial(self) -> None:
        from rapidtriage.api.app.analysis_kinds.carve import (
            CarveOptions,
            _carve_sources,
        )
        from rapidtriage.core.link_safe_walk import WalkStats

        bad_pe = bytearray(fx.pe())
        bad_pe[0x84:0x86] = b"\x34\x12"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "pagefile.sys"
            source.write_bytes(fx.slack(*([bytes(bad_pe)] * 10)))
            spool = root / "spool.jsonl"
            spool.write_text(json.dumps(str(source)) + "\n", encoding="utf-8")
            options = CarveOptions(kinds=["pe"])
            ctx = _FakeCarveContext(root / "job", options)
            ctx.directory.mkdir()
            with unittest.mock.patch.object(carving.scan, "MAX_UNCOUNTED_REJECTIONS_PER_KIND", 3):
                _carve_sources(ctx, options, root, carving._select_signatures(["pe"]), spool, 1, WalkStats())  # type: ignore[arg-type]
        self.assertEqual(ctx.summary["rejection_capped_kinds"], {"pe": 1})
        self.assertEqual(ctx.summary["search_coverage"], "partial")


if __name__ == "__main__":
    unittest.main()
