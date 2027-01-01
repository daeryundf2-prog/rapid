"""The results of an on-demand run after it: looked at, checked and sent to another PC like those with copied files."""

from __future__ import annotations

import errno
import os
import random
import shutil
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.av_ahnlab import collect_ahnlab_v3
from rapidtriage.core import e01_extract_engine, e01_lazy, on_demand_open
from rapidtriage.core.case_package import (
    PackageError,
    plan_export,
    send,
    write_package,
)
from rapidtriage.core.case_package.send import RunToSend
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.extract import run_extract
from rapidtriage.core.jobs.execution import execute_run_request
from rapidtriage.core.jobs.records import RunRequest
from rapidtriage.core.placeholder_files import READ_WRITE, SHARE_NONE, Handle
from tests.ewf_writer import write_e01
from tests.ntfs_volume_gen import VolumeBuilder, build_disk_image
from tests.test_e01_lazy import WINDOWS, _listing, _serving_missing
from tests.test_r6_s2_ahnlab import PROVIDER

LOG = "ProgramData/AhnLab/v3_event.log"
CASE = {"case": {"case_number": "1"}, "evidence": []}


class CutOffTreeTests(unittest.TestCase):
    """Content that a cut-off server left is not handed out before a new server emptied it."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name).resolve() / "fs"
        self.tree.mkdir()
        self.file = self.tree / "a.txt"
        self.file.write_bytes(bytes(8))
        self.marker = self.tree.parent / "filled"
        self.marker.touch()
        self.done: list[str] = []
        self.addCleanup(on_demand_open.detach, self.tree)
        opened = mock.Mock(side_effect=lambda _path: self.done.append("opened") or mock.Mock(is_placeholder=lambda: False))
        patched = mock.patch.object(on_demand_open, "open_shared", opened)
        patched.start()
        self.addCleanup(patched.stop)

    def test_the_server_starts_before_the_file_is_opened(self) -> None:
        def start() -> None:
            self.done.append("emptied")
            on_demand_open.attach(self.tree, "pipe", "00")

        on_demand_open.attach_when_needed(self.tree, start, cut_off=self.marker)
        self.file.read_bytes()
        self.assertEqual(self.done, ["emptied", "opened"])

    def test_nothing_is_opened_when_no_server_starts(self) -> None:
        refused = mock.Mock(side_effect=OSError(errno.EIO, "다른 Rapid이 읽고 있습니다"))
        on_demand_open.attach_when_needed(self.tree, refused, cut_off=self.marker)
        with self.assertRaisesRegex(OSError, "다른 Rapid"):
            self.file.read_bytes()
        self.assertEqual(self.done, [])

    def test_a_tree_that_was_left_empty_needs_no_server_for_a_file_with_content(self) -> None:
        self.marker.unlink()
        on_demand_open.attach_when_needed(self.tree, mock.Mock(side_effect=AssertionError("started")), cut_off=self.marker)
        self.file.read_bytes()
        self.assertEqual(self.done, ["opened"])


class UnreadableFileTests(unittest.TestCase):
    def test_an_extraction_goes_on_past_a_file_that_does_not_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            good, bad = root / "good.txt", root / "bad.txt"
            for path in (good, bad):
                path.write_bytes(b"text")
            real = Path.open

            def refuse(path: Path, *arguments: object, **options: object) -> object:
                if path == bad:
                    raise OSError(errno.EIO, "이미지가 처리할 때의 위치에 없습니다", str(path))
                return real(path, *arguments, **options)  # type: ignore[call-overload]

            with mock.patch.object(Path, "open", refuse):
                manifest = run_extract(root, root / "out", payload={"command": "files", "candidates": [{"path": str(path)} for path in (bad, good)]})
        self.assertEqual([Path(entry["original_path"]).name for entry in manifest["entries"]], ["good.txt"])
        self.assertEqual([(entry["reason"], entry["detail"]) for entry in manifest["skipped"]], [("unreadable", "이미지가 처리할 때의 위치에 없습니다")])


class PackedFilesTests(unittest.TestCase):
    def test_large_files_are_opened_one_after_the_other(self) -> None:
        """A file that is read on demand takes its size on the drive while it is open."""
        with tempfile.TemporaryDirectory() as tmp:
            members = []
            for number in range(6):
                path = Path(tmp) / str(number)
                path.write_bytes(bytes([number]) * 100)
                members.append(send.Member(str(number), path, 100, 0))
            opened: list[str] = []
            real = send._open
            with mock.patch.object(send, "_BYTES_AHEAD", 250), mock.patch.object(send, "_open", lambda path: opened.append(path.name) or real(path)):
                for done, (member, pieces) in enumerate(send._read_ahead(members), start=1):
                    self.assertEqual(b"".join(pieces), member.source.read_bytes())
                    self.assertLessEqual(len(opened), done + 2)
            self.assertEqual(sorted(opened), [member.name for member in members])


@WINDOWS
class FinishedRunTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory

    @classmethod
    def setUpClass(cls) -> None:
        if missing := _serving_missing():
            raise unittest.SkipTest(missing)
        cls.temp = tempfile.TemporaryDirectory()
        cls.base = Path(cls.temp.name).resolve()
        raw = cls.base / "disk.raw"
        builder = VolumeBuilder(3)
        vendor = builder.add_dir(builder.add_dir(5, "ProgramData"), "AhnLab")
        cls.log = "".join(f"2023-11-14 22:13:{n:02} 탐지 - 진단명: Trojan/Win32.Test, 경로: C:\\Temp\\{n}.exe\r\n" for n in range(50)).encode()
        builder.add_file(vendor, "v3_event.log", cls.log)
        builder.add_file(5, "empty.txt", b"")
        builder.add_file(5, "large.bin", random.Random(3).randbytes(3 << 20))
        build_disk_image(raw, bulk_files=40, bulk_dirs=2, seed=3, builder=builder)
        cls.image = cls.base / "disk.E01"
        write_e01(cls.image, raw.read_bytes())
        raw.unlink()
        cls.runs = {}
        with mock.patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}):
            for on_demand in (False, True):
                output = cls.base / ("lazy" if on_demand else "full")
                execute_run_request(RunRequest(root=str(cls.image), mode="fraud", output_dir=str(output), case_db=False, read_image_on_demand=on_demand))
                cls.runs[on_demand] = output
        cls.run_folder = cls.runs[True]
        cls.tree = cls.run_folder / "_e01" / "fs"

    @classmethod
    def tearDownClass(cls) -> None:
        e01_lazy.stop_lazy_tree(cls.tree)
        cls.temp.cleanup()

    def setUp(self) -> None:
        e01_lazy.stop_lazy_tree(self.tree)
        e01_lazy.serve_when_needed(self.tree)

    def _power_cut(self) -> None:
        """A file is filled, its server ends at once and its content never reaches the disk."""
        self.assertEqual((self.tree / LOG).read_bytes(), self.log)
        server = e01_lazy._SERVERS.pop(os.fspath(self.tree))
        server.process.kill()
        server.process.wait()
        on_demand_open.detach(self.tree)
        with open(self.tree / LOG, "r+b") as handle:
            handle.write(bytes(len(self.log)))
        self.assertTrue((self.tree.parent / e01_lazy.FILLED_FILE_NAME).exists())

    def _missing_image(self) -> None:
        away = self.image.with_suffix(".away")
        self.image.rename(away)
        self.addCleanup(away.rename, self.image)

    def test_the_tree_is_on_demand_and_holds_the_files_of_the_copies(self) -> None:
        self.assertTrue(e01_lazy.plan_path_for(self.tree).is_file())
        self.assertFalse(e01_lazy.plans_below(self.runs[False]))
        self.assertEqual(_listing(self.tree).keys(), _listing(self.runs[False] / "_e01" / "fs").keys())

    def test_logs_directly_below_the_vendor_folder_are_read(self) -> None:
        found = [[(row.artifact_type, row.details.get("object_path")) for row in collect_ahnlab_v3(output / "_e01" / "fs", PROVIDER)] for output in self.runs.values()]
        self.assertGreater(len(found[0]), 50)
        self.assertEqual(found[0], found[1])

    def test_zeros_that_a_power_cut_left_are_not_shown(self) -> None:
        self._power_cut()
        e01_lazy.serve_when_needed(self.tree)
        started = time.monotonic()
        self.assertEqual((self.tree / LOG).read_bytes(), self.log)
        self.assertEqual((self.tree / "large.bin").read_bytes(), random.Random(3).randbytes(3 << 20))
        self.assertLess(time.monotonic() - started, 60)

    def test_zeros_that_a_power_cut_left_are_not_shown_without_the_image(self) -> None:
        self._power_cut()
        self._missing_image()
        e01_lazy.serve_when_needed(self.tree)
        with self.assertRaisesRegex(OSError, "이미지가 처리할 때의 위치에 없습니다"):
            (self.tree / LOG).read_bytes()
        self.assertIn("이미지가 처리할 때의 위치에 없습니다", e01_lazy.on_demand_problem(self.tree / LOG))

    def test_a_tree_that_another_rapid_reads_says_so(self) -> None:
        with Handle(self.tree.parent / e01_lazy.FILLED_FILE_NAME, READ_WRITE, SHARE_NONE, create=True):
            self.assertIn("다른 Rapid", e01_lazy.on_demand_problem(self.tree / LOG))
        (self.tree.parent / e01_lazy.FILLED_FILE_NAME).unlink()

    def test_a_result_that_was_looked_at_is_verified_like_one_with_copies(self) -> None:
        unread = self.tree.parent / e01_lazy.UNREAD_FILE_NAME
        before = unread.read_bytes() if unread.exists() else None
        (self.tree / LOG).read_bytes()
        e01_lazy.stop_lazy_tree(self.tree)
        self._missing_image()
        e01_lazy.serve_when_needed(self.tree)
        with self.assertRaises(OSError):
            (self.tree / LOG).read_bytes()
        self.assertEqual(unread.read_bytes() if unread.exists() else None, before)
        verdicts = [verify_deliverable(output) for output in self.runs.values()]
        self.assertEqual(verdicts[0]["verdict"], "passed", verdicts[0])
        self.assertEqual(verdicts[1]["verdict"], "passed", [item for item in verdicts[1]["items"] if item["status"] != "pass"])

    def _packed(self, output: Path, *, extracted: bool = True) -> tuple[dict[str, bytes], list[dict[str, str]]]:
        plan = plan_export(CASE, [RunToSend("r", output, "E-1")], [], extracted=extracted)
        target = self.base / "case.rapidcase"
        self.addCleanup(target.unlink, missing_ok=True)
        write_package(plan, target, actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())
        with zipfile.ZipFile(target) as archive:
            files = {name: archive.read(name) for name in archive.namelist() if name.startswith("runs/1/_e01/")}
        target.unlink()
        return files, plan.left_out

    def test_a_case_file_has_the_content_of_every_file(self) -> None:
        held = {on_demand: self._packed(output) for on_demand, output in self.runs.items()}
        files = {on_demand: {name: data for name, data in packed.items() if name.startswith("runs/1/_e01/fs/")} for on_demand, (packed, _left) in held.items()}
        self.assertGreater(len(files[True]), 40)
        self.assertEqual(files[True].keys(), files[False].keys())
        self.assertEqual([name for name, data in files[True].items() if files[False][name] != data], [])
        own = {name.rpartition("/")[2] for name in held[True][0]}
        self.assertFalse(own & {e01_lazy.PLAN_FILE_NAME, e01_lazy.STATS_FILE_NAME, e01_lazy.SERVER_LOG_NAME, e01_lazy.FILLED_FILE_NAME})
        self.assertFalse([item for item in held[True][1] if "링크" in item["reason"]])

    def test_a_case_file_is_not_made_without_the_image_unless_the_files_are_left_out(self) -> None:
        self._missing_image()
        with self.assertRaisesRegex(PackageError, "이미지가 처리할 때의 위치에 없습니다"):
            self._packed(self.run_folder)
        files, _left = self._packed(self.run_folder, extracted=False)
        self.assertFalse([name for name in files if name.startswith("runs/1/_e01/fs/")])

    def test_the_folder_opens_as_copies_on_the_other_pc(self) -> None:
        files, _left = self._packed(self.run_folder)
        other = self.base / "other"
        self.addCleanup(shutil.rmtree, other, ignore_errors=True)
        for name in (f"runs/1/_e01/fs/{LOG}", "runs/1/_e01/fs/large.bin"):
            path = other / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(files[name])
        self.assertEqual(e01_lazy.ensure_lazy_trees_below(other / "runs" / "1"), 0)
        self.assertEqual((other / "runs/1/_e01/fs" / LOG).read_bytes(), self.log)


if __name__ == "__main__":
    unittest.main()
