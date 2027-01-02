"""The results of an on-demand run after it: looked at, checked and sent to another PC like those with copied files."""

from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout, suppress
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.av_ahnlab import collect_ahnlab_v3
from rapidtriage.cli import main
from rapidtriage.core import e01_extract_engine, e01_lazy, on_demand_open
from rapidtriage.core.audit import write_audit_record
from rapidtriage.core.case_package import (
    PackageError,
    plan_export,
    received_runs,
    send,
    unpack_package,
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


class CommandTests(unittest.TestCase):
    """A command that comes upon the files of an earlier on-demand run, while no console shows them."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.run_folder = self.base / "run"
        self.tree = self.run_folder / "_e01" / "fs"
        self.file = self.tree / "docs" / "a.txt"
        self.file.parent.mkdir(parents=True)
        # Zeros that a power cut left, with the mark of the reader that was cut off.
        self.file.write_bytes(bytes(12))
        e01_lazy.write_plan(e01_lazy.plan_path_for(self.tree), [], {"extract_dir": str(self.tree)})
        (self.tree.parent / e01_lazy.FILLED_FILE_NAME).touch()
        (self.run_folder / "rapidtriage-run-summary.json").write_text(
            json.dumps({"command": "run", "output_dir": str(self.run_folder), "source": {"analysis_root": str(self.tree)}, "root": str(self.tree)}), encoding="utf-8"
        )
        self.listing = self.base / "files.json"
        self.listing.write_text(json.dumps({"command": "files", "root": str(self.tree), "candidates": [{"path": str(self.file)}]}), encoding="utf-8")
        for target, name, value in ((on_demand_open, "open_shared", lambda _path: mock.Mock(is_placeholder=lambda: False)), (e01_lazy, "_Server", self._server)):
            patched = mock.patch.object(target, name, value)
            patched.start()
            self.addCleanup(patched.stop)
        self.addCleanup(e01_lazy._SERVERS.clear)
        self.addCleanup(on_demand_open.detach, self.tree)
        self.problem = ""

    def _server(self, extract_dir: Path, *, reviewing: bool) -> object:
        def serve() -> None:
            if self.problem:
                raise OSError(errno.EIO, self.problem, str(extract_dir))
            # The real server is another process, whose opening the finder does not see.
            with mock.patch.object(on_demand_open._local, "asking", True, create=True):
                self.file.write_bytes(b"real content")
            on_demand_open.attach(extract_dir, "pipe", "00")

        return mock.Mock(serve=serve, reviewing=reviewing)

    def _command(self, *words: str) -> tuple[int, str]:
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            try:
                code = main(list(words))
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, output.getvalue() + errors.getvalue()

    def test_an_extraction_gives_the_content_of_the_image(self) -> None:
        code, text = self._command("extract", str(self.listing), str(self.base / "out"))
        self.assertEqual(code, 0, text)
        self.assertEqual([path.read_bytes() for path in (self.base / "out").rglob("a.txt")], [b"real content"])

    def test_an_extraction_without_the_content_fails_and_says_why(self) -> None:
        self.problem = "다른 Rapid이 읽고 있습니다"
        code, text = self._command("extract", str(self.listing), str(self.base / "out"))
        self.assertEqual(code, 1)
        self.assertIn(self.problem, text)
        self.assertEqual(list((self.base / "out").rglob("a.txt")), [])

    def test_a_hash_is_that_of_the_content_or_none(self) -> None:
        words = ("source-read", str(self.run_folder), "--path", str(self.file), "--hash", "--output", str(self.base / "read.json"))
        self.problem = "다른 Rapid이 읽고 있습니다"
        code, text = self._command(*words)
        self.assertNotEqual(code, 0)
        self.assertIn(self.problem, text)
        self.assertFalse((self.base / "read.json").exists())
        self.problem = ""
        code, text = self._command(*words)
        self.assertEqual(code, 0, text)
        self.assertIn(hashlib.sha256(b"real content").hexdigest(), (self.base / "read.json").read_text(encoding="utf-8"))

    def test_a_command_that_goes_on_past_the_file_fails_too(self) -> None:
        def handler(*_arguments: object) -> int:
            with suppress(OSError):
                self.file.read_bytes()
            return 0

        self.problem = "다른 Rapid이 읽고 있습니다"
        with mock.patch.dict("rapidtriage.cli.HANDLERS", {"compare": handler}):
            code, text = self._command("compare", str(self.listing), str(self.listing))
        self.assertEqual(code, 1, text)
        self.assertIn(self.problem, text)

    def test_a_plan_in_the_evidence_starts_nothing(self) -> None:
        inner = self.tree / "Cases" / "_e01" / "fs"
        inner.mkdir(parents=True)
        e01_lazy.plan_path_for(inner).touch()
        self.assertEqual(e01_lazy.tree_of(inner / "a.txt"), self.tree)
        e01_lazy.plan_path_for(self.tree).unlink()
        (self.tree.parent / "rapidtriage-e01-stage-status.json").touch()
        self.assertIsNone(e01_lazy.tree_of(inner / "a.txt"))


class ReceivedRunTests(unittest.TestCase):
    """``rapidtriage verify`` on the PC that took a case file in."""

    def _received(self, base: Path) -> Path:
        run = base / "run"
        stage = run / "_e01"
        (stage / "fs").mkdir(parents=True)
        plan, catalog, rows = stage / e01_lazy.PLAN_FILE_NAME, stage / "catalog.jsonl", run / "rows.jsonl"
        for path in (plan, catalog, rows):
            path.write_bytes(path.name.encode())
        write_audit_record(run / "rapidtriage-run-audit.json", command="run", options={"output_dir": str(run)}, output_files=[(path.name, path) for path in (plan, catalog, rows)])
        plan.unlink()
        catalog.unlink()
        (stage / "fs" / "a.txt").write_bytes(b"text")
        names = ("rapidtriage-run-audit.json", "rows.jsonl", "_e01/fs/a.txt")
        (run / "rapidtriage-received.json").write_text("{}", encoding="utf-8")
        listed = {name: hashlib.sha256((run / name).read_bytes()).hexdigest() for name in names}
        (run / "rapidtriage-received-files.json").write_text(json.dumps({"files": listed}), encoding="utf-8")
        return run

    def test_an_unchanged_run_passes_and_every_changed_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = self._received(Path(tmp).resolve())
            result = verify_deliverable(run)
            self.assertEqual(result["verdict"], "passed", result)
            for name in ("rows.jsonl", "_e01/fs/a.txt"):
                before = (run / name).read_bytes()
                (run / name).write_bytes(b"changed")
                self.assertEqual([(item["name"], item["status"]) for item in verify_deliverable(run)["items"] if item["status"] != "pass"], [(name, "changed")])
                (run / name).unlink()
                self.assertEqual([(item["name"], item["status"]) for item in verify_deliverable(run)["items"] if item["status"] != "pass"], [(name, "missing")])
                (run / name).write_bytes(before)
            (run / "added.txt").write_bytes(b"added")
            self.assertEqual(verify_deliverable(run)["verdict"], "failed")

    def test_files_that_the_sender_left_out_are_told_and_not_taken_for_damage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run = self._received(Path(tmp).resolve())
            listed = json.loads((run / "rapidtriage-received-files.json").read_text(encoding="utf-8"))
            del listed["files"]["rows.jsonl"]
            (run / "rapidtriage-received-files.json").write_text(json.dumps(listed), encoding="utf-8")
            (run / "rows.jsonl").unlink()
            result = verify_deliverable(run)
        self.assertEqual((result["verdict"], [item["name"] for item in result["items"] if item["status"] != "pass"]), ("incomplete", ["rows.jsonl"]))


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

    def test_a_file_that_a_thread_reads_does_not_hold_up_the_next_server(self) -> None:
        reading, done = threading.Event(), threading.Event()

        def read() -> None:
            with (self.tree / LOG).open("rb") as stream:
                stream.read(1)
                reading.set()
                done.wait(100)

        thread = threading.Thread(target=read)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(done.set)
        self.assertTrue(reading.wait(60))
        server = e01_lazy._SERVERS[os.fspath(self.tree)]
        server.process.kill()
        server.process.wait()
        started = time.monotonic()
        self.assertEqual((self.tree / "large.bin").read_bytes(), random.Random(3).randbytes(3 << 20))
        self.assertLess(time.monotonic() - started, 60)
        self.assertEqual((self.tree / LOG).read_bytes(), self.log)

    def test_commands_after_a_power_cut_read_the_image(self) -> None:
        self._power_cut()
        listing, out = self.base / "files.json", self.base / "extracted"
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        listing.write_text(json.dumps({"command": "files", "root": str(self.tree), "candidates": [{"path": str(self.tree / LOG)}]}), encoding="utf-8")
        environment = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        environment.pop(on_demand_open.TREES_ENV, None)

        def command(*words: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([sys.executable, "-m", "rapidtriage", *words], env=environment, capture_output=True, text=True, encoding="utf-8", timeout=200)

        done = command("extract", str(listing), str(out))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([path.read_bytes() for path in out.rglob("v3_event.log")], [self.log])
        done = command("source-read", str(self.run_folder), "--path", str(self.tree / LOG), "--hash", "--output", str(self.base / "read.json"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(hashlib.sha256(self.log).hexdigest(), (self.base / "read.json").read_text(encoding="utf-8"))
        self._missing_image()
        done = command("extract", str(listing), str(out), "--overwrite")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("이미지가 처리할 때의 위치에 없습니다", done.stderr)

    def test_a_received_run_is_verified_like_the_one_that_was_sent(self) -> None:
        for on_demand, output in self.runs.items():
            for extracted in (True, False):
                with self.subTest(on_demand=on_demand, extracted=extracted), tempfile.TemporaryDirectory() as tmp:
                    target = Path(tmp).resolve() / "case.rapidcase"
                    plan = plan_export(CASE, [RunToSend("r", output, "E-1")], [], extracted=extracted)
                    write_package(plan, target, actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())
                    folder = target.with_name("received")
                    package, _case, digest = unpack_package(
                        target, folder, expected_sha256="", progress=lambda *_a: None, cancelled=threading.Event()
                    )
                    (run,) = received_runs(package, folder, digest)
                    self.assertFalse((run.folder / "_e01" / "catalog.jsonl").exists())
                    result = verify_deliverable(run.folder)
                    left = [item for item in result["items"] if item["status"] != "pass"]
                    self.assertEqual(result["verdict"], "passed" if extracted or on_demand else "incomplete", left[:5])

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


@WINDOWS
class OverwrittenRunTests(unittest.TestCase):
    def test_a_run_that_replaces_another_reads_the_image_as_it_was_asked_to(self) -> None:
        if missing := _serving_missing():
            self.skipTest(missing)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust"}):
            base = Path(tmp).resolve()
            build_disk_image(base / "disk.raw", bulk_files=10, bulk_dirs=1, seed=3)
            write_e01(base / "disk.E01", (base / "disk.raw").read_bytes())
            for image in ("disk.raw", "disk.E01"):
                output = base / f"{image}-run"
                contents = []
                for on_demand in (True, True, False, False, True):
                    with self.subTest(image=image, number=len(contents), on_demand=on_demand):
                        execute_run_request(RunRequest(
                            root=str(base / image), mode="fraud", output_dir=str(output), case_db=False, read_image_on_demand=on_demand, overwrite=True,
                        ))  # fmt: skip
                        self.assertEqual(bool(e01_lazy.plans_below(output)), on_demand)
                        (stage,) = (path for path in output.iterdir() if path.is_dir() and any((path / name).is_dir() for name in e01_lazy.TREE_NAMES))
                        (tree,) = (stage / name for name in e01_lazy.TREE_NAMES if (stage / name).is_dir())
                        if not on_demand:
                            (base / image).rename(base / "away")
                        try:
                            contents.append({path.relative_to(tree): path.read_bytes() for path in tree.rglob("*") if path.is_file()})
                        finally:
                            if not on_demand:
                                (base / "away").rename(base / image)
                        self.assertEqual(contents[-1], contents[0])
                e01_lazy.stop_lazy_tree(tree)


if __name__ == "__main__":
    unittest.main()
