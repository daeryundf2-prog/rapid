"""The results of an on-demand run after it: looked at, checked and sent to another PC like those with copied files."""

from __future__ import annotations

import base64
import errno
import hashlib
import io
import json
import os
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app.factory import create_app
from rapidtriage.artifacts.windows.av_ahnlab import collect_ahnlab_v3
from rapidtriage.cli import main
from rapidtriage.core import (
    collection_index,
    e01_extract_engine,
    e01_lazy,
    on_demand_open,
    placeholder_files,
)
from rapidtriage.core.audit import write_audit_record
from rapidtriage.core.case import create_or_update_case_payload, save_case_payload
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
from rapidtriage.core.e01 import stage_folder
from rapidtriage.core.extract import run_extract
from rapidtriage.core.jobs import RunJobStore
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

    def test_a_locked_sqlite_companion_releases_the_database_and_wal(self) -> None:
        on_demand_open.attach(self.tree, "pipe", "00")
        database, wal = (mock.Mock(is_placeholder=lambda: False) for _ in range(2))
        with mock.patch.object(on_demand_open, "open_shared", side_effect=[database, wal, OSError("locked")]):
            with self.assertRaisesRegex(OSError, "locked"):
                sqlite3.connect(self.tree / "History")
        database.close.assert_called_once()
        wal.close.assert_called_once()

    def test_a_reader_that_loses_the_server_releases_the_filled_file(self) -> None:
        on_demand_open.attach(self.tree, "pipe", "00")
        placeholder = mock.Mock(is_placeholder=lambda: True)
        filled, server = mock.Mock(), mock.Mock()
        server.send.side_effect = BrokenPipeError
        with mock.patch.object(on_demand_open, "open_shared", side_effect=[placeholder, filled]), mock.patch.object(
            on_demand_open, "_asked", return_value=(server, "")
        ), self.assertRaises(OSError):
            self.file.read_bytes()
        placeholder.close.assert_called_once()
        filled.close.assert_called_once()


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
                members.append(send.Member(str(number), path, 100, path.stat().st_mtime_ns))
            opened: list[str] = []
            real = send._open
            with mock.patch.object(send, "_BYTES_AHEAD", 250), mock.patch.object(send, "_open", lambda path: opened.append(path.name) or real(path)):
                for done, (member, pieces) in enumerate(send._read_ahead(members), start=1):
                    self.assertEqual(b"".join(pieces), member.source.read_bytes())
                    self.assertLessEqual(len(opened), done + 2)
            self.assertEqual(sorted(opened), [member.name for member in members])


def _state(folder: Path) -> dict[str, tuple]:
    """Names, sizes, times and content of everything in a folder; a file that does not open keeps the rest."""
    state = {}
    for path in sorted(folder.rglob("*")):
        found = path.lstat()
        try:
            content = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else ""
        except OSError:
            content = "does not open"
        state[path.relative_to(folder).as_posix()] = found.st_size, found.st_mtime_ns, getattr(found, "st_file_attributes", 0), content
    return state


def _command(*words: str) -> tuple[int, str]:
    output, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        try:
            code = main(list(words))
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, output.getvalue() + errors.getvalue()


class _CutOffRun(unittest.TestCase):
    """The folder of an on-demand run whose reader was cut off, with six files that were filled then."""

    zeros = False

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        evidence_folders = mock.patch.object(e01_lazy, "_evidence_folders", set())
        evidence_folders.start()
        self.addCleanup(evidence_folders.stop)
        self.case_folder = self.base / "evidence"
        self.run_folder = self.case_folder / "Cases" / "run"
        self.tree = self.run_folder / "_e01" / "fs"
        self.contents = {f"docs/{number}.txt": f"2023-11-14 file {number} keyword\r\n".encode() * 20 for number in range(6)}
        entries = []
        for name, content in self.contents.items():
            path = self.tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(bytes(len(content)) if self.zeros else content)
            entries.append(e01_lazy.PlanEntry(name, False, len(content), None, None, hashlib.sha256(content).digest(), len(content), record=len(entries)))
        self.file = self.tree / "docs/0.txt"
        meta = {"extract_dir": str(self.tree), "segments": [], "segment_sizes": [], "image_structure": None}
        e01_lazy.write_plan(e01_lazy.plan_path_for(self.tree), entries, meta)
        (self.tree.parent / e01_lazy.FILLED_FILE_NAME).touch()
        (self.run_folder / "rapidtriage-run-summary.json").write_text(
            json.dumps({"command": "run", "output_dir": str(self.run_folder), "source": {"analysis_root": str(self.tree)}, "root": str(self.tree)}), encoding="utf-8"
        )
        self.out = self.base / "out"
        self.out.mkdir()

    def _listing(self, folder: Path) -> Path:
        listing = folder / "files.json"
        listing.write_text(json.dumps({"command": "files", "root": str(self.tree), "candidates": [{"path": str(self.file)}]}), encoding="utf-8")
        return listing


    def _case(self, folder: Path) -> Path:
        case = folder / "case.json"
        listed = folder / "rapidtriage-files.json"
        self.assertEqual(_command("files", str(self.tree), "--output", str(listed))[0], 0)
        places = [row["path"] for row in json.loads(listed.read_text(encoding="utf-8"))["candidates"]]
        row = f"/candidates/{places.index(str(self.file))}"
        save_case_payload(case, create_or_update_case_payload(case, source_path=listed, source_pointer=row, include_in_report=True))
        return case


class EvidenceStaysTests(_CutOffRun):
    """Such a folder inside evidence, left by a Rapid on the examined PC or made by someone: every byte and time stays, and nothing is added."""

    def setUp(self) -> None:
        super().setUp()
        self.before = _state(self.case_folder)
        self.addCleanup(lambda: self.assertEqual(_state(self.case_folder), self.before))

    def _run_over(self, *more: str) -> tuple[int, str]:
        return _command("run", str(self.case_folder), "--mode", "fraud", "--output-dir", str(self.out / "run"), *more)

    def test_a_run(self) -> None:
        for more in ((), ("--read-image-on-demand", "--overwrite")):
            with self.subTest(more):
                code, text = self._run_over(*more)
                self.assertEqual(code, 0, text[-800:])
                self.assertEqual(_state(self.case_folder), self.before)
        code, text = _command("run", str(self.tree), "--mode", "fraud", "--output-dir", str(self.out / "tree"))
        self.assertEqual(code, 0, text[-800:])
        listed = json.loads((self.out / "run" / "rapidtriage-files.json").read_text(encoding="utf-8"))
        self.assertNotIn("unread_files", listed["summary"])

    def test_a_run_of_the_console(self) -> None:
        def console(*_arguments: object) -> int:
            store = RunJobStore(state_path=self.out / "runs.json")
            with TestClient(create_app(job_store=store, require_auth=False, cases_db_path=self.out / "cases.db")) as client:
                for number, on_demand in enumerate((False, True)):
                    answer = client.post("/api/runs", json={
                        "root": str(self.case_folder), "mode": "fraud", "output_dir": str(self.out / f"run{number}"), "read_image_on_demand": on_demand, "wait": True,
                    })  # fmt: skip
                    self.assertEqual(answer.json().get("status"), "completed", answer.text[-500:])
                    self.assertEqual(_state(self.case_folder), self.before)
                    shown = client.get(f"/api/runs/{answer.json()['run_id']}/source-file", params={"path": str(self.file)})
                    self.assertEqual(shown.status_code, 200, shown.text[:300])
                    self.assertEqual(_state(self.case_folder), self.before)
            return 0

        # WHY: provenance: the console starts as a command like any other.
        with mock.patch.dict("rapidtriage.cli.HANDLERS", {"web": console}):
            code, text = _command("web")
        self.assertEqual(code, 0, text[-800:])

    def test_commands_that_list_and_compare(self) -> None:
        listing, out = self._listing(self.out), str(self.out / "answer.json")
        other = str(self.tree / "docs/1.txt")
        case = self._case(self.out)
        for words in (
            ("files", str(self.case_folder), "--output", out), ("docs", str(self.case_folder), "--keyword", "keyword", "--output", out),
            ("files", str(self.tree), "--output", out), ("compare", str(self.file), other, "--output", out),
            ("extract", str(listing), str(self.out / "copies")),
            ("bundle", str(case), "--allowed-root", str(self.case_folder), "--output-dir", str(self.out / "bundle"), "--include-all"),
        ):
            with self.subTest(words[0]):
                code, text = _command(*words)
                self.assertEqual(code, 0, text[-800:])
                self.assertEqual(_state(self.case_folder), self.before)
        self.assertEqual([path.read_bytes() for path in (self.out / "copies").rglob("0.txt")], [self.contents["docs/0.txt"]])

    def test_commands_on_the_results_of_a_run_over_it(self) -> None:
        code, text = self._run_over()
        self.assertEqual(code, 0, text[-800:])
        for words in (("source-read", "--hash"), ("source-search", "--keyword", "keyword")):
            with self.subTest(words[0]):
                code, text = _command(words[0], str(self.out / "run"), "--path", str(self.file), *words[1:], "--output", str(self.out / "answer.json"))
                self.assertEqual(code, 0, text[-800:])
                self.assertIn("keyword", (self.out / "answer.json").read_text(encoding="utf-8"))

    def test_a_result_that_is_given_as_evidence_is_not_read_as_a_result_any_more(self) -> None:
        """The console knows the run, and a case has the folder above it as evidence."""
        e01_lazy.ensure_lazy_trees_below(self.run_folder)
        self.addCleanup(e01_lazy.stop_lazy_tree, self.tree)
        e01_lazy.remember_evidence(self.case_folder)
        with self.assertRaisesRegex(OSError, "증거로 지정한 폴더"):
            self.file.read_bytes()
        on_demand_open.detach(self.tree)

    def test_the_plan_in_it_says_nothing_about_its_files(self) -> None:
        index = collection_index.CollectionIndex(self.case_folder)
        self.addCleanup(index.close)
        index.build(lambda _path: False, scan_root=self.case_folder, known_good_limit=-1, media_hashes=True, files_enabled=True, scratch_dir=self.out)
        self.assertFalse(index.on_demand)


class LeftZerosTests(_CutOffRun):
    """Zeros that a power cut left, met by commands that were not told of the run."""

    zeros = True

    def test_their_content_is_not_handed_out(self) -> None:
        before = _state(self.case_folder)
        out, other = str(self.out / "answer.json"), str(self.tree / "docs/1.txt")
        for words in (("compare", str(self.file), other, "--output", out), ("extract", str(self._listing(self.out)), str(self.out / "copies"))):
            with self.subTest(words[0]):
                code, text = _command(*words)
                self.assertNotEqual(code, 0)
                self.assertIn("빈 값(0)", text)
        self.assertEqual(list((self.out / "copies").rglob("*.txt")), [])
        self.assertEqual(_command("files", str(self.case_folder), "--output", out)[0], 0)
        unread = json.loads(Path(out).read_text(encoding="utf-8"))["summary"]["unread_files"]
        self.assertEqual(unread["count"], 6)
        self.assertIn("빈 값(0)", unread["listed"][0]["reason"])
        self.assertEqual(_state(self.case_folder), before)


class ResultCommandTests(_CutOffRun):
    """A command that was given the folder of the run as a result."""

    zeros = True

    def setUp(self) -> None:
        super().setUp()
        self.problem = ""
        for target, name, value in ((on_demand_open, "open_shared", lambda _path: mock.Mock(is_placeholder=lambda: False)), (e01_lazy, "_Server", self._server)):
            patched = mock.patch.object(target, name, value)
            patched.start()
            self.addCleanup(patched.stop)

    def _server(self, extract_dir: Path, *, reviewing: bool) -> object:
        def serve() -> None:
            if self.problem:
                raise OSError(errno.EIO, self.problem, str(extract_dir))
            # WHY: provenance: the real server is another process, whose opening this one does not see.
            with mock.patch.object(on_demand_open._local, "asking", True, create=True):
                self.file.write_bytes(self.contents["docs/0.txt"])
            on_demand_open.attach(extract_dir, "pipe", "00")

        e01_lazy._refuse_in_evidence(extract_dir)
        return mock.Mock(serve=serve, reviewing=reviewing, extract_dir=extract_dir)

    def test_an_extraction_gives_the_content_of_the_image_or_fails_and_says_why(self) -> None:
        listing = self._listing(self.run_folder)
        self.problem = "다른 Rapid이 읽고 있습니다"
        code, text = _command("extract", str(listing), str(self.out))
        self.assertEqual(code, 1)
        self.assertIn(self.problem, text)
        self.assertEqual(list(self.out.rglob("0.txt")), [])
        self.problem = ""
        code, text = _command("extract", str(listing), str(self.out))
        self.assertEqual(code, 0, text)
        self.assertEqual([path.read_bytes() for path in self.out.rglob("0.txt")], [self.contents["docs/0.txt"]])
        self.assertFalse(on_demand_open.serves(self.tree))

    def test_a_hash_is_that_of_the_content_or_none(self) -> None:
        answer = self.out / "read.json"
        words = ("source-read", str(self.run_folder), "--path", str(self.file), "--hash", "--output", str(answer))
        self.problem = "다른 Rapid이 읽고 있습니다"
        code, text = _command(*words)
        self.assertNotEqual(code, 0)
        self.assertIn(self.problem, text)
        self.assertFalse(answer.exists())
        self.problem = ""
        code, text = _command(*words)
        self.assertEqual(code, 0, text)
        self.assertIn(hashlib.sha256(self.contents["docs/0.txt"]).hexdigest(), answer.read_text(encoding="utf-8"))

    def test_a_list_of_evidence_that_lies_in_it_makes_no_result_of_it(self) -> None:
        """``files E --output E/list.json``, then ``extract E/list.json``, where E is an old run folder, or holds one."""
        listing = self.run_folder / "list.json"
        for root in (self.case_folder, self.run_folder, self.tree.parent):
            with self.subTest(root.name), mock.patch.object(e01_lazy, "_evidence_folders", set()):
                self.assertEqual(_command("files", str(root), "--output", str(listing))[0], 0)
                before = _state(self.case_folder)
                code, text = _command("extract", str(listing), str(self.out))
                self.assertEqual(code, 1)
                self.assertIn("증거로 지정한 폴더", text)
                self.assertEqual(_state(self.case_folder), before)
                self.assertEqual(list(self.out.rglob("*.txt")), [])

    def test_a_bundle_does_not_change_the_evidence_that_it_is_given(self) -> None:
        case = self._case(self.run_folder)
        before = _state(self.case_folder)
        code, text = _command("bundle", str(case), "--allowed-root", str(self.case_folder), "--output-dir", str(self.out / "bundle"), "--include-all")
        self.assertEqual(code, 1, text)
        self.assertIn("증거로 지정한 폴더", text)
        self.assertEqual(_state(self.case_folder), before)


class EmptiedFilesTests(_CutOffRun):
    """What the process that takes over a tree empties, whatever folder it was started for."""

    def _empty(self, image: dict[str, bytes]) -> tuple[list[str], list[str]]:
        emptied: list[str] = []
        names = list(self.contents)
        reader = mock.Mock(read=lambda record, offset, length: image[names[record]][offset : offset + length])
        plan = sqlite3.connect(e01_lazy.plan_path_for(self.tree))
        # WHY: format: Windows removes no folder with an open file; the real process ends when it refuses the tree.
        self.addCleanup(plan.close)
        with mock.patch.object(placeholder_files, "Handle"), mock.patch.object(placeholder_files, "extended_path", os.fspath), mock.patch.object(
            e01_lazy, "_open_plan", return_value=plan
        ), mock.patch.object(
            placeholder_files, "open_alone", lambda path: mock.MagicMock(__enter__=lambda _self: path)
        ), mock.patch.object(placeholder_files, "empty", lambda path, _size, _time: emptied.append(Path(path).name)):
            tree = e01_lazy.OnDemandTree(self.tree, lambda: reader)
        return sorted(emptied), sorted(Path(name).name for name in tree._filled)

    def test_zeros_go_and_whole_files_stay(self) -> None:
        self.file.write_bytes(bytes(len(self.contents["docs/0.txt"])))
        self.assertEqual(self._empty(self.contents), (["0.txt"], ["1.txt", "2.txt", "3.txt", "4.txt", "5.txt"]))

    def test_an_unlisted_folder_keeps_the_tree_closed_until_it_can_be_checked(self) -> None:
        self.file.write_bytes(bytes(len(self.contents["docs/0.txt"])))
        scan = os.scandir

        def locked(path):
            if Path(path) == self.file.parent:
                raise PermissionError(errno.EACCES, "folder in use")
            return scan(path)

        with mock.patch.object(os, "scandir", locked), self.assertRaises(PermissionError):
            self._empty(self.contents)
        self.assertTrue((self.tree.parent / e01_lazy.FILLED_FILE_NAME).exists())
        self.assertEqual(self._empty(self.contents)[0], ["0.txt"])

    def test_content_that_the_image_lacks_is_never_emptied(self) -> None:
        for content in (b"x" * len(self.contents["docs/3.txt"]), self.contents["docs/3.txt"] + b"more"):
            (self.tree / "docs/3.txt").write_bytes(content)
            with self.subTest(content[-4:]), self.assertRaisesRegex(OSError, "이미지에 없는 내용"):
                self._empty(self.contents)
            self.assertEqual((self.tree / "docs/3.txt").read_bytes(), content)

    def test_nothing_is_emptied_for_an_image_that_gives_other_content(self) -> None:
        self.file.write_bytes(bytes(len(self.contents["docs/0.txt"])))
        with self.assertRaises(OSError):
            self._empty({name: bytes(len(content)) for name, content in self.contents.items()})


class ChosenWayTests(unittest.TestCase):
    """A run that replaces another and reads the image the other way."""

    def _prepare(self, stage: Path, prepare: object) -> object:
        checkpoint = {"completed": True, "source_signature": {"path": "x"}, "requested_start_sector": None}
        with mock.patch.object(stage_folder, "prepared_the_other_way", return_value=True):
            return stage_folder.prepared_the_chosen_way(stage, stage / "fs", checkpoint, {"path": "x"}, None, prepare)

    def test_the_earlier_files_go_only_when_the_new_ones_are_there(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp) / "_e01"
            (stage / "fs").mkdir(parents=True)
            (stage / "fs" / "a.txt").write_bytes(b"earlier")

            def full_drive() -> None:
                (stage / "fs").mkdir(parents=True)
                (stage / "fs" / "half.txt").write_bytes(b"half")
                raise OSError(errno.ENOSPC, "full")

            with self.assertRaises(OSError):
                self._prepare(stage, full_drive)
            self.assertEqual([path.relative_to(tmp).as_posix() for path in Path(tmp).rglob("*.txt")], ["_e01/fs/a.txt"])

            def made() -> SimpleNamespace:
                (stage / "fs").mkdir(parents=True)
                (stage / "fs" / "b.txt").write_bytes(b"new")
                return SimpleNamespace(warnings=())

            self._prepare(stage, made)
            self.assertEqual([path.relative_to(tmp).as_posix() for path in Path(tmp).rglob("*.txt")], ["_e01/fs/b.txt"])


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
            listed = json.loads((run / "rapidtriage-received-files.json").read_text(encoding="utf-8"))
            (run / "rapidtriage-received-files.json").write_text(
                json.dumps({"files": {name: digest for name, digest in listed["files"].items() if "/fs/" not in name}}), encoding="utf-8"
            )
            (run / "_e01/fs/a.txt").unlink()
            self.assertEqual(verify_deliverable(run)["verdict"], "incomplete")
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
        listing, out = self.run_folder / "chosen.json", self.base / "extracted"
        self.addCleanup(listing.unlink)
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

    def test_a_result_that_is_given_as_evidence_stays_as_it_is(self) -> None:
        e01_lazy.stop_lazy_tree(self.tree)
        before = _state(self.run_folder)
        e01_lazy.serve_when_needed(self.tree)
        out = self.base / "again"
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        with mock.patch.object(e01_lazy, "_evidence_folders", set()):
            for root in (self.run_folder, self.tree):
                execute_run_request(RunRequest(root=str(root), mode="fraud", output_dir=str(out / root.name), case_db=False))
                with self.assertRaisesRegex(OSError, "증거로 지정한 폴더"):
                    (self.tree / LOG).read_bytes()
        e01_lazy.stop_lazy_tree(self.tree)
        self.assertEqual(_state(self.run_folder), before)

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
                    self.assertEqual(result["verdict"], "passed" if extracted else "incomplete", left[:5])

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

    def test_a_case_file_without_the_files_holds_nothing_of_their_content(self) -> None:
        # WHY: evidence: the text of a file is in the results, so only content that is no text shows whether a copy went along.
        pieces = {}
        for path in (path for folder in (self.tree, self.tree.parent / "ads") for path in folder.rglob("*") if path.is_file()):
            content = path.read_bytes()
            piece = content[len(content) // 2 :][:48]
            if len(piece) == 48 and len(set(piece)) > 30 and sum(byte > 127 for byte in piece) > 12:
                pieces[piece] = path.name
        self.assertIn("large.bin", pieces.values())
        for on_demand, output in self.runs.items():
            with self.subTest(on_demand=on_demand):
                plan = plan_export(CASE, [RunToSend("r", output, "E-1")], [], extracted=False)
                target = self.base / "without.rapidcase"
                self.addCleanup(target.unlink, missing_ok=True)
                write_package(plan, target, actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())
                with zipfile.ZipFile(target) as archive:
                    files = {name: archive.read(name) for name in archive.namelist()}
                target.unlink()
                held = [
                    (name, pieces[piece]) for name, data in files.items() for piece in pieces
                    if any(spelled in data for spelled in (piece, piece.hex().encode(), *(base64.b64encode(piece[skip : skip + 45]) for skip in range(3))))
                ]
                self.assertEqual(held, [])
                self.assertFalse([name for name in files if name.startswith(("runs/1/_e01/fs/", "runs/1/_e01/ads/")) or name.endswith("/catalog.jsonl")])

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
                        self.assertEqual(on_demand_open.serves(tree), on_demand)
                        contents.append({path.relative_to(tree): path.read_bytes() for path in tree.rglob("*") if path.is_file()})
                        self.assertEqual(contents[-1], contents[0])
                e01_lazy.stop_lazy_tree(tree)


if __name__ == "__main__":
    unittest.main()
