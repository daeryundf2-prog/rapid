"""Where a run writes: never inside the evidence unasked, and only into a folder that can be written."""

from __future__ import annotations

import contextlib
import ctypes
import io
import json
import os
import subprocess
import tempfile
import threading
import unittest
from collections import namedtuple
from dataclasses import replace
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage import cli
from rapidtriage.api.app import create_app
from rapidtriage.core.doctor import default_app_data_dir
from rapidtriage.core.jobs import (
    RunJob,
    RunJobStore,
    RunRequest,
    default_run_output_dir,
    output_dirs,
)
from rapidtriage.core.run import RunModeError, output_check, run_triage_mode
from rapidtriage.core.run.output_check import check_run_output
from tests import crash_log_sandbox, no_browser  # noqa: F401

TOKEN = "output-check-token-0123456789"
GIB = 1024**3
Usage = namedtuple("Usage", "total used free")


def tree(root: Path) -> list[str]:
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


class OutputCheckCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.source = self.base / "압수물 #1 100%"
        (self.source / "docs").mkdir(parents=True)
        (self.source / "docs" / "note.txt").write_text("합성 메모", encoding="utf-8")
        self.before = tree(self.base)

    def disk(self, free: int) -> mock._patch:
        return mock.patch("shutil.disk_usage", return_value=Usage(1000 * GIB, 1000 * GIB - free, free))


class PlacementTests(OutputCheckCase):
    def assert_refused(self, output: Path) -> None:
        check = check_run_output(self.source, output)
        self.assertEqual((check.level, check.writable), ("block", False), output)
        self.assertIn("증거 폴더 안에", check.message)
        with self.assertRaisesRegex(RunModeError, "증거 폴더 안에"):
            run_triage_mode(self.source, mode="seizure", output_dir=output)

    def test_folders_inside_the_evidence_are_refused_however_they_are_spelled(self) -> None:
        outputs = [self.source, self.source / "out", self.source / "docs" / ".." / "a" / "b"]
        if os.name == "nt":
            outputs.append(Path(str(self.source).upper()) / "OUT")
        for output in outputs:
            self.assert_refused(output)
        self.assertEqual(tree(self.base), self.before)

    def test_a_link_into_the_evidence_is_refused(self) -> None:
        link = self.base / "results"
        if os.name == "nt":
            made = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(self.source / "docs")], capture_output=True)
            if made.returncode:
                self.skipTest("junctions cannot be created here")
        else:
            link.symlink_to(self.source / "docs", target_is_directory=True)
        self.addCleanup(lambda: os.rmdir(link) if os.name == "nt" else link.unlink())
        self.assert_refused(link)
        self.assert_refused(link / "run-1")
        self.assertEqual(tree(self.source), ["docs", os.path.join("docs", "note.txt")])

    def test_the_override_holds_only_for_a_run_that_may_write(self) -> None:
        inside = self.source / "out"
        self.assertEqual(check_run_output(self.source, inside, allow_in_evidence=True).writable, True)
        refused = check_run_output(self.source, inside, allow_in_evidence=True, read_only=True)
        self.assertEqual(refused.level, "block")
        self.assertEqual(tree(self.base), self.before)

    def test_default_folders_are_outside_the_source(self) -> None:
        name = "압수물 #1 100%-rapidtriage-run-fraud-r1"
        home = output_dirs.user_documents_dir()
        self.assertEqual(default_run_output_dir(self.source, "Fraud", run_id="r1"), home / "RapidTriage" / name)
        # WHY: evidence in the documents folder: its own folder and everything below take no results.
        with mock.patch.object(output_dirs, "user_documents_dir", return_value=self.base):
            self.assertEqual(default_run_output_dir(self.source, "fraud", run_id="r1").parent, default_app_data_dir() / "runs")
            deeper = self.source / "docs" / "note.txt"
            self.assertEqual(default_run_output_dir(deeper, "fraud").parent, self.base / "RapidTriage")
        drive = Path(self.base.anchor)
        output = default_run_output_dir(drive, "fraud", run_id="r1")
        self.assertEqual(output.parent, default_app_data_dir() / "runs")
        self.assertRegex(output.name, r"^\w+-rapidtriage-run-fraud-r1$")

    def test_an_unfinished_run_of_an_earlier_version_keeps_its_folder(self) -> None:
        job = RunJob(run_id="abc", request=RunRequest(root=str(self.source), mode="fraud"))
        self.assertEqual(job.output_dir(), self.base / "압수물 #1 100%-rapidtriage-run-fraud-abc")
        nested = self.source / "rapidtriage-run-fraud-abc"
        nested.mkdir()
        self.assertEqual(job.output_dir(), nested)

    def spellings(self) -> dict[str, str]:
        """Other ways to write the evidence folder; a short name only where the volume makes them."""
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.base)
        found = {
            "relative": self.source.name,
            "through a folder": str(self.source / "docs" / ".."),
            "separator at the end": str(self.source) + os.sep,
        }
        if os.name == "nt":
            found |= {"letter case": str(self.source).swapcase(), "extended prefix": "\\\\?\\" + str(self.source)}
            short = ctypes.create_unicode_buffer(1024)
            ctypes.windll.kernel32.GetShortPathNameW(str(self.source), short, len(short))
            if short.value and "~" in short.value:
                found["short name"] = short.value
        return found

    def test_one_evidence_folder_has_one_default_folder_however_it_is_written(self) -> None:
        expected = default_run_output_dir(self.source, "fraud")
        for label, text in self.spellings().items():
            with self.subTest(label):
                self.assertEqual(default_run_output_dir(Path(text), "fraud"), expected)

    def test_a_short_name_gives_the_same_folder(self) -> None:
        if "short name" not in self.spellings():
            self.skipTest("this volume makes no 8.3 short names")
        self.assertNotIn("~", default_run_output_dir(Path(self.spellings()["short name"]), "fraud").name)

    def test_resume_on_the_command_line_finds_the_folder_from_every_spelling(self) -> None:
        self.command("run", str(self.source), "--mode", "seizure")
        folder = default_run_output_dir(self.source, "seizure")
        for label, text in self.spellings().items():
            with self.subTest(label):
                self.command("run", text, "--mode", "seizure", "--resume")
                summary = json.loads((folder / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
                self.assertIn("files", summary["safety"]["reused_outputs"])
        self.assertEqual([path.name for path in folder.parent.iterdir() if path.name.startswith(self.source.name)], [folder.name])

    def command(self, *arguments: str) -> str:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as errors:
            cli.main([*arguments])
        return errors.getvalue()

    def test_resume_stops_at_the_results_an_earlier_version_left_beside_the_evidence(self) -> None:
        earlier = self.base / f"{self.source.name}-rapidtriage-run-seizure"
        self.command("run", str(self.source), "--mode", "seizure", "--output-dir", str(earlier))
        before = tree(earlier)
        with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
            cli.main(["run", str(self.source), "--mode", "seizure", "--resume"])
        self.assertIn(f'--output-dir "{earlier}"', errors.getvalue())
        self.assertEqual(tree(earlier), before)
        self.assertFalse(default_run_output_dir(self.source, "seizure").exists())
        self.command("run", str(self.source), "--mode", "seizure", "--resume", "--output-dir", str(earlier))
        summary = json.loads((earlier / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        self.assertIn("files", summary["safety"]["reused_outputs"])

    def test_the_console_resumes_an_earlier_version_s_run_in_its_folder(self) -> None:
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown, wait=True)
        with mock.patch.object(RunJobStore, "_execute", return_value={}):
            job = store.submit(RunRequest(root=str(self.source), mode="seizure"))
            store.completion_future(job.run_id).result(timeout=30)
            job.request, job.status = replace(job.request, output_dir=None), "interrupted"
            folder = self.base / f"{self.source.name}-rapidtriage-run-seizure-{job.run_id}"
            client = TestClient(create_app(store, require_auth=False), base_url="http://127.0.0.1")
            answer = client.post(f"/api/runs/{job.run_id}/retry", json={"resume": True})
        self.assertEqual(answer.status_code, 202, answer.text)
        resumed = store.get(answer.json()["run_id"])
        self.assertEqual((resumed.request.resume, resumed.output_dir()), (True, folder))

    def test_a_queued_run_records_the_folder_it_writes_to(self) -> None:
        with mock.patch.object(RunJobStore, "_execute", return_value={}):
            job = RunJobStore().submit(RunRequest(root=str(self.source), mode="fraud"))
        folder = output_dirs.user_documents_dir() / "RapidTriage" / f"{self.source.name}-rapidtriage-run-fraud-{job.run_id}"
        self.assertEqual((job.request.output_dir, job.output_dir()), (str(folder), folder))


class LevelTests(OutputCheckCase):
    def test_levels_follow_free_space_and_write_access(self) -> None:
        output = self.base / "없는 폴더" / "결과"
        with self.disk(500 * GIB):
            check = check_run_output(self.source, output)
            self.assertEqual((check.level, check.writable, check.free_bytes, check.total_bytes),
                             ("ok", True, 500 * GIB, 1000 * GIB))
        with self.disk(GIB):
            check = check_run_output(self.source, output)
            self.assertEqual((check.level, check.writable), ("warn", True))
            self.assertIn("1.0 GB 남음, 2.0 GB 이상 권장", check.message)
        with self.disk(500 * GIB), mock.patch.object(Path, "mkdir", side_effect=PermissionError(13, "Permission denied")):
            check = check_run_output(self.source, output)
            self.assertEqual((check.level, check.writable), ("block", False))
            self.assertIn("쓸 수 없습니다", check.message)
        self.assertEqual(tree(self.base), self.before)

    def test_the_folder_of_an_image_warns(self) -> None:
        image = self.source / "disk.dd"
        image.touch()
        with self.disk(500 * GIB):
            for output, level in ((self.source, "warn"), (self.source / "결과", "warn"), (self.base / "결과", "ok")):
                check = check_run_output(image, output)
                self.assertEqual((check.level, "증거 이미지가 있는 폴더 안" in check.message), (level, level == "warn"), output)

    def test_an_image_wants_no_less_than_the_measured_results(self) -> None:
        # WHY: E01, disk and result sizes (GiB) of public evidence images processed 2026-12-26.
        for size, media, results in ((12.6, 476.9, 46.8), (7.3, 20.0, 27.4), (0.07, 0.94, 0.08)):
            for readable in (True, False):
                handle = mock.MagicMock()
                handle.__enter__.return_value = (mock.Mock(get_media_size=lambda media=media: int(media * GIB)), "ewf")
                opened = {"return_value": handle} if readable else {"side_effect": output_check.NativeImageError("synthetic")}
                with (
                    self.subTest(size=size, readable=readable), self.disk(500 * GIB),
                    mock.patch.object(output_check, "evidence_size_bytes", return_value=int(size * GIB)),
                    mock.patch.object(output_check, "open_image_media", **opened),
                ):
                    wanted = output_check._wanted_free_bytes(self.base / "a.E01", copies=True)
                    self.assertGreaterEqual(wanted, (20 + results) * GIB)
                    self.assertLessEqual(wanted, (20 + 1.6 * results + 1) * GIB)

    def test_the_drive_that_makes_a_run_copy_the_image_is_named_before_the_run(self) -> None:
        image = self.source / "disk.dd"
        image.touch()
        output = self.base / "결과"
        for asked, on_demand, reason, wanted, told in (
            (True, True, "", 58.4, False), (True, False, "NTFS가 아님", 116.0, True), (False, False, "고르지 않음", 116.0, False),
        ):
            with self.subTest(reason=reason), self.disk(500 * GIB), mock.patch.object(
                output_check, "evidence_size_bytes", return_value=64 * GIB
            ), mock.patch.object(output_check, "lazy_materialization_choice", return_value=(on_demand, reason)):
                check = check_run_output(image, output, read_image_on_demand=asked)
                self.assertEqual((check.level, "모두 결과 폴더로 꺼내" in check.message), ("warn" if told else "ok", told))
                self.assertIn(f"권장 {wanted} GB 이상", check.message)

    def test_a_path_too_long_for_the_results_is_refused_with_its_reason(self) -> None:
        too_long = OSError(22, "too long", None, 206) if os.name == "nt" else OSError(36, "too long")
        with self.disk(500 * GIB), mock.patch.object(Path, "mkdir", side_effect=too_long):
            check = check_run_output(self.source, self.base / "out")
        self.assertEqual(check.level, "block")
        if os.name == "nt":
            self.assertIn("경로가 짧은 폴더", check.message)

    def test_the_warning_grows_with_the_source(self) -> None:
        output = self.base / "out"
        with self.disk(20 * GIB), mock.patch.object(output_check, "_folder_size_bytes", return_value=2000 * GIB):
            self.assertEqual(check_run_output(self.source, output).level, "warn")
        image = self.base / "disk.dd"
        image.touch()
        with mock.patch.object(output_check, "evidence_size_bytes", return_value=64 * GIB):
            with self.disk(50 * GIB):
                check = check_run_output(image, output)
                self.assertEqual(check.level, "warn")
                self.assertIn("116.0 GB 이상", check.message)
            with self.disk(20 * GIB):
                check = check_run_output(image, output)
                self.assertEqual(check.level, "block")
                self.assertIn("이미지 안의 파일을 꺼낼 수 없습니다", check.message)

    def test_a_file_a_missing_drive_and_a_drive_that_never_answers_block(self) -> None:
        check = check_run_output(self.source / "docs", self.source / "docs" / ".." / "docs" / "note.txt")
        self.assertEqual(check.level, "block")
        blocker = self.base / "file"
        blocker.touch()
        self.assertIn("폴더가 아닌 파일", check_run_output(self.source, blocker / "out").message)
        if os.name == "nt":
            missing = next(f"{letter}:\\" for letter in "ZYXWVUTSRQP" if not os.path.exists(f"{letter}:\\"))
            check = check_run_output(self.source, Path(missing) / "out")
            self.assertEqual(check.level, "block")
            self.assertIn("드라이브를 찾을 수 없습니다", check.message)
        stuck = threading.Event()
        self.addCleanup(stuck.set)
        with mock.patch.object(output_check, "path_within", side_effect=lambda *_: stuck.wait(30)), mock.patch.object(
            output_check.with_deadline, "__defaults__", (0.2,)
        ):
            check = check_run_output(self.source, self.base / "out")
        self.assertEqual((check.level, check.free_bytes), ("block", None))
        self.assertIn("응답하지 않습니다", check.message)


class ApiTests(OutputCheckCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = RunJobStore()
        self.client = TestClient(create_app(self.store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(self.client.close)

    def check(self, **body: object) -> dict[str, object]:
        response = self.client.post("/api/run-output-check", json={"root": str(self.source), **body})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_a_new_run_never_replaces_the_results_of_an_earlier_one_unasked(self) -> None:
        used = self.base / "결과"
        used.mkdir()
        (used / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
        with self.disk(500 * GIB):
            self.assertIn("이미 처리 결과가 있는 폴더", str(self.check(output_dir=str(used))["message"]))
            self.assertEqual(self.check(output_dir=str(used), overwrite=True)["level"], "ok")
        body = {"root": str(self.source), "mode": "fraud", "output_dir": str(used)}
        self.assertEqual(self.client.post("/api/runs", json=body).status_code, 409)
        self.assertEqual((used / "rapidtriage-run-summary.json").read_text(encoding="utf-8"), "{}")

    def test_the_results_of_a_run_that_failed_or_was_killed_are_not_replaced_unasked(self) -> None:
        used = self.base / "결과"
        with (
            mock.patch("rapidtriage.core.run.stages._run_timeline_stage", side_effect=KeyboardInterrupt("synthetic: killed")),
            self.assertRaises(KeyboardInterrupt),
        ):
            run_triage_mode(self.source, mode="fraud", output_dir=used, case_db=False)
        self.assertFalse((used / "rapidtriage-run-summary.json").exists())
        with self.disk(500 * GIB):
            self.assertIn("이미 처리 결과가 있는 폴더", str(self.check(output_dir=str(used))["message"]))
        body = {"root": str(self.source), "mode": "fraud", "output_dir": str(used)}
        self.assertEqual(self.client.post("/api/runs", json=body).status_code, 409)

    def test_the_check_names_the_folder_and_leaves_nothing_behind(self) -> None:
        parent = output_dirs.user_documents_dir() / "RapidTriage"
        earlier = tree(parent)
        with self.disk(500 * GIB):
            default = self.check(mode="fraud", read_only=True)
            explicit = self.check(output_dir=str(self.base / "결과#1"))
        self.assertEqual(sorted(default), ["free_bytes", "level", "message", "output_dir", "total_bytes", "writable"])
        self.assertEqual(default["output_dir"], str(default_run_output_dir(self.source.resolve(), "fraud")))
        self.assertEqual(default["message"], f"{parent} 아래 새 폴더에 저장합니다. 남은 공간 500.0 GB, 권장 2.0 GB 이상.")
        self.assertEqual(explicit["message"], f"{self.base / '결과#1'}에 저장합니다. 남은 공간 500.0 GB, 권장 2.0 GB 이상.")
        self.assertEqual(tree(parent), earlier)
        self.assertEqual((default["level"], explicit["level"]), ("ok", "ok"))
        self.assertEqual(explicit["output_dir"], str(self.base / "결과#1"))
        self.assertEqual(self.check(output_dir=str(self.source / "out"))["level"], "block")
        self.assertEqual(self.check(output_dir="상대/경로")["level"], "block")
        self.assertEqual(tree(self.base), self.before)

    def test_a_missing_source_is_named(self) -> None:
        response = self.client.post("/api/run-output-check", json={"root": str(self.base / "없음")})
        self.assertEqual(response.status_code, 422)
        self.assertIn("증거 경로가 없습니다", response.json()["detail"])

    def test_starting_a_run_applies_the_same_block(self) -> None:
        body = {"root": str(self.source), "mode": "fraud", "output_dir": str(self.source / "out")}
        response = self.client.post("/api/runs", json=body)
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.json()["detail"], self.check(output_dir=body["output_dir"])["message"])
        response = self.client.post("/api/runs", json={**body, "allow_output_in_evidence": True, "read_only": True})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.store.list(), [])
        self.assertEqual(tree(self.base), self.before)

    def test_a_case_run_of_a_whole_drive_does_not_default_onto_the_drive(self) -> None:
        from rapidtriage.api.app.routes_cases.case_runs import _default_run_output_dir

        output = _default_run_output_dir({"case_number": "2026-1"}, {"evidence_number": "E1"}, "c", self.base.anchor, "fraud")
        self.assertEqual(Path(output).parent.parent, default_app_data_dir() / "runs")

    def test_a_case_db_of_a_newer_version_is_an_answer_not_a_crash(self) -> None:
        import sqlite3
        from contextlib import closing

        path = self.base / "cases.db"
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("CREATE TABLE schema_info (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            connection.execute("INSERT INTO schema_info VALUES ('schema_version', '99')")
            connection.commit()
        app = create_app(RunJobStore(), auth_token=TOKEN, cases_db_path=path)
        with TestClient(app, headers={"X-RapidTriage-Token": TOKEN}) as client:
            response = client.get("/api/cases")
        self.assertEqual(response.status_code, 422, response.text)
        self.assertIn("더 새로운 버전의 Rapid", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
