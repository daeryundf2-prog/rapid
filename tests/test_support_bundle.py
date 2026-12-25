"""Scrubbing and the ZIPs that leave this PC. Every name, address and token here is made up."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import logging
import os
import sqlite3
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage import cli
from rapidtriage.api.app import create_app
from rapidtriage.core import app_log
from rapidtriage.core.crash import export_crash_report_bundle, write_crash_report
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.redaction import Scrubber
from rapidtriage.core.run.progress import RUN_PROGRESS_FILE_NAME
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

PERSON = "독고가람"
EMAIL = "garam.dokgo@synthetic-mail.example"
TOKEN = "zQ7x_synth3tic-T0ken-9fK2mLw8Vb4RtYp1"
API_KEY = "sk-synthetic0123456789abcdef"
ADDRESS = "203.0.113.77"
FOLDER = "압수물 노트북"
FILE = "비밀 장부.xlsx"
CASE_NAME = "가상상사 횡령 의심"
PATH = f"C:\\Users\\{PERSON}\\Desktop\\{FOLDER}\\{FILE}"
PRIVATE = (PERSON, EMAIL, TOKEN, API_KEY, ADDRESS, "압수물", "비밀 장부", "장부.xlsx", CASE_NAME, "synthetic-mail")
RUN = "rapidtriage.core.jobs.store.execute_run_request"


def synthetic_error() -> Exception:
    """An exception naming everything private, with a cause whose message Python itself formats."""
    try:
        try:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", PATH)
        except FileNotFoundError as cause:
            raise RuntimeError(
                f"{PERSON} 파일 처리 실패: {PATH} ({EMAIL}) token={TOKEN} Authorization: Bearer {TOKEN} key {API_KEY} from {ADDRESS}"
            ) from cause
    except RuntimeError as exc:
        return exc


class ScrubTextTests(unittest.TestCase):
    def test_identifying_text_is_removed(self) -> None:
        for text, forbidden in {
            f"open {PATH}": (PERSON, "Desktop", "장부"),
            f"open '{PATH}' failed": (PERSON, "장부"),
            json.dumps({"path": PATH}, ensure_ascii=False): (PERSON, "장부"),
            "\\\\nas-synthetic\\공유\\증거.E01 없음": ("nas-synthetic", "공유", "증거"),
            "/home/synthuser/cases/내 문서.txt": ("synthuser", "문서"),
            "/Volumes/Synthetic Disk/a b/c": ("Synthetic", "a b"),
            "docs/가상 인물/보고서 최종.docx 없음": ("가상 인물", "최종"),
            "cannot parse 가상인물_이력서.hwp": ("가상인물", "이력서"),
            "cannot parse Synthetic_Plan2.docx": ("Synthetic_Plan2",),
            f"GET /api/runs/abc/files?q={PERSON}": (PERSON, "abc"),
            f"mail {EMAIL}, ip {ADDRESS}, v6 2001:db8::7": (EMAIL, ADDRESS, "2001:db8"),
            f"password: hunter2synthetic; X-RapidTriage-Token: {TOKEN}": ("hunter2synthetic", TOKEN),
            f"value {TOKEN} and {API_KEY}": (TOKEN, API_KEY),
            f"http://127.0.0.1:8765/#token={TOKEN}": (TOKEN,),
            "next=a%26token%3Dhunter2synthetic": ("hunter2synthetic",),
            "api_key%253Dhunter2synthetic password%3ahunter3synthetic": ("hunter2synthetic", "hunter3synthetic"),
            f"검토자: {PERSON}, 상태: 완료": (PERSON,),
            "KeyError: 'synthetic person'": ("synthetic person",),
        }.items():
            scrubbed = Scrubber().text(text)
            for value in forbidden:
                with self.subTest(text=text, value=value):
                    self.assertNotIn(value, scrubbed)

    def test_a_name_learned_from_a_path_is_removed_elsewhere_too(self) -> None:
        self.assertNotIn("synthuser9", Scrubber().text("C:\\Users\\synthuser9\\a.txt\nlogged in as synthuser9 now"))

    def test_what_support_needs_stays(self) -> None:
        for text in (
            "2026-12-22T10:11:12+0900 ERROR [123] rapidtriage.core.jobs: run 1a2b3c4d5e6f failed after 3/5 tasks",
            "rapidtriage/core/run/pipeline.py:33 KeyError: 'summary'",
            "RapidTriage 0.2.0 Windows-10-10.0.26300-SP0 127.0.0.1",
            "crash-20261222T010203Z-abcdef12 windows-signing-evidence-manifest-v1",
        ):
            self.assertEqual(Scrubber().text(text), text)

    def test_our_module_names_and_line_numbers_stay_in_a_traceback(self) -> None:
        import traceback

        from rapidtriage.core.jobs import read_output_json

        try:
            read_output_json(Path(PATH))
        except OSError as exc:
            text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        scrubbed = Scrubber().text(text)
        self.assertRegex(scrubbed, r'File "rapidtriage/core/jobs/output_cache\.py", line \d+, in read_output_json')
        self.assertIn("FileNotFoundError", scrubbed)
        self.assertNotIn(PERSON, scrubbed)
        self.assertNotIn(str(Path(__file__).resolve().parents[1]), scrubbed)

    def test_long_hostile_lines_are_scrubbed_in_bounded_time(self) -> None:
        started = time.perf_counter()
        for piece in ("x", "a/", "a\\b ", "'x ", "1:", "a@", "가나", "%20", "token"):
            Scrubber().text((piece * 20_000 + "\n") * 3)
        self.assertLess(time.perf_counter() - started, 20)


class BundleTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "state" / "runs.json"
        self.state.parent.mkdir()
        environment = mock.patch.dict(
            os.environ,
            {
                "RAPIDTRIAGE_LOG_DIR": str(self.base / "logs"),
                "RAPIDTRIAGE_CRASH_LOG_DIR": str(self.base / "crash"),
                "RAPIDTRIAGE_STATE_PATH": str(self.state),
            },
        )
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("RAPIDTRIAGE_CASES_DB", None)

    def fill_log_and_crash_reports(self) -> None:
        handler = app_log.BoundedFileHandler(app_log.log_file_path())
        logger = logging.getLogger("synthetic.bundle")
        logger.propagate = False
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        error = synthetic_error()
        logger.error("run failed for %s in case %s", PERSON, CASE_NAME, exc_info=(type(error), error, error.__traceback__))
        self.crash = write_crash_report(error, context={"path": "/api/runs/x", "reviewer": PERSON, "note": PATH, "auth_token": TOKEN})

    def assert_private_values_absent(self, archive: zipfile.ZipFile) -> None:
        for name in archive.namelist():
            text = name + archive.read(name).decode("utf-8")
            text += json.dumps(json.loads(text[len(name):]), ensure_ascii=False) if name.endswith(".json") else ""
            for value in (*PRIVATE, str(self.base), self.base.name):
                self.assertNotIn(value, text, name)

    def test_the_exported_crash_report_is_scrubbed_and_the_local_one_says_it_is_not(self) -> None:
        self.fill_log_and_crash_reports()
        local = json.loads(Path(self.crash["path"]).read_text(encoding="utf-8"))
        self.assertTrue(local["contains_original_text"])
        self.assertIn("원문 그대로", local["privacy_note"])
        self.assertIn(PERSON, local["exception"]["message"])
        exported = export_crash_report_bundle(self.crash["crash_id"])
        with zipfile.ZipFile(exported["bundle_path"]) as archive:
            self.assert_private_values_absent(archive)
            report = json.loads(archive.read(f"{self.crash['crash_id']}.json"))
        self.assertFalse(report["contains_original_text"])
        self.assertEqual(report["exception"]["type"], "RuntimeError")
        self.assertEqual({row["value_hash"] for row in report["crash_redaction_matrix"]["rows"]}, {"<값>"})

    def failed_run(self) -> tuple[RunJobStore, str]:
        evidence = self.base / FOLDER
        output = self.base / "out"
        evidence.mkdir()
        output.mkdir()
        task = {"id": "files", "label": "파일 인벤토리", "status": "failed", "message": f"{FILE} 실패", "artifact_count": 7,
                "output": {"path": PATH}}
        progress = {
            "status": "failed", "stage": "files", "run_root": str(evidence), "completed_count": 3,
            "error": {"stage": "files", "error_type": "RuntimeError", "message": str(synthetic_error())},
            "plan": {"outcome": "failed", "run_root": str(evidence),
                     "groups": [{"id": "files", "label": "파일 인벤토리", "status": "failed", "counts": {"total": 1}, "tasks": [task]}]},
        }
        (output / RUN_PROGRESS_FILE_NAME).write_text(json.dumps(progress, ensure_ascii=False), encoding="utf-8")
        store = RunJobStore(max_workers=1, state_path=self.state)
        self.addCleanup(store._executor.shutdown, wait=True)
        with mock.patch(RUN, side_effect=synthetic_error()):
            job = store.submit(RunRequest(root=str(evidence), mode="fraud", output_dir=str(output)), owner=PERSON)
            store.completion_future(job.run_id).exception(timeout=30)
        return store, job.run_id

    def check_bundle(self, archive: zipfile.ZipFile, *, with_steps: bool) -> None:
        self.assert_private_values_absent(archive)
        names = archive.namelist()
        self.assertIn(f"crash-reports/{self.crash['crash_id']}.json", names)
        log = archive.read("log.txt").decode("utf-8")
        self.assertIn("run failed for", log)
        self.assertIn("RuntimeError", log)
        self.assertIn("doctor", json.loads(archive.read("versions.json")))
        run = json.loads(archive.read("run.json"))
        task = run["plan"]["groups"][0]["tasks"][0]
        self.assertEqual((task["id"], task["status"], task["artifact_count"]), ("files", "failed", 7))
        self.assertEqual(run["progress"]["error"]["error_type"], "RuntimeError")
        self.assertEqual(bool(run["steps"]), with_steps)
        readme = archive.read("README.txt").decode("utf-8")
        for listed in ("versions.json", "log.txt", "crash-reports/", "run.json", "들어 있지 않은 것"):
            self.assertIn(listed, readme)

    def add_case(self) -> None:
        with contextlib.closing(sqlite3.connect(self.state.with_name("rapidtriage-cases.db"))) as connection:
            connection.execute("CREATE TABLE case_record (case_id TEXT, name TEXT, examiner TEXT, status TEXT)")
            connection.execute("INSERT INTO case_record VALUES ('CASE-1', ?, ?, 'failed')", (CASE_NAME, PERSON))
            connection.commit()

    def test_the_command_writes_a_scrubbed_bundle_for_a_run_folder(self) -> None:
        self.fill_log_and_crash_reports()
        self.failed_run()
        self.add_case()
        state = self.state.read_bytes()
        target = self.base / "bundle.zip"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["support-bundle", "--output", str(target), "--run", str(self.base / "out")]), 0)
        with zipfile.ZipFile(target) as archive:
            self.check_bundle(archive, with_steps=False)
        self.assertEqual(self.state.read_bytes(), state)

    def test_the_command_refuses_an_existing_file_the_evidence_folder_and_a_folder_that_is_no_run(self) -> None:
        self.failed_run()
        existing = self.base / "existing.zip"
        existing.write_bytes(b"keep")
        evidence = self.base / FOLDER
        for arguments in (
            ["--output", str(existing)],
            ["--output", str(evidence / "b.zip"), "--run", str(self.base / "out")],
            ["--output", str(self.base / "b.zip"), "--run", str(evidence)],
        ):
            with contextlib.redirect_stderr(io.StringIO()) as stderr, self.assertRaises(SystemExit):
                cli.main(["support-bundle", *arguments])
            self.assertRegex(stderr.getvalue(), "[가-힣]")
        self.assertEqual(existing.read_bytes(), b"keep")
        self.assertEqual(list(evidence.iterdir()), [])

    def test_a_full_disk_leaves_no_partial_bundle(self) -> None:
        target = self.base / "bundle.zip"
        stderr = io.StringIO()
        full = OSError(errno.ENOSPC, "synthetic")
        with mock.patch("rapidtriage.cli.support.os.replace", side_effect=full), contextlib.redirect_stderr(stderr):
            self.assertEqual(cli.main(["support-bundle", "--output", str(target)]), 1)
        self.assertIn("남은 공간이 부족", stderr.getvalue())
        self.assertEqual([path.name for path in self.base.iterdir() if "bundle" in path.name], [])

    def test_the_route_needs_the_token_and_returns_the_bundle(self) -> None:
        self.fill_log_and_crash_reports()
        store, run_id = self.failed_run()
        client = TestClient(create_app(store, auth_token=TOKEN))
        self.assertEqual(client.get("/api/support-bundle").status_code, 401)
        client.headers["X-RapidTriage-Token"] = TOKEN
        created = client.post("/api/cases", json={"name": CASE_NAME, "case_number": "SYN-1", "examiner": PERSON})
        self.assertLess(created.status_code, 300, created.text)
        self.assertEqual(client.get("/api/support-bundle", params={"run_id": "missing"}).status_code, 404)
        response = client.get("/api/support-bundle", params={"run_id": run_id})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "application/zip")
        self.assertIn("attachment", response.headers["content-disposition"])
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            self.check_bundle(archive, with_steps=True)
        with zipfile.ZipFile(io.BytesIO(client.get("/api/support-bundle").content)) as archive:
            self.assertNotIn("run.json", archive.namelist())


if __name__ == "__main__":
    unittest.main()
