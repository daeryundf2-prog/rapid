"""The app log file, the Korean failure explanations and where both surface. All data is synthetic."""

from __future__ import annotations

import contextlib
import errno
import io
import json
import logging
import logging.config
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage import cli
from rapidtriage.api.app import create_app
from rapidtriage.core import app_log, crash, failures
from rapidtriage.core.archive_image import extract_archive_image_to_directory
from rapidtriage.core.e01_extract_engine import (
    E01_EXTRACT_SPACE_RESERVE_ERROR,
    E01ExtractEngineError,
)
from rapidtriage.core.failures import explain_failure
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.run import RunModeError
from rapidtriage.core.run.input_preparation import (
    image_extract_reporter,
    prepare_run_input_root,
)
from rapidtriage.core.run.memory import MemoryCapExceeded
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

RUN = "rapidtriage.core.jobs.store.execute_run_request"


def windows_error(winerror: int, number: int, path: str = "D:/out/a.json") -> OSError:
    if os.name == "nt":
        return OSError(None, "synthetic", path, winerror)
    error = OSError(number, "synthetic", path)
    error.winerror = winerror
    return error


def raised_from(cause: BaseException) -> RunModeError:
    try:
        raise RunModeError("wrapped") from cause
    except RunModeError as exc:
        return exc


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def set_environment(self, **values: str) -> None:
        patcher = mock.patch.dict(os.environ, values)
        patcher.start()
        self.addCleanup(patcher.stop)

    def configure_log(self) -> Path:
        """This process's log file, as an app entry point sets it up; undone after the test."""
        self.set_environment(RAPIDTRIAGE_LOG_DIR=str(self.base / "logs"))
        root, package = logging.getLogger(), logging.getLogger("rapidtriage")
        handlers, level = list(root.handlers), package.level

        def restore() -> None:
            root.handlers[:] = handlers
            package.setLevel(level)

        self.addCleanup(restore)
        return app_log.configure_app_logging()


class LogFileTests(TempDirTestCase):
    def handler(self, **options: int) -> tuple[app_log.BoundedFileHandler, logging.Logger]:
        handler = app_log.BoundedFileHandler(self.base / "logs" / "rapidtriage.log", **options)
        logger = logging.getLogger(f"synthetic.{self.id()}")
        logger.setLevel(logging.INFO)
        logger.propagate = False
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        return handler, logger

    def test_size_and_number_of_files_stay_bounded(self) -> None:
        handler, logger = self.handler(max_bytes=2000, backups=2)
        for number in range(200):
            logger.info("기록 %03d %s", number, "x" * 60)
        files = sorted(path.name for path in handler.path.parent.iterdir())
        self.assertEqual(files, ["rapidtriage.log", "rapidtriage.log.1", "rapidtriage.log.2"])
        self.assertTrue(all(path.stat().st_size <= 2000 for path in handler.path.parent.iterdir()))
        self.assertIn("기록 199", handler.path.read_text(encoding="utf-8"))

    def test_one_huge_record_does_not_break_the_bound(self) -> None:
        handler, logger = self.handler(max_bytes=2000, backups=1)
        logger.info("시작%s끝", "가" * 10_000)
        self.assertLessEqual(handler.path.stat().st_size, 2000)
        self.assertIn("truncated", handler.path.read_text(encoding="utf-8", errors="replace"))

    def test_a_full_disk_never_reaches_the_caller_and_the_loss_is_reported_later(self) -> None:
        handler, logger = self.handler()
        with mock.patch.object(app_log.os, "open", side_effect=OSError(errno.ENOSPC, "synthetic")):
            logger.info("lost one")
            logger.info("lost two")
        logger.info("saved")
        text = handler.path.read_text(encoding="utf-8")
        self.assertIn("(2 earlier log records could not be written)", text)
        self.assertNotIn("lost", text)

    def test_a_file_another_program_holds_is_not_rotated_and_not_unbounded(self) -> None:
        handler, logger = self.handler(max_bytes=1000, backups=1)
        with mock.patch.object(app_log.os, "replace", side_effect=windows_error(32, errno.EACCES)):
            for _ in range(100):
                logger.info("x" * 100)
        self.assertLessEqual(handler.path.stat().st_size, 2000)
        self.assertGreater(handler.dropped, 0)

    def test_the_session_token_is_never_written(self) -> None:
        self.set_environment(RAPIDTRIAGE_AUTH_TOKEN="synthetic-session-token-1")
        handler, logger = self.handler()
        logger.info("open http://127.0.0.1:8765/#token=%s", "synthetic-session-token-1")
        self.assertNotIn("synthetic-session-token-1", handler.path.read_text(encoding="utf-8"))

    def test_uvicorn_errors_reach_the_file_and_access_lines_do_not(self) -> None:
        from uvicorn.config import LOGGING_CONFIG

        path = self.base / "logs" / "rapidtriage.log"
        before = json.dumps(LOGGING_CONFIG)
        loggers = [logging.getLogger(name) for name in ("uvicorn", "uvicorn.error", "uvicorn.access")]
        saved = [(logger, list(logger.handlers), logger.level, logger.propagate) for logger in loggers]
        try:
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                logging.config.dictConfig(app_log.uvicorn_log_config(LOGGING_CONFIG, path))
                logging.getLogger("uvicorn.error").error("synthetic bind failure")
                logging.getLogger("uvicorn.access").info(
                    '%s - "%s %s HTTP/%s" %d', "127.0.0.1:1", "GET", "/api/synthetic", "1.1", 200
                )
        finally:
            for logger, handlers, level, propagate in saved:
                logger.handlers[:], logger.level, logger.propagate = handlers, level, propagate
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count("synthetic bind failure"), 1)
        self.assertNotIn("/api/synthetic", text)
        self.assertEqual(json.dumps(LOGGING_CONFIG), before)

    def test_only_the_app_entry_point_creates_the_file(self) -> None:
        environment = {**os.environ, "RAPIDTRIAGE_LOG_DIR": str(self.base / "logs"), "RAPIDTRIAGE_TELEMETRY": "off"}
        code = (
            "import logging, sys, rapidtriage.cli as cli\n"
            "cli.HANDLERS['doctor'] = lambda *a: 1 / 0\n"
            "try: getattr(cli, sys.argv[1])(['doctor'])\n"
            "except ZeroDivisionError: pass\n"
        )
        for entry, written in (("main", False), ("app_main", True)):
            subprocess.run([sys.executable, "-c", code, entry], env=environment, check=True, capture_output=True, timeout=120)
            self.assertEqual((self.base / "logs").exists(), written, entry)
        self.assertIn("ZeroDivisionError", (self.base / "logs" / "rapidtriage.log").read_text(encoding="utf-8"))


class ExplainFailureTests(TempDirTestCase):
    def test_each_condition_is_recognised_by_its_number_or_type(self) -> None:
        missing_drive = next(f"{letter}:/case" for letter in "QRSTUVWXYZ" if not Path(f"{letter}:/").exists())
        capped = MemoryCapExceeded("cap", stage="files", row={})
        cases = {
            "enospc": (OSError(errno.ENOSPC, "synthetic"), failures.DISK_FULL),
            "win112": (windows_error(112, errno.ENOSPC), failures.DISK_FULL),
            "win39": (windows_error(39, errno.EINVAL), failures.DISK_FULL),
            "win5": (windows_error(5, errno.EACCES), failures.ACCESS_DENIED),
            "eacces": (PermissionError(errno.EACCES, "synthetic"), failures.ACCESS_DENIED),
            "win19": (windows_error(19, errno.EACCES), failures.WRITE_PROTECTED),
            "erofs": (OSError(errno.EROFS, "synthetic"), failures.WRITE_PROTECTED),
            "win21": (windows_error(21, errno.EACCES), failures.DRIVE_MISSING),
            "win1167": (windows_error(1167, errno.EINVAL), failures.DRIVE_MISSING),
            "win206": (windows_error(206, errno.ENOENT), failures.PATH_TOO_LONG),
            "enametoolong": (OSError(errno.ENAMETOOLONG, "synthetic"), failures.PATH_TOO_LONG),
            "win32": (windows_error(32, errno.EACCES), failures.FILE_LOCKED),
            "win33": (windows_error(33, errno.EACCES), failures.FILE_LOCKED),
            "cap": (capped, failures.MEMORY_CAP),
            "memory": (MemoryError(), failures.OUT_OF_MEMORY),
            "module": (ModuleNotFoundError("synthetic", name="pyewf"), failures.MISSING_TOOL),
            "wrapped": (raised_from(windows_error(32, errno.EACCES)), failures.FILE_LOCKED),
            "bug": (RuntimeError("disk full access denied database is malformed"), failures.UNKNOWN),
        }
        if os.name == "nt":
            cases["drive"] = (windows_error(3, errno.ENOENT, missing_drive), failures.DRIVE_MISSING)
            cases["long"] = (windows_error(3, errno.ENOENT, "C:/" + "a" * 280), failures.PATH_TOO_LONG)
        for name, (error, code) in cases.items():
            with self.subTest(name):
                failure = explain_failure(error)
                self.assertEqual(failure["code"], code)
                self.assertRegex(failure["cause"], "[가-힣]")
                self.assertRegex(failure["action"], "[가-힣]")

    def test_real_errors_of_a_damaged_database_and_a_missing_program(self) -> None:
        damaged = self.base / "case.db"
        damaged.write_bytes(b"not a database" * 100)
        connection = sqlite3.connect(damaged)
        self.addCleanup(connection.close)
        with self.assertRaises(sqlite3.DatabaseError) as raised:
            connection.execute("SELECT * FROM sqlite_master")
        self.assertEqual(explain_failure(raised.exception)["code"], failures.DATABASE_DAMAGED)
        code = None
        try:
            subprocess.run(["rapidtriage-synthetic-missing-tool"], check=False)
        except FileNotFoundError as exc:
            code = explain_failure(exc)["code"]
        self.assertEqual(code, failures.MISSING_TOOL)

    def test_a_missing_image_tool_is_named(self) -> None:
        image = self.base / "synthetic.iso"
        image.write_bytes(b"synthetic")
        with self.assertRaises(RuntimeError) as raised:
            extract_archive_image_to_directory(image, self.base / "stage", tool_resolver=lambda _tool: None)
        failure = explain_failure(raised_from(raised.exception))
        self.assertEqual(failure["code"], failures.MISSING_TOOL)
        self.assertIn("7z", failure["cause"])

    def test_an_error_raised_while_handling_a_harmless_one_is_not_blamed_on_it(self) -> None:
        def fail(first: BaseException) -> BaseException:
            try:
                try:
                    raise first
                except type(first):
                    raise RuntimeError("synthetic bug")
            except RuntimeError as exc:
                return exc

        self.assertEqual(explain_failure(fail(FileNotFoundError(errno.ENOENT, "x")))["code"], failures.UNKNOWN)
        self.assertEqual(explain_failure(fail(OSError(errno.ENOSPC, "x")))["code"], failures.DISK_FULL)

    def test_an_unknown_failure_names_the_log_file(self) -> None:
        log = self.configure_log()
        self.assertIn(str(log), explain_failure(RuntimeError("synthetic"))["action"])


class FailedRunTests(TempDirTestCase):
    def test_a_failed_run_keeps_its_explanation_and_the_log_gets_the_traceback(self) -> None:
        log = self.configure_log()
        state = self.base / "state" / "runs.json"
        store = RunJobStore(max_workers=1, state_path=state)
        self.addCleanup(store._executor.shutdown, wait=True)
        with mock.patch(RUN, side_effect=windows_error(112, errno.ENOSPC)):
            job = store.submit(RunRequest(root=str(self.base), mode="fraud", output_dir=str(self.base / "out")))
            with self.assertRaises(OSError):
                store.completion_future(job.run_id).result(timeout=30)
        client = TestClient(create_app(store, require_auth=False))
        payload = client.get(f"/api/runs/{job.run_id}").json()
        self.assertEqual(payload["status"], "failed")
        self.assertEqual(payload["failure"]["code"], failures.DISK_FULL)
        reopened = RunJobStore(state_path=state)
        self.addCleanup(reopened._executor.shutdown, wait=True)
        self.assertEqual(reopened.get(job.run_id).failure, payload["failure"])
        text = log.read_text(encoding="utf-8")
        self.assertIn("Traceback (most recent call last)", text)
        self.assertIn("execute_run_request", text)

    def test_an_image_taken_out_only_in_part_names_the_full_drive(self) -> None:
        shown: dict[str, str] = {}
        progress = mock.Mock(task_set_message=lambda _task, message, rows: shown.update(message=message))
        report = image_extract_reporter(progress)
        report({"files": 398, "bytes": 1 << 28, "disk_space_skips": 80811})
        report.flush()
        failure = failures.partial_result_failure([{"id": "image-extract", "status": "partial", **shown}])
        self.assertIn("80,811개", failure["cause"])
        self.assertIn("남은 공간이 모자라", failure["cause"])

    def test_an_image_that_does_not_fit_on_the_drive_fails_as_a_full_drive(self) -> None:
        image = self.base / "disk.E01"
        image.write_bytes(b"synthetic")
        full = E01ExtractEngineError("synthetic", reason=f"{E01_EXTRACT_SPACE_RESERVE_ERROR}: synthetic")
        with (
            mock.patch("rapidtriage.core.e01.extraction.native_e01_available", return_value=True),
            mock.patch("rapidtriage.core.e01_native.extract_e01_native", side_effect=full),
            mock.patch("rapidtriage.core.e01.extraction.extract_e01_external") as external,
            self.assertRaises(RunModeError) as raised,
        ):
            prepare_run_input_root(image, input_kind=None, output_dir=self.base / "out")
        self.assertEqual(explain_failure(raised.exception)["code"], failures.DISK_FULL)
        self.assertIn("남은 공간이 부족합니다", str(raised.exception))
        external.assert_not_called()

    def run_command(self, error: BaseException) -> tuple[int, str]:
        self.set_environment(RAPIDTRIAGE_TELEMETRY="off")
        self.configure_log()
        evidence = self.base / "evidence"
        evidence.mkdir(exist_ok=True)
        stderr = io.StringIO()
        arguments = ["run", str(evidence), "--mode", "fraud", "--output-dir", str(self.base / "out")]
        with mock.patch("rapidtriage.cli.runops.run_triage_mode", side_effect=error), contextlib.redirect_stderr(stderr):
            try:
                status = cli.app_main(arguments)
            except SystemExit as exc:
                status = exc.code
        return status, stderr.getvalue()

    def test_the_run_command_explains_instead_of_printing_a_traceback(self) -> None:
        log = self.configure_log()
        status, output = self.run_command(windows_error(32, errno.EACCES))
        self.assertEqual(status, 1)
        self.assertIn("원인: 다른 프로그램이 파일을 사용하고 있습니다.", output)
        self.assertIn("조치: ", output)
        self.assertIn(str(log), output)
        self.assertNotIn("Traceback", output)
        self.assertIn("Traceback", log.read_text(encoding="utf-8"))

    def test_the_traceback_is_shown_when_the_log_cannot_take_it(self) -> None:
        with mock.patch.object(app_log.BoundedFileHandler, "_write", side_effect=OSError(errno.ENOSPC, "synthetic")):
            status, output = self.run_command(windows_error(32, errno.EACCES))
        self.assertEqual(status, 1)
        self.assertIn("Traceback", output)
        self.assertNotIn("자세한 기록", output)

    def test_a_reached_memory_cap_is_explained_and_a_wrong_option_is_not_called_a_failure(self) -> None:
        status, output = self.run_command(MemoryCapExceeded("cap", stage="files", row={}))
        self.assertEqual(status, 2)
        self.assertIn("메모리 상한", output)
        status, output = self.run_command(RunModeError("synthetic option problem"))
        self.assertEqual(status, 2)
        self.assertIn("synthetic option problem", output)
        self.assertNotIn("원인:", output)


class InternalErrorResponseTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.set_environment(RAPIDTRIAGE_CRASH_LOG_DIR=str(self.base / "crash"))
        app = create_app(RunJobStore(), require_auth=False)

        @app.get("/api/synthetic-failure")
        def synthetic_failure() -> None:
            raise OSError(errno.ENOSPC, "synthetic")

        app.router.routes.insert(0, app.router.routes.pop())
        self.client = TestClient(app)

    def test_the_answer_is_korean_and_carries_the_saved_report_number(self) -> None:
        response = self.client.get("/api/synthetic-failure")
        self.assertEqual(response.status_code, 500)
        body = response.json()
        self.assertEqual(body["failure"]["code"], failures.DISK_FULL)
        self.assertIn(body["failure"]["cause"], body["detail"])
        self.assertIn(body["crash_id"], body["detail"])
        self.assertTrue((self.base / "crash" / f"{body['crash_id']}.json").is_file())

    def test_a_report_that_cannot_be_saved_does_not_mask_the_answer(self) -> None:
        log = self.configure_log()
        with mock.patch.object(crash, "_write_private_text", side_effect=OSError(errno.ENOSPC, "synthetic")):
            response = self.client.get("/api/synthetic-failure")
        self.assertEqual(response.status_code, 500)
        body = response.json()
        self.assertFalse(body["crash_report_saved"])
        self.assertIn("오류 보고서는 저장하지 못했습니다", body["detail"])
        self.assertIn(body["crash_id"], log.read_text(encoding="utf-8"))

    def test_a_half_written_report_is_removed(self) -> None:
        class FullDisk(io.StringIO):
            def write(self, _text: str) -> int:
                raise OSError(errno.ENOSPC, "synthetic")

        def full_disk(descriptor: int, *_args: object, **_kwargs: object) -> io.StringIO:
            os.close(descriptor)
            return FullDisk()

        with mock.patch.object(crash.os, "fdopen", full_disk), self.assertRaises(OSError):
            crash.write_crash_report(RuntimeError("synthetic"))
        self.assertEqual(list((self.base / "crash").glob("*.json")), [])


if __name__ == "__main__":
    unittest.main()
