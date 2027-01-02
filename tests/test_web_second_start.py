"""Starting ``rapidtriage web`` twice, with real processes on a real port and a stand-in browser that records its URL."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import instance

START_SECONDS = 120
LAUNCHER = """
import os, sys, webbrowser
def record(url, *args, **kwargs):
    with open(os.environ["SYNTHETIC_BROWSER_LOG"], "a", encoding="utf-8") as stream:
        stream.write(url + "\\n")
    return True
webbrowser.open = record
from rapidtriage.cli import app_main
raise SystemExit(app_main(["web", "--port", sys.argv[1]]))
"""


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class SecondStartTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.state = self.base / "state" / "runs.json"
        self.state.parent.mkdir()
        self.browser = self.base / "browser.txt"
        self.port = free_port()
        self.environment = {
            **{key: value for key, value in os.environ.items() if not key.startswith("RAPIDTRIAGE_")},
            "RAPIDTRIAGE_STATE_PATH": str(self.state),
            "RAPIDTRIAGE_LOG_DIR": str(self.base / "logs"),
            "RAPIDTRIAGE_CRASH_LOG_DIR": str(self.base / "crash"),
            "RAPIDTRIAGE_TELEMETRY": "off",
            "SYNTHETIC_BROWSER_LOG": str(self.browser),
            "PYTHONIOENCODING": "utf-8",
        }

    def start(self, port: int | None = None) -> subprocess.Popen[bytes]:
        output = (self.base / f"output-{time.monotonic_ns()}.txt").open("w+b")
        self.addCleanup(output.close)
        process = subprocess.Popen(
            [sys.executable, "-c", LAUNCHER, str(port or self.port)],
            env=self.environment, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        )
        process.output = output
        self.addCleanup(process.wait, 30)
        self.addCleanup(process.kill)
        return process

    def output(self, process: subprocess.Popen[bytes]) -> str:
        process.output.seek(0)
        return process.output.read().decode("utf-8")

    def opened(self) -> list[str]:
        return self.browser.read_text(encoding="utf-8").splitlines() if self.browser.exists() else []

    def wait_until_opened(self, *processes: subprocess.Popen[bytes]) -> None:
        deadline = time.monotonic() + START_SECONDS
        while not self.opened():
            if time.monotonic() > deadline or all(process.poll() is not None for process in processes):
                self.fail("\n".join(self.output(process) for process in processes))
            time.sleep(0.1)

    def test_a_second_start_changes_nothing_and_says_what_to_do(self) -> None:
        first = self.start()
        self.wait_until_opened(first)
        (url,) = self.opened()
        token = re.fullmatch(rf"http://127\.0\.0\.1:{self.port}/#token=(\S+)", url).group(1)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        connection.request("GET", "/api/runs", headers={"X-RapidTriage-Token": token})
        self.assertEqual(connection.getresponse().status, 200)
        connection.close()
        running = {"run_id": "live", "status": "running", "request": {"root": "x", "mode": "fraud"}}
        self.state.write_text(json.dumps({"runs": [running]}), encoding="utf-8")
        saved = self.state.read_bytes()

        second = self.start()
        self.assertEqual(second.wait(START_SECONDS), 1, self.output(second))
        text = self.output(second)
        self.assertIn("이미 실행 중입니다", text)
        self.assertNotRegex(text, r"#token=\w")
        self.assertNotIn("Traceback", text)
        self.assertEqual(self.opened(), [url])
        self.assertEqual(self.state.read_bytes(), saved)
        self.assertIsNone(first.poll())

        kept = [path for path in self.base.rglob("*") if path.is_file() and path != self.browser and not path.name.startswith("output-")]
        self.assertTrue(any(path.name == "rapidtriage.log" for path in kept))
        for path in kept:
            if path.suffix != ".lock":
                self.assertNotIn(token.encode(), path.read_bytes(), path.name)

    def test_a_second_start_on_another_port_leaves_the_run_list_alone(self) -> None:
        first = self.start()
        self.wait_until_opened(first)
        running = {"run_id": "live", "status": "running", "request": {"root": "x", "mode": "fraud"}}
        self.state.write_text(json.dumps({"runs": [running]}), encoding="utf-8")
        saved = self.state.read_bytes()

        second = self.start(free_port())

        self.assertEqual(second.wait(START_SECONDS), 1, self.output(second))
        text = self.output(second)
        self.assertIn(f"이미 실행 중입니다: http://127.0.0.1:{self.port}", text)
        self.assertIn("RAPIDTRIAGE_STATE_PATH", text)
        self.assertEqual(self.state.read_bytes(), saved)
        self.assertEqual(len(self.opened()), 1)

    def test_the_advice_for_a_second_server_works(self) -> None:
        def claim(state: Path):
            environment = mock.patch.dict(os.environ, {"RAPIDTRIAGE_STATE_PATH": str(state)})
            return environment, instance.claimed_address("127.0.0.1", free_port())

        first, running = claim(self.state)
        with first, running, mock.patch.object(instance, "RUN_LIST_WAIT_SECONDS", 0.0):
            same_folder, refused = claim(self.state.with_name("other.json"))
            with same_folder, self.assertRaises(instance.ServerAlreadyRunning) as caught, refused:
                pass
            self.assertIn("다른 폴더의 목록 파일을 지정하세요", str(caught.exception))
            self.assertIn(str(self.state.parent), str(caught.exception))
            other_folder, accepted = claim(self.base / "second" / "runs.json")
            with other_folder, accepted:
                pass

    def test_a_sharing_violation_cannot_let_a_second_server_open_the_run_list(self) -> None:
        lock = self.state.with_name(instance.RUN_LIST_LOCK_NAME)
        busy = PermissionError(13, "공유 위반", str(lock))
        busy.winerror = 32
        with (
            mock.patch.dict(os.environ, {"RAPIDTRIAGE_STATE_PATH": str(self.state)}),
            instance._claimed_run_list("http://127.0.0.1:8765"),
            mock.patch.object(instance, "try_lock_file", side_effect=busy),
            mock.patch.object(instance, "RUN_LIST_WAIT_SECONDS", 0.0),
            self.assertRaises(PermissionError),
            instance._claimed_run_list("http://127.0.0.1:8766"),
        ):
            self.fail("Opening the run list would mark live jobs as interrupted")

    def test_a_double_click_starts_one_server(self) -> None:
        both = [self.start(), self.start()]
        self.wait_until_opened(*both)
        deadline = time.monotonic() + START_SECONDS
        while all(process.poll() is None for process in both) and time.monotonic() < deadline:
            time.sleep(0.1)
        ended = [process for process in both if process.poll() is not None]
        self.assertEqual(len(ended), 1)
        self.assertEqual(ended[0].returncode, 1)
        self.assertIn("이미 실행 중입니다", self.output(ended[0]))
        self.assertEqual(len(self.opened()), 1)

    def test_a_port_held_by_another_program_is_named(self) -> None:
        with socket.socket() as other:
            other.bind(("127.0.0.1", self.port))
            other.listen()
            process = self.start()
            self.assertEqual(process.wait(START_SECONDS), 1, self.output(process))
        self.assertIn(f"포트 {self.port}번을 사용할 수 없어", self.output(process))
        self.assertEqual(self.opened(), [])
        self.assertFalse(self.state.exists())


if __name__ == "__main__":
    unittest.main()
