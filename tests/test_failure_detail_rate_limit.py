"""A burst of transient 503s does not push a real crash report out of the crash-report folder.

WHY (round-15 review): every 503 wrote a crash report, and the folder keeps the newest 200; a busy
case DB answering 300 requests evicted the one report that explained a real failure.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

HAS_FASTAPI = True
try:
    from rapidtriage.api.app import helpers
except ModuleNotFoundError:  # pragma: no cover - optional dependency
    HAS_FASTAPI = False

from rapidtriage.core.crash import MAX_CRASH_REPORTS
from rapidtriage.core.file_lock import FileLockTimeout


@unittest.skipUnless(HAS_FASTAPI, "fastapi not installed")
class FailureDetailTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.crash_dir = Path(temp.name)
        patcher = mock.patch.dict(os.environ, {"RAPIDTRIAGE_CRASH_LOG_DIR": temp.name})
        patcher.start()
        self.addCleanup(patcher.stop)
        for state in (helpers._transient_windows, helpers._recent_crash_reports):
            state.clear()
            self.addCleanup(state.clear)

    def reports(self) -> list[str]:
        return sorted(path.stem for path in self.crash_dir.glob("crash-*.json"))

    def test_three_hundred_busy_503s_keep_the_real_crash_report(self) -> None:
        real = helpers.failure_detail(sqlite3.DatabaseError("database disk image is malformed"), "읽지 못했습니다.", route="review-map")
        crash_id = real.rsplit("오류 기록 ", 1)[1].rstrip(")")
        with self.assertLogs(helpers.LOGGER, "WARNING") as logs:
            details = [
                helpers.failure_detail(sqlite3.OperationalError("database is locked"), "읽지 못했습니다.", route="review-map")
                for _ in range(MAX_CRASH_REPORTS + 100)
            ]
        self.assertEqual(self.reports(), [crash_id])
        # WHY: the examiner gets a retry hint and an error number, never the SQLite text.
        self.assertRegex(details[0], r"잠시 뒤 다시 시도하세요\. \(오류 번호 busy-[0-9a-f]{8}\)$")
        self.assertNotIn("database is locked", details[0])
        # WHY: one log line per route and kind per window, naming the number the examiner was shown for the verdict list.
        self.assertEqual(len(logs.output), 1)
        self.assertEqual(len(set(details)), 1)
        self.assertIn(details[0].rsplit("오류 번호 ", 1)[1].rstrip(")"), logs.output[0])

    def test_a_lock_wait_that_timed_out_is_transient(self) -> None:
        detail = helpers.failure_detail(FileLockTimeout("held"), "잠금을 얻지 못했습니다.", route="case-json-lock")
        self.assertIn("오류 번호 busy-", detail)
        self.assertEqual(self.reports(), [])

    def test_the_same_real_failure_repeated_reuses_one_crash_report(self) -> None:
        failure = sqlite3.DatabaseError("database disk image is malformed")
        details = {helpers.failure_detail(failure, "읽지 못했습니다.", route="review-map") for _ in range(5)}
        self.assertEqual(len(details), 1)
        self.assertEqual(len(self.reports()), 1)
        other = helpers.failure_detail(sqlite3.DatabaseError("file is not a database"), "읽지 못했습니다.", route="review-map")
        self.assertNotIn(other, details)
        self.assertEqual(len(self.reports()), 2)


if __name__ == "__main__":
    unittest.main()
