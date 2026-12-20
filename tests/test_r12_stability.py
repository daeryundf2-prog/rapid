"""Round-12 stability regressions: atomic run cancel, visible hash and SQLite parse failures."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import _shared
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from rapidtriage.core.jobs import RunControlConflict, RunJob, RunJobStore, RunRequest
from rapidtriage.core.run.plan import ControlFileError, build_run_plan
from rapidtriage.core.run.progress import RunProgress

SAFARI = ("Library", "Safari", "History.db")
QUARANTINE = ("Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2")
TCC = ("Library", "Application Support", "com.apple.TCC", "TCC.db")


class CancelLeavesStateUnchangedOnRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        base = Path(self._tmp.name)
        self.output_dir = base / "out"
        self.state_path = base / "state" / "runs.json"
        self.store = RunJobStore(state_path=self.state_path)
        request = RunRequest(root=str(base), mode="hacking", output_dir=str(self.output_dir))
        self.store._jobs["r"] = RunJob(run_id="r", request=request, status="running")
        with self.store._lock:
            self.store._write_state_locked()
        self.persisted = self.state_path.read_bytes()
        self.transitions = list(self.store.get("r").transition_log)

    def assert_unchanged(self) -> None:
        job = self.store.get("r")
        self.assertFalse(job.cancellation_requested)
        self.assertEqual(job.transition_log, self.transitions)
        self.assertEqual(self.state_path.read_bytes(), self.persisted)
        self.assertFalse(RunJobStore(state_path=self.state_path).get("r").cancellation_requested)

    def test_control_file_error_records_no_cancel_request(self) -> None:
        failure = ControlFileError("실행 제어 파일이 잠겨 있습니다")
        with mock.patch("rapidtriage.core.jobs.append_control_request", side_effect=failure):
            with self.assertRaises(RunControlConflict):
                self.store.cancel("r", by="analyst")
        self.assert_unchanged()

    def test_report_started_records_no_cancel_request(self) -> None:
        progress = RunProgress(self.output_dir, heartbeat_interval=0)
        progress.start(stage="prepare")
        self.addCleanup(progress.finish)
        plan = build_run_plan(mode="hacking")
        for group in plan["groups"]:
            for task in group["tasks"]:
                if task["status"] == "queued" and task["id"] != "report":
                    task["status"] = "completed"
        progress.set_plan(plan)
        progress.begin_stage("report")
        with self.assertRaises(RunControlConflict):
            self.store.cancel("r")
        self.assert_unchanged()


class FileHashesFailureIsVisibleTests(unittest.TestCase):
    def test_unreadable_source_carries_a_hash_failure_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.bin"
            path.write_bytes(b"evidence")
            with mock.patch.object(Path, "open", side_effect=PermissionError(13, "Permission denied")):
                hashes = _shared.file_hashes(path)
        self.assertNotIn("sha256", hashes)
        self.assertEqual(hashes["hash_status"], "unreadable")
        self.assertIn("PermissionError", hashes["hash_error"])

    def test_a_recorded_hash_failure_is_not_a_hash_for_review_or_report_checks(self) -> None:
        from rapidtriage.core.case_db.audit_trail import (
            build_report_item_validation_assessment,
        )
        from rapidtriage.core.case_db.search import build_review_priority

        failed = _shared.file_hashes(Path(self.enterContext(tempfile.TemporaryDirectory())) / "missing.bin")
        assessment = build_report_item_validation_assessment({"source_reference": {"source_hashes": failed}})
        self.assertIn("source-hash-not-present-in-record", assessment["warnings"])
        priority = build_review_priority({"title": "t", "metadata": {"source_hashes": failed}}, [])
        self.assertNotIn("hash-backed source reference", priority["reasons"])
        hashed = build_review_priority({"title": "t", "metadata": {"source_hashes": {"sha256": "ab" * 32}}}, [])
        self.assertIn("hash-backed source reference", hashed["reasons"])

    def test_macos_quarantine_row_records_the_hash_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root.joinpath("Users", "alice", *QUARANTINE)
            path.parent.mkdir(parents=True)
            connection = sqlite3.connect(path)
            try:
                connection.execute("CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT,"
                                   " LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT)")
                connection.execute("INSERT INTO LSQuarantineEvent VALUES (735000060.0, 'Safari', 'https://example.test/a.zip',"
                                   " 'https://example.test', 'example.test')")
                connection.commit()
            finally:
                connection.close()
            real_open = Path.open
            refused: list[Path] = []

            def refuse_first_read(self: Path, *args: object, **kwargs: object):
                # WHY: file_hashes is the first reader of this file; the SQLite snapshot after it still reads it.
                if self == path and not refused:
                    refused.append(self)
                    raise PermissionError(13, "Permission denied")
                return real_open(self, *args, **kwargs)

            with mock.patch.object(Path, "open", refuse_first_read):
                records = list(MacOsSystemArtifactsProvider().collect(root))
        self.assertEqual(refused, [path])
        quarantine = [record for record in records if record.artifact_type == "macos-quarantine-event"]
        self.assertEqual(len(quarantine), 1)
        self.assertEqual(quarantine[0].details["source_hashes"]["hash_status"], "unreadable")


def write_empty_databases(user_root: Path) -> None:
    schemas = {
        SAFARI: (
            "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, title TEXT)",
            "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL)",
        ),
        QUARANTINE: (
            "CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT,"
            " LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT)",
        ),
        TCC: ("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER, last_modified INTEGER)",),
    }
    for parts, statements in schemas.items():
        path = user_root.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            for statement in statements:
                connection.execute(statement)
            connection.commit()
        finally:
            connection.close()


class MacOsSqliteParseFailureIsVisibleTests(unittest.TestCase):
    def test_corrupt_databases_emit_a_parser_error_row_each(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            user_root = root / "Users" / "alice"
            corrupt = [user_root.joinpath(*parts) for parts in (SAFARI, QUARANTINE, TCC)]
            for path in corrupt:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
            records = list(MacOsSystemArtifactsProvider().collect(root))
        errors = {
            record.path: record.details
            for record in records
            if record.artifact_type == "collection-error" and record.details.get("parser_error") is True
        }
        self.assertEqual(set(errors), {str(path.absolute()) for path in corrupt})
        for details in errors.values():
            self.assertEqual(details["reason"], "corrupt")
            self.assertEqual(details["error_type"], "DatabaseError")
        self.assertEqual(
            {details["parser"] for details in errors.values()},
            {"macos-safari-history", "macos-quarantine-events", "macos-tcc-db"},
        )

    def test_valid_empty_databases_yield_no_rows_and_no_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_empty_databases(root / "Users" / "alice")
            records = list(MacOsSystemArtifactsProvider().collect(root))
        types = {record.artifact_type for record in records}
        self.assertNotIn("collection-error", types)
        self.assertNotIn("macos-quarantine-event", types)
        self.assertNotIn("macos-tcc-permission", types)
        self.assertNotIn("macos-browser-history-downloads", types)


if __name__ == "__main__":
    unittest.main()
