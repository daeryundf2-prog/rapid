"""The metadata of one file does not name files of another case the same server hashed."""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.artifacts.windows.system.app_activity import (
    collect_activity_notification_uwp_artifacts,
)
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.helpers import normalize_path_for_db
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.extraction_failures import E01_STAGE_STATUS_NAME
from rapidtriage.core.extraction_failures.existing_listing import (
    EXISTING_FILE_LOG_VERSION,
    existing_log_path,
)
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "source-metadata-scope-test-token"


class SourceMetadataScopeTests(unittest.TestCase):
    def test_source_metadata_names_no_file_of_another_case(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        evidence, output, other = base / "evidence", base / "out", base / "other"
        evidence.mkdir()
        output.mkdir()
        (evidence / "memo.txt").write_text("memo", encoding="utf-8")
        summary = {"root": str(evidence), "output_dir": str(output), "mode": "fraud", "outputs": {}}
        (output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(output).run_id
        other.mkdir()
        for number in range(2):
            (other / f"other-case-secret-{number}.txt").write_text("same bytes", encoding="utf-8")
        self.assertIn("other-case-secret", json.dumps(run_files_scan(other, categories=["documents"])["hash_cache_manifest"]))
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        answer = client.get(f"/api/runs/{run_id}/source-metadata", params={"path": str(evidence / "memo.txt"), "hash": True})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertNotIn("other-case-secret", answer.text)

    def test_a_database_without_a_file_extension_opens_as_a_database(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        evidence, output = base / "evidence", base / "out"
        evidence.mkdir()
        output.mkdir()
        with closing(sqlite3.connect(evidence / "Cookies")) as connection, connection:
            connection.execute("CREATE TABLE cookies (host_key TEXT)")
            connection.execute("INSERT INTO cookies VALUES ('example.com')")
        (evidence / "notes").write_text("SQLite format 3 is a file format", encoding="utf-8")
        summary = {"root": str(evidence), "output_dir": str(output), "mode": "fraud", "outputs": {}}
        (output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(output).run_id
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        for name, database in (("Cookies", True), ("notes", False)):
            answer = client.get(f"/api/runs/{run_id}/source-preview", params={"path": str(evidence / name)})
            self.assertEqual((answer.status_code, answer.json()["preview_type"] == "sqlite"), (200, database), name)

    def test_a_copy_taken_out_of_the_evidence_never_shows_the_time_of_the_copying(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        output = Path(temp.name).resolve() / "out"
        stage = output / "_e01" / "fs"
        (stage / "Users" / "unlisted").mkdir(parents=True)
        listed = {"output_path": "Users", "folder": True, "record": 1, "created": "2018-03-26T01:00:00+00:00", "modified": "2018-03-28T01:00:00+00:00"}
        log = existing_log_path(stage.parent)
        log.parent.mkdir()
        log.write_text(f"{json.dumps({'log': EXISTING_FILE_LOG_VERSION})}\n{json.dumps(listed)}\n", encoding="utf-8")
        (stage.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
        for name in ("memo.txt", "not-in-db.txt", "from-a-stick.txt"):
            (stage / "Users" / name).write_text("memo", encoding="utf-8")
        summary = {
            "root": str(stage), "output_dir": str(output), "mode": "fraud", "outputs": {},
            "source": {"source_path": str(output.parent / "disk.E01"), "stage_dir": str(stage.parent)},
        }
        (output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        store = RunJobStore()
        run_id = store.import_completed_run(output).run_id
        path, case_id = canonical_run_case(store.get(run_id).summary, run_id)
        database = CaseDatabase(path)
        database.initialize()
        database.create_case(case_id=case_id, examiner="검사관 A")
        with database.connect() as connection:
            for name, created, modified in (
                ("memo.txt", "2018-03-27T00:16:55+00:00", "2018-04-04T05:30:41+00:00"),
                ("from-a-stick.txt", "2018-03-27T00:16:55.500000", "2018-04-04T05:30:42"),
            ):
                file = str(stage / "Users" / name)
                connection.execute(
                    "INSERT INTO file_record (citation_id, case_id, path, normalized_path, created_at, modified_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (f"F-{name}", case_id, file, normalize_path_for_db(file), created, modified),
                )
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(client.close)
        os.utime(stage / "Users" / "not-in-db.txt", (1_500_000_000, 1_500_000_000))
        copy = output / "rapidtriage-mobile-inner" / "app.db"
        copy.parent.mkdir()
        copy.write_bytes(b"copy")
        expected = {
            stage / "Users" / "memo.txt": ("2018-03-27T00:16:55+00:00", "2018-04-04T05:30:41+00:00"),
            stage / "Users" / "from-a-stick.txt": ("2018-03-27T00:16:55.500000", "2018-04-04T05:30:42"),
            stage / "Users" / "not-in-db.txt": (None, "2017-07-14T02:40:00+00:00"),
            stage / "Users": ("2018-03-26T01:00:00+00:00", "2018-03-28T01:00:00+00:00"),
            stage / "Users" / "unlisted": (None, None),
            copy: (None, None),
        }
        for path, times in expected.items():
            answer = client.get(f"/api/runs/{run_id}/source-metadata", params={"path": str(path)})
            self.assertEqual(answer.status_code, 200, answer.text)
            self.assertEqual((answer.json()["created_at"], answer.json()["modified_at"]), times, path)
            zone = "local-unknown" if path.name == "from-a-stick.txt" else None
            self.assertEqual([answer.json().get(f"{name}_at_timezone") for name in ("created", "modified")], [zone, zone], path)

    def test_a_folder_taken_out_of_an_image_has_the_time_of_the_image_or_none(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        package = "Users/alice/AppData/Local/Packages/App_1"
        listed = {"output_path": package, "folder": True, "created": "2018-03-27T09:00:00+00:00", "modified": "2018-03-28T09:00:00+00:00"}
        lines = [{"log": EXISTING_FILE_LOG_VERSION}, {**listed, "record": 1}]
        for name, written, expected in (("known", lines, listed["modified"]), ("unknown", lines[:1], None), ("no-log", [], None)):
            root = Path(temp.name) / name / "_e01" / "fs"
            (root / package).mkdir(parents=True)
            (root.parent / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")
            if written:
                log = existing_log_path(root.parent)
                log.parent.mkdir()
                log.write_text("".join(json.dumps(line) + "\n" for line in written), encoding="utf-8")
            (row,) = collect_activity_notification_uwp_artifacts(root)
            details = row.details
            self.assertEqual((details["timestamp"], details["modified_at"], details["timestamp_kind"]), (expected, expected, "folder-modified"))
            self.assertEqual("modified_at_status" in details, expected is None, name)
        mounted = Path(temp.name) / "mounted"
        (mounted / package).mkdir(parents=True)
        (row,) = collect_activity_notification_uwp_artifacts(mounted)
        self.assertTrue(row.details["timestamp"])


if __name__ == "__main__":
    unittest.main()
