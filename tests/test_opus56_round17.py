"""Search, case DB, backup and helper-tool defects of the round 17 blind review (synthetic data only)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core import backup, process_bounds
from rapidtriage.core.case_db.database import CaseDatabase
from rapidtriage.core.search import run_unified_search

try:
    import rapidtriage.api.app  # noqa: F401 - only tells whether fastapi is installed
    from tests.test_rapidtriage_api import api_test_client
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name != "fastapi":
        raise
    api_test_client = None

LEDGER = {"path": "/evidence/ledger.xlsx", "extension": ".xlsx", "size": 987654, "modified_at": "2024-03-05T01:02:03+00:00"}


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()

    def case_database(self, files: list[dict[str, object]], artifacts: list[dict[str, object]] = ()) -> CaseDatabase:
        outputs = {}
        for name, member, rows in (("files", "candidates", files), ("artifacts_browser", "artifacts", list(artifacts))):
            path = self.tmp / f"{len(files)}-{name}.json"
            path.write_text(json.dumps({member: rows}, ensure_ascii=False), encoding="utf-8")
            outputs[name] = str(path)
        self.outputs = outputs
        database = CaseDatabase(self.tmp / f"case-{len(files)}.db")
        database.initialize()
        database.import_run_output({"root": str(self.tmp), "outputs": outputs}, case_id="c1", hash_files=False)
        return database

    def titles(self, database: CaseDatabase, keyword: str) -> list[str]:
        return sorted(str(match["title"]) for match in database.search_case(case_id="c1", keywords=[keyword])["matches"])


class CaseSearchTests(TempCase):
    def run_hits(self, keyword: str) -> int:
        return len(run_unified_search({"outputs": self.outputs}, [keyword], include_ocr=False, include_analysis=False)["matches"])

    def test_a_row_is_found_whatever_the_other_rows_hold(self) -> None:
        alone = self.case_database([LEDGER])
        beside = self.case_database([LEDGER, {"path": "/evidence/backup-987654-2024-03-05.zip", "extension": ".zip"}])
        for keyword in ("987654", "2024-03-05"):
            self.assertEqual(self.titles(alone, keyword), ["ledger.xlsx"], keyword)
            self.assertEqual(self.titles(beside, keyword), ["backup-987654-2024-03-05.zip", "ledger.xlsx"], keyword)

    def test_key_names_are_not_evidence_text(self) -> None:
        row = {
            "artifact_type": "chromium-history",
            "path": "C:\\Users\\kim\\History",
            "details": {"visit_marker": "가나다 report", "seen": True},
        }
        database = self.case_database([], [row])
        for keyword in ("visit_marker", "source_locator", "artifacts_browser", "true"):
            self.assertEqual(self.titles(database, keyword), [], keyword)
            self.assertEqual(self.run_hits(keyword), 0, keyword)
        for keyword in ("가나다", "Users\\kim", "chromium-history"):
            self.assertEqual(len(self.titles(database, keyword)), 1, keyword)
            self.assertEqual(self.run_hits(keyword), 1, keyword)


class RestoreTests(TempCase):
    def test_a_failed_replacement_keeps_the_wal_of_the_database_it_leaves(self) -> None:
        destination = self.tmp / "case.db"
        destination.write_bytes(b"damaged main file" * 1000)
        wal = self.tmp / "case.db-wal"
        wal.write_bytes(b"committed pages")
        staging = self.tmp / "staging"
        staging.mkdir()
        staged = staging / "case.db"
        staged.write_bytes(b"new")
        real = os.replace

        def refuse_database(source: object, target: object) -> None:
            if Path(str(source)) == staged:
                raise PermissionError("in use")
            real(source, target)

        with mock.patch.object(backup.os, "replace", refuse_database), self.assertRaises(backup.BackupError):
            backup._replace_database(staged, destination, overwrite=True)
        self.assertEqual(wal.read_bytes(), b"committed pages")
        backup._replace_database(staged, destination, overwrite=True)
        self.assertEqual((destination.read_bytes(), wal.exists()), (b"new", False))


@unittest.skipIf(api_test_client is None, "fastapi is not installed")
class MissingDatabaseTests(TempCase):
    def test_a_database_that_is_not_there_is_a_conflict_and_is_not_created(self) -> None:
        missing = self.tmp / "typo.db"
        target = [{"target_type": "artifact", "target_id": "1"}]
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_CASE_DB_ROOTS": str(self.tmp)}), api_test_client() as client:
            for url, body in (
                ("search", {"keywords": ["x"]}),
                ("review", {**target[0], "status": "relevant"}),
                ("review-batch", {"targets": target, "status": "relevant"}),
                ("report-export", {}),
                ("saved-searches", {"name": "a", "keywords": ["x"]}),
                ("saved-searches/list", {}),
            ):
                response = client.post(f"/api/case-db/{url}", json={"database": str(missing), "case_id": "c1", **body})
                self.assertEqual(response.status_code, 409, f"{url}: {response.text}")
                self.assertFalse(missing.exists(), url)
            outside = client.post("/api/case-db/search", json={"database": "/no-such-folder/typo.db", "case_id": "c1", "keywords": ["x"]})
            self.assertEqual(outside.status_code, 403, outside.text)

    def test_the_tag_list_does_not_name_a_server_path(self) -> None:
        database = CaseDatabase(self.tmp / "case.db")
        database.initialize()
        database.create_case(case_id="c1")
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_CASE_DB_ROOTS": str(self.tmp)}), api_test_client() as client:
            response = client.get("/api/cases/c1/tags", params={"database": str(database.path)})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(str(self.tmp), response.text)


class HelperToolTests(unittest.TestCase):
    def test_a_cancel_stops_the_running_tool(self) -> None:
        cancelled = threading.Event()
        timer = threading.Timer(0.3, cancelled.set)
        timer.start()
        self.addCleanup(timer.cancel)
        started = time.monotonic()
        with process_bounds.cancellable_child_processes(cancelled.is_set), self.assertRaises(process_bounds.ChildProcessCancelled):
            process_bounds.run_bounded_command([sys.executable, "-c", "import time; time.sleep(30)"], timeout_seconds=60)
        self.assertLess(time.monotonic() - started, 15)

    def test_output_is_whole_while_a_cancel_is_watched(self) -> None:
        script = "import sys, time\nfor _ in range(3):\n    sys.stdout.buffer.write('가나다\\n'.encode() * 50000); sys.stdout.flush(); time.sleep(0.4)"
        with process_bounds.cancellable_child_processes(lambda: False):
            result = process_bounds.run_bounded_command([sys.executable, "-c", script], timeout_seconds=60)
        self.assertEqual((result.returncode, result.stdout), (0, "가나다\n" * 150000))

    @unittest.skipIf(os.name == "nt", "the locale is set through LC_ALL")
    def test_tool_output_is_read_as_utf_8_in_any_locale(self) -> None:
        code = (
            "import sys; from rapidtriage.core.process_bounds import run_bounded_command as run; "
            "print(ascii(run([sys.executable, '-c', \"import sys; sys.stdout.buffer.write('사진.jpg'.encode())\"], timeout_seconds=30).stdout))"
        )
        environment = {**os.environ, "LC_ALL": "ko_KR.CP949", "PYTHONUTF8": "0"}
        result = process_bounds.subprocess.run([sys.executable, "-c", code], capture_output=True, env=environment, check=True)
        self.assertEqual(result.stdout.decode("ascii").strip(), ascii("사진.jpg"))


if __name__ == "__main__":
    unittest.main()
