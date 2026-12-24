"""Case DB, review, report and export defects found in the 2026-12-22 review (synthetic data only)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path

from rapidtriage.core.audit import build_input_root_record
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.jobs import RunJobStore

try:
    from rapidtriage.api.app import routes_reports
    from tests.test_rapidtriage_api import api_test_client
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name != "fastapi":
        raise
    api_test_client = None


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name).resolve()

    def write_json(self, relative: str, payload: object) -> str:
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
        return str(path)

    def summary(self, name: str, paths: dict[str, str]) -> dict[str, object]:
        return {"root": str(self.tmp / "evidence"), "output_dir": str(self.tmp / name), "mode": "directory", "outputs": paths}


class CatalogAndAuditTests(TempCase):
    def test_inventory_counts_a_file_once_despite_a_linked_folder(self) -> None:
        root = self.tmp / "evidence"
        (root / "a").mkdir(parents=True)
        (root / "a/f").write_text("x", encoding="utf-8")
        try:
            (root / "a/loop").symlink_to(root, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"symlinks are not available: {exc}")
        self.assertEqual(build_input_root_record(root)["file_count"], 1)


@unittest.skipIf(api_test_client is None, "fastapi is required for RapidTriage API tests")
class SubmissionRouteTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        evidence = self.tmp / "evidence"
        evidence.mkdir()
        (evidence / "report.txt").write_text("synthetic", encoding="utf-8")
        paths = {"files": self.write_json("run/files.json", run_files_scan(evidence))}
        paths["artifacts_gone"] = str(self.tmp / "run/gone.json")
        summary = self.tmp / "run/rapidtriage-run-summary.json"
        self.write_json("run/rapidtriage-run-summary.json", self.summary("run", {**paths, "summary": str(summary)}))
        self.store = RunJobStore()
        self.run_id = self.store.import_completed_run(self.tmp / "run").run_id
        self.client = api_test_client(self.store, case_db_roots=[str(self.tmp)])
        self.addCleanup(self.client.close)
        self.base = f"/api/runs/{self.run_id}"
        self.handle = self.client.post(f"{self.base}/case-db/ensure", json={}).json()

    def test_manifest_requests_wait_for_the_report_being_written(self) -> None:
        done = threading.Event()

        def fetch() -> None:
            self.client.get(f"{self.base}/submission-manifest/file")
            done.set()

        lock = routes_reports.run_deliverable_lock(self.run_id)
        thread = threading.Thread(target=fetch)
        with lock:
            thread.start()
            self.assertFalse(done.wait(0.7))
        thread.join(timeout=30)
        self.assertTrue(done.is_set())


if __name__ == "__main__":
    unittest.main()
