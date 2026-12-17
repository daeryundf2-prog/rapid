from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "direct-read-stats-test-token"
HEADERS = {"X-RapidTriage-Token": TOKEN}


def _write_minimal_run(run_dir: Path, run_name: str) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    summary_path = run_dir / "summary.json"
    summary_path.write_text(
        json.dumps(
            {
                "mode": "quick",
                "root": f"C:/synthetic/{run_name}.E01",
                "output_dir": str(run_dir),
                "summary": {"counts": {"files": 1}},
                "outputs": {"summary": str(summary_path)},
                "steps": [],
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return summary_path


class DirectReadStatsApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.store = RunJobStore()
        self.app = create_app(self.store, auth_token=TOKEN)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_run_without_stats_file_omits_direct_read(self) -> None:
        run_dir = self.base / "run-plain"
        summary_path = _write_minimal_run(run_dir, "plain")
        job = self.store.import_completed_run(summary_path)

        list_res = self.client.get("/api/runs", headers=HEADERS)
        self.assertEqual(list_res.status_code, 200)
        listed = next(item for item in list_res.json()["runs"] if item["run_id"] == job.run_id)
        self.assertNotIn("direct_read", listed)

        detail_res = self.client.get(f"/api/runs/{job.run_id}", headers=HEADERS)
        self.assertEqual(detail_res.status_code, 200)
        self.assertNotIn("direct_read", detail_res.json())

    def test_run_with_stats_file_exposes_direct_read(self) -> None:
        run_dir = self.base / "run-lazy"
        summary_path = _write_minimal_run(run_dir, "lazy")
        (run_dir / "rapidtriage-lazy-tree-stats.json").write_text(
            json.dumps(
                {
                    "placeholders": 420,
                    "files_read": 37,
                    "bytes_read": 12_582_912,
                    "read_errors": 1,
                    "short_reads": 0,
                }
            ),
            encoding="utf-8",
        )
        job = self.store.import_completed_run(summary_path)

        expected = {
            "placeholders": 420,
            "files_read": 37,
            "bytes_read": 12_582_912,
            "read_errors": 1,
            "short_reads": 0,
        }

        list_res = self.client.get("/api/runs", headers=HEADERS)
        self.assertEqual(list_res.status_code, 200)
        listed = next(item for item in list_res.json()["runs"] if item["run_id"] == job.run_id)
        self.assertEqual(listed.get("direct_read"), expected)

        detail_res = self.client.get(f"/api/runs/{job.run_id}", headers=HEADERS)
        self.assertEqual(detail_res.status_code, 200)
        self.assertEqual(detail_res.json().get("direct_read"), expected)

    def test_nested_partition_stats_files_are_summed(self) -> None:
        run_dir = self.base / "run-multi"
        summary_path = _write_minimal_run(run_dir, "multi")
        part1 = run_dir / "part-1"
        part2 = run_dir / "part-2"
        part1.mkdir()
        part2.mkdir()
        (part1 / "rapidtriage-lazy-tree-stats.json").write_text(
            json.dumps({"placeholders": 100, "files_read": 10, "bytes_read": 4096, "read_errors": 0, "short_reads": 1}),
            encoding="utf-8",
        )
        (part2 / "rapidtriage-lazy-tree-stats.json").write_text(
            json.dumps({"placeholders": 250, "files_read": 25, "bytes_read": 8192, "read_errors": 2, "short_reads": 0}),
            encoding="utf-8",
        )
        job = self.store.import_completed_run(summary_path)

        detail_res = self.client.get(f"/api/runs/{job.run_id}", headers=HEADERS)
        self.assertEqual(detail_res.status_code, 200)
        self.assertEqual(
            detail_res.json().get("direct_read"),
            {"placeholders": 350, "files_read": 35, "bytes_read": 12288, "read_errors": 2, "short_reads": 1},
        )

    def test_malformed_stats_file_is_ignored_without_error(self) -> None:
        run_dir = self.base / "run-bad"
        summary_path = _write_minimal_run(run_dir, "bad")
        (run_dir / "rapidtriage-lazy-tree-stats.json").write_text("{not-json", encoding="utf-8")
        job = self.store.import_completed_run(summary_path)

        detail_res = self.client.get(f"/api/runs/{job.run_id}", headers=HEADERS)
        self.assertEqual(detail_res.status_code, 200)
        self.assertNotIn("direct_read", detail_res.json())


if __name__ == "__main__":
    unittest.main()
