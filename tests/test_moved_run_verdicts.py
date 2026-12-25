"""A finished run opened from another folder keeps the verdicts and notes made on it, and only those."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.core.case_db.run_attribution import attributed_evidence_source_id
from rapidtriage.core.case_db.run_case import find_run_case
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
from rapidtriage.core.run_validation import attach_validation_diff_outputs
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

SUMMARY_NAME = "rapidtriage-run-summary.json"
SKIPPED = ["messaging", "mobile", "media-docs", "cross-platform", "memory"]
TOKEN = "synthetic-token"


class MovedRunVerdictTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        for name in ("a", "b"):
            (self.evidence / f"{name}.txt").write_text(f"synthetic {name}\n", encoding="utf-8")

    def run_folder(self, name: str = "case one", **options: object) -> Path:
        run_triage_mode(self.evidence, mode="fraud", output_dir=self.base / name, skip_groups=SKIPPED, **options)
        return self.base / name

    def client(self, state: str = "server") -> TestClient:
        store = RunJobStore(state_path=self.base / state / "runs.json")
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(store._executor.shutdown)
        self.addCleanup(client.close)
        return client

    def open(self, client: TestClient, folder: Path) -> str:
        imported = client.post("/api/runs/import", json={"output_dir": str(folder)})
        self.assertEqual(imported.status_code, 201, imported.text)
        return imported.json()["run_id"]

    def judge(self, client: TestClient, run_id: str, note: str) -> str:
        case = client.post(f"/api/runs/{run_id}/case-db/ensure", json={}).json()
        marked = client.post("/api/case-db/review-batch", json={
            "database": case["database"], "case_id": case["case_id"], "run_id": run_id, "status": "relevant", "note": note,
            "targets": [{"collection": "files", "locator": "/candidates/0"}],
        })
        self.assertEqual(marked.status_code, 200, marked.text)
        return case["case_id"]

    def marks(self, client: TestClient, run_id: str) -> list[tuple[str, str, str]]:
        payload = client.get(f"/api/runs/{run_id}/review-map").json()
        return [(mark["note"], mark["locator"], Path(mark["path"]).name) for mark in payload["marks"]]

    def test_verdicts_follow_a_renamed_and_moved_folder(self) -> None:
        for template in ("indexed", "plain"):
            with self.subTest(template=template):
                folder = self.run_folder(f"case {template}", case_db=template == "indexed")
                here = self.client(f"{template}-here")
                self.judge(here, self.open(here, folder), "seen")
                before = self.marks(here, self.open(here, folder))
                self.assertEqual(before[0][:2], ("seen", "/candidates/0"))
                moved = self.base / "archive" / f"renamed {template}"
                moved.parent.mkdir(exist_ok=True)
                folder.rename(moved)

                there = self.client(f"{template}-there")
                run_id = self.open(there, moved)
                self.assertEqual(self.marks(there, run_id), before)
                counts = there.get(f"/api/runs/{run_id}/review-counts").json()
                self.assertEqual((counts["by_status"], counts["other_cases"]), ({"relevant": 1}, []))
                self.judge(there, run_id, "changed there")
                self.assertEqual([mark[0] for mark in self.marks(there, run_id)], ["changed there"])

    def test_the_moved_run_reads_its_own_files_not_the_ones_left_behind(self) -> None:
        folder = self.run_folder()
        copied = self.base / "copy"
        shutil.copytree(folder, copied)
        (folder / "rapidtriage-files.json").write_text('{"candidates": []}', encoding="utf-8")
        client = self.client()
        run_id = self.open(client, copied)
        listed = client.get(f"/api/runs/{run_id}/files", params={"limit": 5})
        self.assertEqual((listed.status_code, len(listed.json()["candidates"])), (200, 2))

    def test_the_index_of_a_moved_run_is_still_its_own(self) -> None:
        folder = self.run_folder()
        moved = self.base / "moved"
        folder.rename(moved)
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        summary = store.import_completed_run(moved).summary
        with closing(sqlite3.connect(moved / CASE_DB_FILE_NAME)) as connection:
            self.assertEqual(attributed_evidence_source_id(connection, summary), 1)

    def test_a_catalog_saved_by_an_earlier_version_finds_the_moved_files(self) -> None:
        folder = self.run_folder()
        moved = self.base / "moved"
        folder.rename(moved)
        client = self.client()
        run_id = self.open(client, moved)
        state = self.base / "server" / "runs.json"
        saved = json.loads(state.read_text(encoding="utf-8"))
        summary = saved["runs"][0]["summary"]
        summary.pop("recorded_output_dir")
        summary["outputs"] = json.loads((moved / SUMMARY_NAME).read_text(encoding="utf-8"))["outputs"]
        state.write_text(json.dumps(saved), encoding="utf-8")
        self.assertEqual(self.client().get(f"/api/runs/{run_id}/files").status_code, 200)

    def test_verdicts_of_another_run_are_named_and_never_attached(self) -> None:
        ours, other = self.run_folder("ours"), self.run_folder("other")
        client = self.client()
        self.judge(client, self.open(client, other), "about the other run")
        shutil.copy2(other / CASE_DB_FILE_NAME, ours / CASE_DB_FILE_NAME)
        moved = self.base / "archive"
        ours.rename(moved)
        run_id = self.open(client, moved)
        self.assertEqual(self.marks(client, run_id), [])
        counts = client.get(f"/api/runs/{run_id}/review-counts").json()
        self.assertEqual(counts["by_status"], {})
        self.assertEqual(counts["other_cases"], [{"case_id": "run-other", "marks": 1, "notes": 0, "same_run": False}])

    def test_a_case_of_the_same_name_with_other_evidence_or_rows_is_not_this_run(self) -> None:
        folder = self.run_folder()
        moved = self.base / "moved"
        folder.rename(moved)
        store = RunJobStore()
        self.addCleanup(store._executor.shutdown)
        summary = store.import_completed_run(moved).summary
        self.assertEqual(find_run_case(summary, "new").case_id, "run-case-one")
        for change in (
            {"safety": {"input_fingerprint": {"fingerprint": "f" * 64}}},
            {"case_db": {**summary["case_db"], "counts": {"file_record_count": 99}}},
        ):
            with self.subTest(change=list(change)):
                if "case_db" in change:
                    with (moved / "rapidtriage-files.json").open("a", encoding="utf-8") as files:
                        files.write(" ")
                self.assertEqual(find_run_case({**summary, **change}, "new").case_id, "run-new")

    def test_verdicts_an_earlier_version_kept_apart_are_both_accounted_for(self) -> None:
        folder = self.run_folder()
        client = self.client()
        first = self.open(client, folder)
        self.judge(client, first, "first place")
        client.post(f"/api/runs/{first}/case-db/ensure", json={"case_id": "run-0123456789ab"}).raise_for_status()
        with closing(sqlite3.connect(folder / CASE_DB_FILE_NAME)) as connection:
            target = connection.execute("SELECT MIN(id) FROM file_record WHERE case_id = 'run-0123456789ab'").fetchone()[0]
        client.post("/api/case-db/review-batch", json={
            "database": str(folder / CASE_DB_FILE_NAME), "case_id": "run-0123456789ab",
            "targets": [{"target_type": "file_record", "target_id": str(target)}], "status": "excluded",
        }).raise_for_status()
        moved = self.base / "moved"
        folder.rename(moved)
        run_id = self.open(client, moved)
        counts = client.get(f"/api/runs/{run_id}/review-counts").json()
        self.assertEqual((counts["case_id"], counts["by_status"]), ("run-case-one", {"relevant": 1}))
        self.assertEqual(counts["other_cases"], [{"case_id": "run-0123456789ab", "marks": 1, "notes": 0, "same_run": True}])

    def test_verdicts_stay_when_a_validation_result_is_attached_to_the_moved_folder(self) -> None:
        folder = self.run_folder(case_db=True)
        here = self.client("here")
        self.judge(here, self.open(here, folder), "seen")
        moved = self.base / "moved"
        folder.rename(moved)
        diff = self.base / "diff.json"
        diff.write_text('{"command": "cross-tool-validate", "status": "pass"}', encoding="utf-8")
        attach_validation_diff_outputs(moved, {"usn": diff})
        again = self.base / "moved again"
        moved.rename(again)
        there = self.client("there")
        self.assertEqual([mark[0] for mark in self.marks(there, self.open(there, again))], ["seen"])

    def test_an_output_that_is_missing_in_the_moved_folder_is_not_taken_from_the_old_one(self) -> None:
        folder = self.run_folder()
        copied = self.base / "copy"
        shutil.copytree(folder, copied)
        (copied / "rapidtriage-files.json").unlink()
        client = self.client()
        run_id = self.open(client, copied)
        answer = client.get(f"/api/runs/{run_id}/outputs/files/file")
        self.assertEqual((answer.status_code, str(folder) in answer.text), (404, False))


if __name__ == "__main__":
    unittest.main()
