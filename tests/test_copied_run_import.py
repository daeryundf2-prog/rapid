"""A copied or moved run folder opens with its own outputs, and no import reads another run's files."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from rapidtriage.api.app import create_app
from rapidtriage.api.app.runops import build_run_artifact_export
from rapidtriage.api.app.search_index_service import SEARCH_HISTORY
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.search_index.build import build_search_index
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "copied-run-import-test-token-0123"


def write_run(folder: Path, marker: str, *, evidence: Path) -> Path:
    """A finished run folder whose artifact rows (inline and JSONL) and files list carry ``marker``."""
    (folder / "artifacts").mkdir(parents=True)
    row = {"artifact_type": "browser-visit", "path": f"{marker}/History", "details": {"url": f"https://{marker}.example"}}
    records = folder / "artifacts" / "email.jsonl"
    records.write_text(json.dumps(row) + "\n", encoding="utf-8")
    payloads = {
        "artifacts_browser": ("artifacts/browser.json", {"kind": "browser", "record_count": 1, "artifacts": [row]}),
        "artifacts_email": (
            "artifacts/email.json", {"kind": "email", "record_count": 1, "artifacts": [], "records_path": str(records)},
        ),
        "files": ("files.json", {"command": "files", "candidates": [{"path": f"{marker}/a.txt", "categories": []}]}),
    }
    outputs = {}
    for name, (relative, payload) in payloads.items():
        (folder / relative).write_text(json.dumps(payload), encoding="utf-8")
        outputs[name] = str(folder / relative)
    summary = folder / "rapidtriage-run-summary.json"
    outputs["summary"] = str(summary)
    summary.write_text(
        json.dumps({"mode": "fraud", "root": str(evidence), "output_dir": str(folder), "outputs": outputs}), encoding="utf-8"
    )
    return folder


class CopiedRunImportTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        self.original = write_run(self.base / "case" / "run", "original", evidence=self.evidence)
        self.store = RunJobStore(state_path=self.base / "state" / "runs.json")

    def client(self, store: RunJobStore) -> TestClient:
        app = create_app(store, auth_token=TOKEN, cases_db_path=self.base / "ws" / "cases.db")
        return TestClient(app, headers={"X-RapidTriage-Token": TOKEN})

    def paths(self, client: TestClient, run_id: str) -> list[str]:
        files = client.get(f"/api/runs/{run_id}/files")
        rows = client.get(f"/api/runs/{run_id}/artifacts")
        self.assertEqual((files.status_code, rows.status_code), (200, 200), files.text + rows.text)
        found = [row["path"] for page in rows.json()["artifacts"].values() for row in page["artifacts"]]
        return [*found, *(row["path"] for row in files.json()["candidates"])]

    def test_a_copy_opens_with_its_own_rows_whether_or_not_the_original_is_there(self) -> None:
        copy = self.base / "elsewhere" / "run"
        shutil.copytree(self.original, copy)
        for path in copy.rglob("*.json*"):
            if path.name != "rapidtriage-run-summary.json":
                path.write_text(path.read_text(encoding="utf-8").replace("original", "copy"), encoding="utf-8")
        client = self.client(self.store)
        response = client.post("/api/runs/import", json={"output_dir": str(copy)})
        self.assertEqual(response.status_code, 201, response.text)
        run_id = response.json()["run_id"]
        expected = ["copy/History", "copy/History", "copy/a.txt"]
        self.assertEqual(self.paths(client, run_id), expected)
        shutil.rmtree(self.original)
        self.assertEqual(self.paths(client, run_id), expected)
        self.assertEqual(self.paths(self.client(RunJobStore(state_path=self.store.state_path)), run_id), expected)

    def test_a_copy_imported_before_outputs_were_relocated_opens_after_a_restart(self) -> None:
        copy = self.base / "elsewhere" / "run"
        shutil.copytree(self.original, copy)
        run_id = self.store.import_completed_run(copy).run_id
        state = json.loads(self.store.state_path.read_text(encoding="utf-8"))
        # WHY: the earlier run list schema replaced output_dir, kept the outputs as the summary recorded them and named no
        # recorded folder.
        del state["runs"][0]["summary"]["recorded_output_dir"]
        state["runs"][0]["summary"]["outputs"] = json.loads(
            (copy / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
        )["outputs"]
        self.store.state_path.write_text(json.dumps(state), encoding="utf-8")
        shutil.rmtree(self.original)
        self.assertEqual(len(self.paths(self.client(RunJobStore(state_path=self.store.state_path)), run_id)), 3)

    def test_every_search_names_the_outputs_outside_the_folder(self) -> None:
        other = write_run(self.base / "other" / "run", "other-case", evidence=self.evidence)
        summary_path = self.original / "rapidtriage-run-summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["outputs"].update(files=str(other / "files.json"), report=str(other / "report.html"))
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        client = self.client(self.store)
        self.addCleanup(SEARCH_HISTORY.flush)  # history is written off the event loop
        run_id = client.post("/api/runs/import", json={"output_dir": str(self.original)}).json()["run_id"]

        def said() -> list[str]:
            found = client.get(f"/api/runs/{run_id}/search", params={"keyword": "a.txt"})
            self.assertEqual((found.status_code, found.json()["matches"]), (200, []), found.text)
            return [text for text in found.json()["warnings"] if "읽지 못한 결과 파일" in text]

        self.assertEqual([text.rpartition(": ")[2] for text in said()], ["files"])
        self.assertEqual(client.post(f"/api/runs/{run_id}/case-db/ensure", json={"case_id": "c"}).json()["import_result"]["unread_outputs"], ["files"])
        self.assertEqual([text.rpartition(": ")[2] for text in said()], ["files"])
        build_search_index(self.original, self.store.get(run_id).summary, run_id=run_id)
        index = f"/api/runs/{run_id}/search"
        found = client.post(f"{index}/query", json={"q": "a.txt"}).json()
        counted = client.post(f"{index}/count", json={"terms": [{"label": "1", "q": "a.txt"}]}).json()
        for warnings in (found["query"]["parsed"]["warnings"], counted["warnings"]):
            self.assertEqual([": files." in text for text in warnings if "결과 폴더 밖" in text], [True], warnings)

    def test_the_artifact_export_leaves_files_of_another_run_out_and_names_them(self) -> None:
        other = write_run(self.base / "other" / "run", "other-case", evidence=self.evidence)
        summary_path = self.original / "rapidtriage-run-summary.json"
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        summary["outputs"]["artifacts_browser"] = str(other / "artifacts" / "browser.json")
        summary_path.write_text(json.dumps(summary), encoding="utf-8")
        email = self.original / "artifacts" / "email.json"
        payload = json.loads(email.read_text(encoding="utf-8"))
        (self.original / "artifacts" / "email.jsonl").unlink()
        for records in (
            {"records_path": str(other / "artifacts" / "email.jsonl")},
            {"records_file": str(other / "artifacts" / "email.jsonl")},
            {"records_file": "../../../other/run/artifacts/email.jsonl"},
        ):
            with self.subTest(records):
                payload.pop("records_path", None)
                email.write_text(json.dumps({**payload, **records}), encoding="utf-8")
                store = RunJobStore()
                job = store.import_completed_run(self.original)
                result = build_run_artifact_export(store, job.run_id, generated_by=None)
                workbook = load_workbook(result["output"])
                try:
                    cells = [str(cell) for sheet in workbook for row in sheet.values for cell in row]
                finally:
                    workbook.close()
                self.assertFalse([cell for cell in cells if "other-case" in cell])
                self.assertEqual(result["unread_outputs"], [
                    "browser: 처리 작업 결과 폴더 밖의 파일이라 읽지 않음",
                    "email: 처리 작업 결과 폴더 밖의 행 파일이라 읽지 않음",
                ])


if __name__ == "__main__":
    unittest.main()
