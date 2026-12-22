"""The run writes ``rapidtriage-docs-index.json`` only when asked; its readers say how to create it."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core.docs import document_search, run_docs_search
from rapidtriage.core.jobs import RunJobStore, RunRequest
from rapidtriage.core.rules import load_rule_set
from rapidtriage.core.run import run_triage_mode
from tests.schema_validation import validate

try:
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
except ImportError:  # pragma: no cover - optional dependency
    TestClient = None

INDEX_NAME = "rapidtriage-docs-index.json"
SCHEMAS = Path(__file__).resolve().parent.parent / "rapidtriage" / "schemas"


def load_schema(name: str) -> dict:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


class DocsIndexOptInTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "case-root"
        self.root.mkdir()
        for index in range(4):
            (self.root / f"memo{index}.txt").write_text(f"invoice memo{index} 근로계약서를 검토", encoding="utf-8")
        (self.root / "other.txt").write_text("nothing here", encoding="utf-8")
        self.output_dir = Path(self._tmp.name) / "run-out"
        self.index_path = self.output_dir / INDEX_NAME

    def run_cli(self, *options: str) -> dict:
        with contextlib.redirect_stdout(io.StringIO()):
            code = main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(self.output_dir), *options])
        self.assertEqual(code, 0)
        return json.loads((self.output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))

    def audit(self) -> dict:
        return json.loads((self.output_dir / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))

    def assert_no_index(self, summary: dict) -> None:
        self.assertFalse(self.index_path.exists())
        self.assertNotIn("docs_index", summary["outputs"])
        self.assertNotIn("docs-index", [step["name"] for step in summary["steps"]])
        self.assertFalse(summary["safety"]["docs_index"])
        audit = self.audit()
        self.assertFalse(audit["provenance"]["options"]["docs_index"])
        self.assertNotIn(INDEX_NAME, json.dumps(audit))
        fts = json.loads((self.output_dir / "rapidtriage-sqlite-fts-optimization.json").read_text(encoding="utf-8"))
        self.assertNotIn("docs_index", fts["missing_outputs"])

    def test_default_run_has_no_index_and_docs_index_flag_adds_a_searchable_one(self) -> None:
        summary = self.run_cli()
        validate(summary, load_schema("run-summary.schema.json"))
        self.assert_no_index(summary)
        docs = json.loads((self.output_dir / "rapidtriage-docs.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(docs["summary"]["match_count"], 4)
        self.assertNotIn("index", docs)

        resumed = self.run_cli("--resume")
        self.assertIn("docs", resumed["safety"]["reused_outputs"])
        self.assertNotIn("docs-index", resumed["safety"]["reused_outputs"])

        indexed = self.run_cli("--resume", "--docs-index")
        self.assertNotIn("docs", indexed["safety"]["reused_outputs"])
        self.assertTrue(self.index_path.is_file())
        self.assertEqual(Path(indexed["outputs"]["docs_index"]), self.index_path.resolve())
        self.assertTrue(self.audit()["provenance"]["options"]["docs_index"])
        found = Path(self._tmp.name) / "found.json"
        with contextlib.redirect_stdout(io.StringIO()):
            main(["docs-index-search", str(self.index_path), "-k", "근로계약서", "--output", str(found)])
        self.assertEqual(json.loads(found.read_text(encoding="utf-8"))["summary"]["matched_document_count"], 4)

        kept = self.run_cli("--resume", "--docs-index")
        self.assertLessEqual({"docs", "docs-index"}, set(kept["safety"]["reused_outputs"]))

        self.assert_no_index(self.run_cli())

    def test_search_of_a_missing_index_says_how_to_create_it(self) -> None:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            main(["docs-index-search", str(self.index_path), "-k", "password"])
        self.assertIn("문서 색인 파일이 없습니다", errors.getvalue())
        self.assertIn("--docs-index", errors.getvalue())
        self.assertIn("--index-output", errors.getvalue())

    @unittest.skipIf(TestClient is None, "fastapi is not installed")
    def test_api_run_without_index_answers_how_to_create_it(self) -> None:
        client = TestClient(create_app(RunJobStore(), auth_token="token"), headers={"X-RapidTriage-Token": "token"})
        body = {"root": str(self.root), "mode": "fraud", "output_dir": str(self.output_dir), "wait": True}
        run = client.post("/api/runs", json=body).json()
        self.assertEqual(run["status"], "completed")
        answer = client.get(f"/api/runs/{run['run_id']}/docs-index-search", params={"keyword": "password"})
        self.assertEqual(answer.status_code, 404)
        self.assertIn("--docs-index", answer.json()["detail"])
        unknown = client.get("/api/runs/unknown/docs-index-search", params={"keyword": "password"})
        self.assertNotIn("--docs-index", unknown.json()["detail"])

    def test_saved_requests_round_trip_the_option(self) -> None:
        for wanted in (True, False):
            request = RunRequest(root="r", mode="fraud", docs_index=wanted)
            self.assertIs(RunRequest.from_dict(request.to_dict()).docs_index, wanted)
        self.assertFalse(RunRequest.from_dict({"root": "r", "mode": "fraud"}).docs_index)

    def test_only_the_texts_a_rule_reads_are_kept(self) -> None:
        rules = Path(self._tmp.name) / "rules.json"
        rules.write_text(json.dumps({"rules": [{"id": "contract", "keywords": ["근로계약서"]}]}), encoding="utf-8")
        held: list[set[str]] = []
        annotate = document_search.annotate_docs_payload

        def record(payload: dict, rule_set: object, *, text_by_path: dict[str, str]) -> object:
            held.append({Path(path).name for path in text_by_path})
            return annotate(payload, rule_set, text_by_path=text_by_path)

        with mock.patch.object(document_search, "annotate_docs_payload", record):
            payload = run_docs_search(self.root, ["memo1", "memo2"], rule_set=load_rule_set(rules), manifest={})
        self.assertEqual(held, [{"memo1.txt", "memo2.txt"}])
        self.assertEqual([row["matched_rules"] for row in payload["results"]], [["contract"], ["contract"]])

    def test_a_replaced_folder_never_keeps_an_index_of_other_documents(self) -> None:
        run_triage_mode(self.root, mode="fraud", output_dir=self.output_dir, docs_index=True)
        self.assertTrue(self.index_path.is_file())
        summary = run_triage_mode(self.root, mode="fraud", output_dir=self.output_dir, skip_tasks=["docs"])
        self.assertNotIn("docs_index", summary["outputs"])
        self.assertFalse(self.index_path.exists())


if __name__ == "__main__":
    unittest.main()
