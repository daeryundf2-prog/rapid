"""Results with a ``rapidtriage-docs-index.json`` still open and resume; its commands name the case search."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from tests.schema_validation import validate

SCHEMAS = Path(__file__).resolve().parent.parent / "rapidtriage" / "schemas"


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class RemovedDocsIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name) / "case-root"
        self.root.mkdir()
        (self.root / "memo.txt").write_text("invoice 근로계약서를 검토", encoding="utf-8")
        self.output_dir = Path(self._tmp.name) / "run-out"

    def test_the_former_commands_name_the_case_search_and_end_with_2(self) -> None:
        run = ["run", str(self.root), "--mode", "fraud", "--output-dir", str(self.output_dir), "--docs-index"]
        for command in (
            run,
            ["--registry-engine", "python", *run],
            ["docs", str(self.root), "-k", "invoice", "--index-output", "index.json"],
            ["docs", str(self.root), "-k", "invoice", "--index-output=index.json"],
            ["docs-index-search", "index.json", "-k", "invoice"],
        ):
            with self.subTest(command=command), contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(main(command), 2)
                self.assertEqual(len(errors.getvalue().splitlines()), 1)
                self.assertIn("rapidtriage case-search", errors.getvalue())
        self.assertFalse(self.output_dir.exists())

    def test_a_search_for_the_former_name_is_a_search(self) -> None:
        output = Path(self._tmp.name) / "docs.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["docs", str(self.root), "-k", "docs-index-search", "--output", str(output)]), 0)
        self.assertEqual(read(output)["summary"]["match_count"], 0)

    def test_an_earlier_result_opens_and_a_resume_drops_the_index_of_the_earlier_reading(self) -> None:
        run_triage_mode(self.root, mode="fraud", output_dir=self.output_dir)
        index = self.output_dir / "rapidtriage-docs-index.json"
        index.write_text('{"command": "docs-index", "documents": [], "terms": {}}\n', encoding="utf-8")
        docs_path = self.output_dir / "rapidtriage-docs.json"
        docs = read(docs_path)
        docs["index"] = {
            "command": "docs-index", "path": str(index), "strategy": "processed-text-inverted-index",
            "version": 2, "document_count": 1, "term_count": 3,
        }
        del docs["stage_reuse"]
        docs_path.write_text(json.dumps(docs, ensure_ascii=False), encoding="utf-8")
        summary_path = self.output_dir / "rapidtriage-run-summary.json"
        summary = read(summary_path)
        summary["outputs"]["docs_index"] = str(index)
        summary["safety"]["docs_index"] = True
        summary_path.write_text(json.dumps(summary, ensure_ascii=False), encoding="utf-8")

        validate(docs, json.loads((SCHEMAS / "docs.schema.json").read_text(encoding="utf-8")))
        validate(summary, json.loads((SCHEMAS / "run-summary.schema.json").read_text(encoding="utf-8")))
        store = RunJobStore()
        run_id = store.import_completed_run(self.output_dir).run_id
        self.assertEqual(Path(store.output_path(run_id, "docs_index")).name, index.name)

        resumed = run_triage_mode(self.root, mode="fraud", output_dir=self.output_dir, resume=True)
        self.assertFalse(index.exists())
        self.assertNotIn("docs_index", resumed["outputs"])
        self.assertNotIn("index", read(docs_path))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["verify", str(self.output_dir)]), 0)


if __name__ == "__main__":
    unittest.main()
