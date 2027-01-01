from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import rapidtriage.core.run as run_module
from rapidtriage.cli import main
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.files.recorded_times import FILE_TIME_PARSER_VERSION
from rapidtriage.core.run.parser_versions import parser_versions
from rapidtriage.core.run.stage_reuse import STAGE_REVISIONS
from tests.test_d14_artefacts import build_wal_only_history
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

IDENTITY = {"profile_version": "run-evidence-identity-v1", "source_path": "/case/root", "input_kind": "windows"}


class RapidTriageIncrementalIngestTests(unittest.TestCase):
    def test_docx_search_revision_invalidates_only_docs_and_its_dependents(self) -> None:
        evidence = {"evidence_identity": IDENTITY, "input_fingerprint": "same-docx-content"}
        kind = "windows-eventlog"
        current = run_module.stage_reuse.run_stage_reuse_bindings(
            **evidence, mode="fraud", input_kind="windows", artifact_kinds=[kind],
            max_file_count=1, rule_set=None, collector_options=None, known_good={}, extract={},
        )
        common = {"mode": "fraud", "input_kind": "windows", "rule_set": None, "file_times": FILE_TIME_PARSER_VERSION}
        # WHY: Holding evidence and user options fixed isolates cache invalidation to the DOCX search revision.
        docs = {**common, "max_file_count": 1, "memory_residue": False}
        files = {**docs, "known_good": {}, "fuzzy_comparison_version": 2, "revision": STAGE_REVISIONS["files"]}
        manifest = {**common, "artifact_kinds": [kind], "collector_options": {}, "parser_versions": parser_versions()}
        derived = {**files, "manifest": manifest}
        prior_options = {
            f"artifacts-{kind}": {"kind": kind, "input_kind": "windows", "rule_set": None, "collector_options": {}},
            "manifest": manifest,
            "docs": docs,
            "files": files,
            "docs-extract": {**docs, "extract": {}},
            "files-extract": {**files, "extract": {}},
            "timeline": derived,
            "indicators": derived,
        }
        prior = {
            stage: run_module.incremental_indexing.build_stage_reuse_binding(**evidence, options=options)
            for stage, options in prior_options.items()
        }
        incompatible = {stage for stage, binding in prior.items() if current[stage] != binding}
        self.assertEqual(incompatible, {"docs", "docs-extract", "timeline", "indicators"})

    def test_resume_refreshes_visits_when_only_the_history_wal_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            output = base / "run"
            wal = next(root.rglob("History-wal"))
            contents = wal.read_bytes()

            def visits(*, resume: bool) -> list[int]:
                run_module.run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, resume=resume)
                path = output / "artifacts" / "rapidtriage-artifacts-browser.json"
                rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
                return sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit")

            self.assertEqual(visits(resume=False), [11, 12])
            wal.unlink()
            self.assertEqual(visits(resume=True), [])
            wal.write_bytes(contents)
            self.assertEqual(visits(resume=True), [11, 12])

    def test_run_resume_unchanged_reuses_all_stages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_windows_artifact_fixture(root)
            (root / "note.txt").write_text("invoice evidence note", encoding="utf-8")

            self.assertEqual(
                main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]),
                0,
            )
            collections: list[str] = []
            original = run_module.artifact_collection.timed_artifact_collection

            def spy(input_root, *, kind, **options):
                collections.append(kind)
                return original(input_root, kind=kind, **options)

            with mock.patch.object(run_module.artifact_collection, "timed_artifact_collection", side_effect=spy):
                self.assertEqual(
                    main(
                        [
                            "run",
                            str(root),
                            "--mode",
                            "fraud",
                            "--output-dir",
                            str(output_dir),
                            "--resume",
                        ]
                    ),
                    0,
                )

            # WHY: the event log and a jump list of the fixture evidence are fragments: a file that could not be read whole
            # is read again, and nothing else is.
            unread = ["eventlog", "recent-files"]
            self.assertEqual(sorted(collections), unread)
            summary_payload = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertTrue(summary_payload["safety"]["resume_effective"])
            checkpoints = json.loads(
                (output_dir / "rapidtriage-run-checkpoints.json").read_text(encoding="utf-8")
            )
            reused = {
                item["stage"]: item
                for item in checkpoints["checkpoints"]
                if item["stage"].startswith("artifacts-")
            }
            self.assertTrue(reused)
            self.assertEqual(sorted(stage for stage, item in reused.items() if not item["reused"]), [f"artifacts-{kind}" for kind in unread])
            self.assertTrue({"files", "docs"} <= set(summary_payload["safety"]["reused_outputs"]))



if __name__ == "__main__":
    unittest.main()
