"""Case isolation and evidence provenance when a run is replayed."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import MemoryDraft, list_entries, write_entries
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.review_carryover import carry_review_decisions
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id


class CaseMemoryCarryoverTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.selection = self.base / "selection"
        self.selection.mkdir()
        (self.selection / "sample.txt").write_text("synthetic", encoding="utf-8")
        self.files = run_files_scan(self.selection, inventory_all_files=True)
        self.row = self.files["candidates"][0]

    def make_run(self, output, candidates, *, case_id=None):
        output.mkdir()
        files_path = output / "files.json"
        files_path.write_text(json.dumps({**self.files, "candidates": candidates}), encoding="utf-8")
        summary = {"root": str(self.selection), "output_dir": str(output), "outputs": {"files": str(files_path)}}
        (output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        database = CaseDatabase(output / CASE_DB_FILE_NAME)
        database.import_run_output(summary, case_id=case_id or run_case_id(output), hash_files=False)
        return database, summary

    def replay(self, original, recorded, candidates):
        output = self.base / "replay"
        destination, summary = self.make_run(output, candidates)
        result = carry_review_decisions(
            original_output=original, recorded_output_dir=str(recorded), recorded_root=str(self.selection),
            replay_output=output, replay_summary=summary,
        )
        with destination.connect() as connection:
            entries = list_entries(connection, run_case_id(output))
        return result, entries

    def test_renamed_run_carries_only_its_own_notes(self):
        recorded = self.base / "recorded"
        source, _ = self.make_run(recorded, [self.row])
        moved = self.base / "renamed"
        # The unrelated case even matches the current folder name.
        unrelated = run_case_id(moved)
        source.create_case(case_id=unrelated, name="independent")
        with source.write_transaction() as connection:
            write_entries(connection, run_case_id(recorded), [
                MemoryDraft("decision", "first"), MemoryDraft("decision", "second"),
            ], author="operator")
            write_entries(connection, unrelated, [MemoryDraft("decision", "separate case")], author="operator")
        recorded.rename(moved)
        result, entries = self.replay(moved, recorded, [self.row])
        self.assertEqual(result["summary"]["case_memory"], {"found": 2, "carried": 2, "not_carried": 0})
        self.assertEqual([entry["text"] for entry in entries], ["second", "first"])

    def test_renamed_legacy_run_selects_its_older_case_id(self):
        recorded = self.base / "run-example"
        legacy = "run-run-example"
        source, _ = self.make_run(recorded, [self.row], case_id=legacy)
        source.create_case(case_id="independent", name="independent")
        with source.write_transaction() as connection:
            for case_id in (legacy, "independent"):
                write_entries(connection, case_id, [MemoryDraft("decision", case_id)], author="operator")
        moved = self.base / "renamed"
        recorded.rename(moved)
        _, entries = self.replay(moved, recorded, [self.row])
        self.assertEqual([entry["text"] for entry in entries], [legacy])
