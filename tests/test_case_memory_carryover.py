"""Case isolation and evidence provenance when a run is replayed."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import UNRESOLVED_TARGET, MemoryDraft, MemorySource, list_entries, write_entries
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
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

    def sources(self, connection, output, summary, candidates):
        index = RunLocatorIndex(connection, run_case_id(output), summary["outputs"], output_dir=output)
        sources = []
        for n, row in enumerate(candidates):
            locator = f"/candidates/{n}"
            target = index.resolve("files", locator)
            self.assertIsNotNone(target)
            sources.append(MemorySource("files", "", locator, *target, source_row_sha256(row)))
        return sources

    def test_surviving_duplicate_is_ambiguous_for_both_original_rows(self):
        original = self.base / "original"
        candidates = [self.row, self.row]
        source, summary = self.make_run(original, candidates)
        with source.write_transaction() as connection:
            sources = self.sources(connection, original, summary, candidates)
            self.assertEqual(len({s.target_id for s in sources}), 2)
            write_entries(connection, run_case_id(original), [MemoryDraft("fact", "two rows", sources=sources)],
                          author="operator")
        result, (entry,) = self.replay(original, original, [self.row])
        self.assertEqual([s["target_type"] for s in entry["sources"]], [UNRESOLVED_TARGET, UNRESOLVED_TARGET])
        self.assertEqual([s["locator"] for s in entry["sources"]], [s.locator for s in sources])
        self.assertEqual([s["row_sha256"] for s in entry["sources"]], [s.row_sha256 for s in sources])
        (record,) = result["case_memory"]
        self.assertEqual([r["reason"] for r in record["relinked"]], ["row-ambiguous", "row-ambiguous"])
