"""Case isolation and evidence provenance when a run is replayed."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core import review_carryover
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import (
    UNRESOLVED_TARGET,
    MemoryDraft,
    MemorySource,
    build_brief,
    get_entry,
    integrity_warnings,
    list_entries,
    memory_refs_for_target,
    write_entries,
)
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.review_carryover import carry_review_decisions
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id
from tests.test_d26_submission import HAS_FASTAPI, run_cli

if HAS_FASTAPI:
    from rapidtriage.core.jobs import RunJobStore
    from tests.test_rapidtriage_api import api_test_client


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
        # WHY: the unrelated case even matches the current folder name, so ownership must come from import provenance.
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

    def test_carry_preserves_the_verdict_when_the_note_was_written(self):
        original = self.base / "original"
        source, summary = self.make_run(original, [self.row])
        with source.connect() as connection:
            (cited,) = self.sources(connection, original, summary, [self.row])
        mark = {"case_id": run_case_id(original), "target_type": cited.target_type,
                "target_id": cited.target_id, "reviewer": "operator"}
        source.mark_review(**mark, status="unreviewed", note="inspect")
        original_review = source.mark_review(**mark, status="relevant")
        with source.write_transaction() as connection:
            write_entries(connection, run_case_id(original), [MemoryDraft("fact", "prior", sources=[cited])],
                          author="operator")
        changed_review = source.mark_review(**mark, status="excluded")
        with source.write_transaction() as connection:
            write_entries(connection, run_case_id(original), [MemoryDraft("fact", "current", sources=[cited])],
                          author="operator")

        _, (current, prior) = self.replay(original, original, [self.row])
        prior_source = prior["sources"][0]
        self.assertEqual((prior_source["verdict_status"], prior_source["verdict_version"]),
                         ("relevant", original_review["version"]))
        self.assertEqual(current["sources"][0]["verdict_version"], changed_review["version"])
        replay = self.base / "replay"
        replay_case = run_case_id(replay)
        with CaseDatabase(replay / CASE_DB_FILE_NAME).connect() as connection:
            entry = get_entry(connection, replay_case, prior["citation_id"])
            (stale,) = build_brief(connection, replay_case)["stale"]
            refs = memory_refs_for_target(connection, replay_case, prior_source["target_type"], prior_source["target_id"])
            # WHY: a carried note keeps its original verdicts; its replay audit row must record exactly those.
            self.assertEqual(integrity_warnings(connection, replay_case), [])
        self.assertEqual((stale["citation_id"], stale["was"], stale["now"]), (prior["citation_id"], "relevant", "excluded"))
        local_version = entry["sources"][0]["verdict_now"]["version"]
        self.assertNotEqual(local_version, original_review["version"])
        self.assertEqual(entry["events"][0]["payload"]["carried_from"]["replay_verdict_versions"], [local_version])
        # WHY: both notes cite original history versions, not this DB's verdict versions. A new note in the replay cites local history.
        self.assertEqual(refs, {})
        destination = CaseDatabase(replay / CASE_DB_FILE_NAME)
        with destination.write_transaction() as connection:
            cited = MemorySource("files", "", prior_source["locator"], prior_source["target_type"],
                                 prior_source["target_id"], prior_source["row_sha256"])
            (local,) = write_entries(connection, replay_case, [MemoryDraft("fact", "local", sources=[cited])], author="operator")
            self.assertEqual(memory_refs_for_target(connection, replay_case, cited.target_type, cited.target_id),
                             {local_version: [local["citation_id"]]})

    def test_a_read_only_original_folder_still_carries_its_review_marks(self):
        original = self.base / "original"
        source, summary = self.make_run(original, [self.row])
        with source.connect() as connection:
            (cited,) = self.sources(connection, original, summary, [self.row])
        source.mark_review(case_id=run_case_id(original), target_type=cited.target_type, target_id=cited.target_id,
                           reviewer="operator", status="relevant")
        original.chmod(0o555)
        try:
            result, _ = self.replay(original, original, [self.row])
        finally:
            original.chmod(0o755)
        self.assertEqual(result["summary"]["case_db_marks"], {"found": 1, "carried": 1, "not_carried": 0})


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CaseMemoryReplayApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.selection = self.base / "selection"
        self.selection.mkdir()
        (self.selection / "sample.txt").write_text("synthetic", encoding="utf-8")
        self.original = self.base / "original"
        self.replay = self.base / "replay"
        self.client = api_test_client(RunJobStore(), case_db_roots=[str(self.base)])
        self.addCleanup(self.client.close)

    def import_cli_run(self, *options):
        self.assertEqual(run_cli(str(self.selection), "--output-dir", str(self.original), "--mode", "fraud",
                                 "--skip-group", "messaging", "--skip-group", "mobile", *options), 0)
        imported = self.client.post("/api/runs/import", json={"output_dir": str(self.original)})
        imported.raise_for_status()
        return imported.json()["run_id"]

    def write_note(self, run_id):
        url = f"/api/runs/{run_id}/memory"
        written = self.client.post(url, json={"entries": [{"kind": "open_item", "text": "pending check"}]})
        written.raise_for_status()
        self.assertEqual(written.json()["case_id"], f"run-{run_id}")
        brief = self.client.get(url + "/brief").json()
        self.assertEqual(brief["counts"]["active"], 1)
        self.assertIn("pending check", brief["text"])
        return written.json()["entries"][0]["citation_id"]

    def replay_audit(self):
        code = run_cli(str(self.selection), "--output-dir", str(self.replay),
                       "--replay-audit", str(self.original / "rapidtriage-run-audit.json"))
        record = json.loads((self.replay / "rapidtriage-review-carryover.json").read_text(encoding="utf-8"))
        return code, record

    def assert_carried(self, record, citation_id):
        self.assertEqual(record["summary"]["case_memory"], {"found": 1, "carried": 1, "not_carried": 0})
        (carried,) = record["case_memory"]
        self.assertEqual(carried["citation_id"], citation_id)
        with CaseDatabase(self.replay / CASE_DB_FILE_NAME).connect() as connection:
            (note,) = list_entries(connection, run_case_id(self.replay), states=("active",))
        self.assertEqual((note["text"], note["citation_id"]), ("pending check", carried["replay_citation_id"]))

    def test_replay_carries_note_from_imported_runs_api_case(self):
        run_id = self.import_cli_run()
        ensured = self.client.post(f"/api/runs/{run_id}/case-db/ensure", json={"case_id": f"run-{run_id}"})
        ensured.raise_for_status()
        citation_id = self.write_note(run_id)
        code, record = self.replay_audit()
        self.assertEqual(code, 0)
        self.assert_carried(record, citation_id)

    def test_replay_accounts_for_lazy_note_when_persist_was_skipped(self):
        run_id = self.import_cli_run("--skip-task", "persist")
        self.assertFalse((self.original / CASE_DB_FILE_NAME).exists())
        citation_id = self.write_note(run_id)
        code, record = self.replay_audit()
        self.assertEqual(record["summary"]["case_memory"], {"found": 1, "carried": 0, "not_carried": 1})
        (withheld,) = record["case_memory"]
        self.assertEqual((withheld["citation_id"], withheld["reason"]), (citation_id, "replay-case-db-missing"))
        self.assertNotEqual(code, 0)
        self.assertFalse((self.replay / CASE_DB_FILE_NAME).exists())

    def test_older_import_uses_recorded_summary_after_folder_is_moved(self):
        run_id = self.import_cli_run()
        database = CaseDatabase(self.original / CASE_DB_FILE_NAME)
        # WHY: the original API wrote a run.imported event without the API job id (legacy provenance).
        database.import_run_output(self.original, case_id=f"run-{run_id}")
        citation_id = self.write_note(run_id)
        separate = "run-0123456789ab"
        ensured = self.client.post(f"/api/runs/{run_id}/case-db/ensure", json={"case_id": separate})
        ensured.raise_for_status()
        with database.write_transaction() as connection:
            write_entries(connection, separate, [MemoryDraft("decision", "independent")], author="operator")
        moved = self.base / "copy"
        self.original.rename(moved)
        self.original = moved
        code, record = self.replay_audit()
        self.assertEqual(code, 0)
        self.assert_carried(record, citation_id)

    def test_active_notes_in_competing_source_cases_are_withheld_separately(self):
        run_id = self.import_cli_run()
        database = CaseDatabase(self.original / CASE_DB_FILE_NAME)
        persisted_case = run_case_id(self.original)
        with database.write_transaction() as connection:
            (first,) = write_entries(connection, persisted_case, [MemoryDraft("decision", "first")], author="operator")
        api_case = f"run-{run_id}"
        self.client.post(f"/api/runs/{run_id}/case-db/ensure", json={"case_id": api_case}).raise_for_status()
        second_id = self.write_note(run_id)
        code, record = self.replay_audit()
        self.assertNotEqual(code, 0)
        self.assertEqual(record["summary"]["case_memory"], {"found": 2, "carried": 0, "not_carried": 2})
        self.assertEqual({(r["case_id"], r["citation_id"], r["reason"]) for r in record["case_memory"]},
                         {(persisted_case, first["citation_id"], "source-case-ambiguous"),
                          (api_case, second_id, "source-case-ambiguous")})
        with CaseDatabase(self.replay / CASE_DB_FILE_NAME).connect() as connection:
            self.assertEqual(list_entries(connection, run_case_id(self.replay)), [])

    def test_unattributed_legacy_api_case_is_withheld(self):
        self.import_cli_run()
        database = CaseDatabase(self.original / CASE_DB_FILE_NAME)
        case_id = "run-0123456789ab"
        database.import_run_output(self.original, case_id=case_id)
        with database.write_transaction() as connection:
            (note,) = write_entries(connection, case_id, [MemoryDraft("open_item", "check")], author="operator")
        code, record = self.replay_audit()
        self.assertNotEqual(code, 0)
        self.assertEqual(record["summary"]["case_memory"], {"found": 1, "carried": 0, "not_carried": 1})
        self.assertEqual(record["case_memory"], [{"case_id": case_id, "citation_id": note["citation_id"],
                                                 "carried": False, "reason": "source-case-ambiguous"}])
        with CaseDatabase(self.replay / CASE_DB_FILE_NAME).connect() as connection:
            self.assertEqual(list_entries(connection, run_case_id(self.replay)), [])

    def test_lazy_note_from_api_started_run_reaches_existing_replay_database(self):
        options = {"root": str(self.selection), "mode": "fraud", "read_only": True, "wait": True,
                   "skip_groups": ["messaging", "mobile"]}
        started = self.client.post("/api/runs", json={**options, "output_dir": str(self.original), "skip_tasks": ["persist"]})
        started.raise_for_status()
        self.assertFalse((self.original / CASE_DB_FILE_NAME).exists())
        citation_id = self.write_note(started.json()["run_id"])
        target = self.client.post("/api/runs", json={**options, "output_dir": str(self.replay)})
        target.raise_for_status()
        summary = self.client.get(f"/api/runs/{target.json()['run_id']}/summary").json()
        record = carry_review_decisions(original_output=self.original, recorded_output_dir=str(self.original),
                                        recorded_root=str(self.selection), replay_output=self.replay, replay_summary=summary)
        self.assert_carried(record, citation_id)


class ReplayRowGroupTests(unittest.TestCase):
    """A cited or marked row keeps its pointer only when both runs hold the same group of copies."""

    @staticmethod
    def rows(name: str, artifacts: list[dict]) -> tuple[review_carryover._Rows, Path]:
        rows = review_carryover._Rows(Path(f"/out-{name}"), f"/out-{name}", "/root")
        path = Path(f"/out-{name}/artifacts.json")
        rows.payloads[path] = {"command": "artifacts", "artifacts": artifacts}
        return rows, path

    @staticmethod
    def event(n: int, data: dict, **extra: str) -> dict:
        return {"artifact_type": "eventlog-event", "path": "/root/x.evtx", "details": {"data": data, "n": n, **extra}}

    def find(self, original: list[dict], replay: list[dict], pointer: str) -> tuple[str | None, str]:
        (old, old_path), (new, new_path) = self.rows("o", original), self.rows("r", replay)
        return review_carryover._find_row(old, new, old_path, new_path, pointer)

    def test_identical_replay_keeps_nested_pointers_of_copied_events(self):
        copied = [self.event(1, {"a": 1}), self.event(1, {"a": 1}), self.event(2, {"a": 2})]
        self.assertEqual(self.find(copied, copied, "/artifacts/1/details"), ("/artifacts/1/details", "same-pointer"))

    def test_a_copy_gained_in_the_replay_is_ambiguous_with_or_without_new_diagnostics(self):
        original = [self.event(1, {"a": 1}), self.event(2, {"a": 2})]
        for extra in ({}, {"timestamp_source": "record-header"}):
            replay = [self.event(1, {"a": 1}, **extra), self.event(2, {"a": 2}, **extra), self.event(1, {"a": 1}, **extra)]
            for pointer in ("/artifacts/0", "/artifacts/0/details/data"):
                with self.subTest(extra=extra, pointer=pointer):
                    self.assertEqual(self.find(original, replay, pointer), (None, "row-ambiguous"))


class ReadOnlyOriginalTests(unittest.TestCase):
    def test_a_read_only_original_folder_without_notes_withholds_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            original, replay = Path(temporary) / "original", Path(temporary) / "replay"
            original.mkdir()
            replay.mkdir()
            database = CaseDatabase(original / CASE_DB_FILE_NAME)
            database.initialize()
            original.chmod(0o555)
            try:
                rows = review_carryover._Rows(original, str(original), "/root")
                replay_rows = review_carryover._Rows(replay, str(replay), "/root")
                self.assertEqual(review_carryover._carry_case_memory(rows, replay_rows, {}, {}, replay), [])
            finally:
                original.chmod(0o755)

    def test_an_unreadable_original_case_db_is_reported_not_taken_for_no_marks(self):
        with tempfile.TemporaryDirectory() as temporary:
            original, replay = Path(temporary) / "original", Path(temporary) / "replay"
            original.mkdir()
            replay.mkdir()
            (original / CASE_DB_FILE_NAME).write_bytes(b"not a database " * 256)
            rows = review_carryover._Rows(original, str(original), "/root")
            replay_rows = review_carryover._Rows(replay, str(replay), "/root")
            (entry,) = review_carryover._carry_case_db_marks(rows, replay_rows, {}, {}, replay)
        self.assertFalse(entry["carried"])
        self.assertTrue(str(entry["reason"]).startswith("case-db-marks-unreadable:"), entry)
