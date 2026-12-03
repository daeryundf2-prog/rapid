"""A case DB import can outlive the output files it indexed."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.artifacts import (
    finalize_artifact_payload,
    run_artifact_collection,
)
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.review_carryover import carry_review_decisions
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id


class IndexedArtifactReplayTests(unittest.TestCase):
    def check_replay(self, base, stale_side, streamed, *, profile_only=False, bulk_load=None):
        evidence = base / "input"
        logs = evidence / "Windows/System32/winevt/Logs"
        logs.mkdir(parents=True)

        def events(first):
            xml = "".join(
                f"<Event><System><EventID>17</EventID><EventRecordID>{i}</EventRecordID>"
                "<Channel>System</Channel></System></Event>"
                for i in (first, first + 1)
            )
            (logs / "sample.xml").write_text(f"<Events>{xml}</Events>", encoding="utf-8")
            return run_artifact_collection(evidence, kind="eventlog", use_cache=False)

        old, new = events(10), events(12)
        slot = next(i for i, row in enumerate(old["artifacts"]) if row["artifact_type"] == "eventlog-event")
        pointer = f"/artifacts/{slot}"

        def write_stage(folder, rows):
            path = folder / "eventlog.json"
            stream = path.with_suffix(".jsonl") if streamed else None
            payload = finalize_artifact_payload(copy.deepcopy(old if profile_only else rows), records_path=stream)
            if profile_only:
                # WHY: Identical record bytes isolate the source hash stored in the shared artifact profile.
                profile = payload["artifact_type_profiles"]["eventlog-event"]
                char = "a" if rows is old else "b"
                profile["artifact_record"]["source"]["hashes"] = {"sha256": char * 64}
            path.write_text(json.dumps(payload), encoding="utf-8")
            return {"root": str(evidence), "outputs": {"artifacts_eventlog": str(path)}}

        def index(folder, rows):
            folder.mkdir()
            summary = write_stage(folder, rows)
            (folder / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
            database = CaseDatabase(folder / CASE_DB_FILE_NAME, bulk_load=streamed if bulk_load is None else bulk_load)
            database.initialize()
            database.import_run_output(summary, case_id=run_case_id(folder), hash_files=False)
            return database, summary

        original, replay = base / "original", base / "replay"
        source, summary = index(original, old)
        with source.connect() as connection:
            targets = RunLocatorIndex(connection, run_case_id(original), summary["outputs"])
            target_type, target_id = targets.resolve("artifacts", pointer, "eventlog")
        source.mark_review(
            case_id=run_case_id(original),
            target_type=target_type,
            target_id=target_id,
            status="relevant",
            note="reviewed event 10",
        )
        if stale_side == "original":
            write_stage(original, new)
        destination, replay_summary = index(replay, old if stale_side is None else new)
        if stale_side == "replay":
            write_stage(replay, old)
        record = carry_review_decisions(
            original_output=original,
            recorded_output_dir=str(original),
            recorded_root=str(evidence),
            replay_output=replay,
            replay_summary=replay_summary,
        )
        (decision,) = record["case_db_marks"]
        with destination.connect() as connection:
            marks = [tuple(row) for row in connection.execute("SELECT status, note FROM review_mark")]
        if stale_side:
            self.assertFalse(decision["carried"])
            self.assertEqual(decision["reason"], f"{stale_side}-case-db-row-stale")
            self.assertEqual(marks, [])
        else:
            self.assertTrue(decision["carried"], decision)
            self.assertEqual(marks, [("relevant", "reviewed event 10")])

    def test_output_and_its_index_must_agree_at_both_ends_of_replay(self):
        for streamed in (False, True):
            for stale in (None, "original", "replay"):
                with (
                    self.subTest(streamed=streamed, stale=stale),
                    tempfile.TemporaryDirectory() as tmp,
                ):
                    self.check_replay(Path(tmp).resolve(), stale, streamed)

    def test_changed_profile_source_hash_invalidates_both_import_layouts(self):
        for bulk in (False, True):
            for side in (None, "original", "replay"):
                with self.subTest(bulk=bulk, side=side), tempfile.TemporaryDirectory() as tmp:
                    self.check_replay(Path(tmp).resolve(), side, True, profile_only=True, bulk_load=bulk)
