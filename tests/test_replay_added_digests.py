"""Review marks survive a replay that only adds digests of the same bytes."""

import copy
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.core.artifacts import (
    finalize_artifact_payload,
    run_artifact_collection,
)
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.review_carryover import carry_review_decisions
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id
from tests.test_rapidtriage_macos_artifacts import build_macos_fixture
from tests.windows_artifact_fixtures import (
    ChromiumDownload,
    ChromiumVisit,
    _write_chromium_history,
)

OUTPUT = "artifacts_macos-system"
DIGEST_ROW_TYPES = {"macos-browser-history-downloads", "macos-quarantine-event", "macos-tcc-permission"}


def recorded_before_added_digests(value):
    """``value`` as a collector without MD5/SHA-1 beside SHA-256 or snapshot copy digests wrote it."""
    if isinstance(value, dict):
        if value.get("sha256") and set(value) <= {"md5", "sha1", "sha256"}:
            return {"sha256": value["sha256"]}
        return {
            key: recorded_before_added_digests(item)
            for key, item in value.items()
            if not (key == "database_hashes" and "profile_version" in value)
        }
    if isinstance(value, list):
        return [recorded_before_added_digests(item) for item in value]
    return value


def index_run(folder: Path, evidence: Path, payload: dict) -> tuple[CaseDatabase, dict]:
    folder.mkdir()
    path = folder / "macos.json"
    path.write_text(json.dumps(finalize_artifact_payload(copy.deepcopy(payload))), encoding="utf-8")
    summary = {"root": str(evidence), "outputs": {OUTPUT: str(path)}}
    (folder / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    database = CaseDatabase(folder / CASE_DB_FILE_NAME)
    database.initialize()
    database.import_run_output(summary, case_id=run_case_id(folder), hash_files=False)
    return database, summary


class AddedDigestReplayTests(unittest.TestCase):
    def carry(self, base: Path, *, change_quarantine_sha256: bool) -> dict[str, tuple[bool, str]]:
        evidence = base / "evidence"
        build_macos_fixture(evidence)
        moment = datetime(2025, 5, 1, tzinfo=timezone.utc)
        _write_chromium_history(
            evidence / "Users/alice/Library/Application Support/Google/Chrome/Default/History",
            visits=[ChromiumVisit("https://example.test/c", "C", moment)],
            downloads=[ChromiumDownload("https://example.test/c.zip", "/Users/alice/Downloads/c.zip", moment, 10)],
        )
        current = run_artifact_collection(evidence, kind="macos-system", use_cache=False)
        older = recorded_before_added_digests(current)
        slots = [i for i, row in enumerate(current["artifacts"]) if row["artifact_type"] in DIGEST_ROW_TYPES]
        self.assertEqual(len(slots), 4)
        for slot in slots:
            self.assertNotEqual(older["artifacts"][slot]["details"], current["artifacts"][slot]["details"])
        if change_quarantine_sha256:
            row = next(row for row in older["artifacts"] if row["artifact_type"] == "macos-quarantine-event")
            row["details"]["source_hashes"]["sha256"] = "0" * 64

        original, replay = base / "original", base / "replay"
        source, summary = index_run(original, evidence, older)
        with source.connect() as connection:
            locator = RunLocatorIndex(connection, run_case_id(original), summary["outputs"])
            targets = {slot: locator.resolve("artifacts", f"/artifacts/{slot}", "macos-system") for slot in slots}
        for slot, (target_type, target_id) in targets.items():
            source.mark_review(
                case_id=run_case_id(original), target_type=target_type, target_id=target_id,
                status="relevant", note=current["artifacts"][slot]["artifact_type"] + f" {slot}",
            )
        _, replay_summary = index_run(replay, evidence, current)
        record = carry_review_decisions(
            original_output=original, recorded_output_dir=str(original), recorded_root=str(evidence),
            replay_output=replay, replay_summary=replay_summary,
        )
        return {entry["note"]: (entry["carried"], entry.get("match") or entry["reason"]) for entry in record["case_db_marks"]}

    def test_marks_on_rows_that_gained_digests_carry_into_the_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            outcome = self.carry(Path(temp).resolve(), change_quarantine_sha256=False)
        self.assertEqual(len(outcome), 4)
        self.assertTrue(all(carried for carried, _ in outcome.values()), outcome)

    def test_a_changed_sha256_still_stops_the_mark(self):
        with tempfile.TemporaryDirectory() as temp:
            outcome = self.carry(Path(temp).resolve(), change_quarantine_sha256=True)
        refused = {note: how for note, (carried, how) in outcome.items() if not carried}
        self.assertEqual(list(refused.values()), ["row-changed"], outcome)
        self.assertTrue(next(iter(refused)).startswith("macos-quarantine-event"))


if __name__ == "__main__":
    unittest.main()
