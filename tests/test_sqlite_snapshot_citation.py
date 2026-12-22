"""Rows read from a private SQLite copy cite the bytes of that copy, on replay too."""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.artifacts import (
    finalize_artifact_payload,
    run_artifact_collection,
)
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.run_locator import RunLocatorIndex
from rapidtriage.core.review_carryover import carry_review_decisions
from rapidtriage.core.run.persist import CASE_DB_FILE_NAME, run_case_id
from rapidtriage.core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from rapidtriage.core.submission import compute_hashes

QUARANTINE = "Users/sample/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
OUTPUT = "artifacts_macos-system"


def write_quarantine_database(path: Path, urls: list[str], *, wal: bool) -> None:
    """One event per URL; with ``wal`` the rows exist only in the ``-wal`` file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        producer = Path(tmp) / "producer.db"
        with closing(sqlite3.connect(producer)) as connection:
            connection.execute("PRAGMA journal_mode=" + ("WAL" if wal else "DELETE"))
            connection.execute(
                "CREATE TABLE LSQuarantineEvent (LSQuarantineTimeStamp REAL, LSQuarantineAgentName TEXT, "
                "LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT, LSQuarantineSenderName TEXT)"
            )
            connection.commit()
            if wal:
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            connection.executemany(
                "INSERT INTO LSQuarantineEvent VALUES (?, 'Mail', ?, '', '')",
                [(700000000 - index, url) for index, url in enumerate(urls)],
            )
            connection.commit()
            shutil.copyfile(producer, path)
            if wal:
                shutil.copyfile(f"{producer}-wal", f"{path}-wal")


class DatabaseCopyTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name).resolve() / "store.db"

    def test_digests_describe_the_copy_when_the_source_changed_after_it_was_hashed(self) -> None:
        write_quarantine_database(self.path, ["https://example.test/before"], wal=False)
        earlier = compute_hashes(self.path)
        write_quarantine_database(self.path, ["https://example.test/after"], wal=False)
        database_copy = DatabaseCopy()
        with open_sqlite_snapshot(self.path, database_copy=database_copy) as connection:
            (url,) = connection.execute("SELECT LSQuarantineDataURLString FROM LSQuarantineEvent").fetchone()
            copied = database_copy.path.read_bytes()
        self.assertEqual(url, "https://example.test/after")
        self.assertEqual(
            database_copy.hashes, {name: hashlib.new(name, copied).hexdigest() for name in ("md5", "sha1", "sha256")}
        )
        self.assertEqual(database_copy.size, len(copied))
        self.assertNotEqual(database_copy.hashes["sha256"], earlier["sha256"])

    def test_wal_is_named_only_when_rows_could_come_from_it(self) -> None:
        for wal in (False, True):
            with self.subTest(wal=wal):
                write_quarantine_database(self.path, ["https://example.test/a"], wal=wal)
                database_copy = DatabaseCopy()
                with open_sqlite_snapshot(self.path, database_copy=database_copy):
                    pass
                if not wal:
                    self.assertEqual(database_copy.citation(), {})
                    continue
                files = {item["name"]: item["sha256"] for item in database_copy.citation()["source_snapshot"]["files"]}
                wal_path = Path(f"{self.path}-wal")
                self.assertEqual(files[wal_path.name], hashlib.sha256(wal_path.read_bytes()).hexdigest())
                self.assertEqual(files[self.path.name], database_copy.hashes["sha256"])


class ReplayTests(unittest.TestCase):
    """A review mark follows its row into a replay of the same evidence by a version that names the WAL."""

    def carry(self, change_original) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            evidence = base / "evidence"
            write_quarantine_database(evidence / QUARANTINE, ["https://example.test/a", "https://example.test/b"], wal=True)
            replayed = run_artifact_collection(evidence, kind="macos-system", use_cache=False)
            slot = next(i for i, row in enumerate(replayed["artifacts"]) if row["artifact_type"] == "macos-quarantine-event")
            self.assertIn("source_snapshot", replayed["artifacts"][slot]["details"])
            earlier = copy.deepcopy(replayed)
            for row in earlier["artifacts"]:
                change_original(row["details"])
            source, summary = self.index(base / "original", evidence, earlier)
            with source.connect() as connection:
                locator = RunLocatorIndex(connection, run_case_id(base / "original"), summary["outputs"])
                target_type, target_id = locator.resolve("artifacts", f"/artifacts/{slot}", "macos-system")
            source.mark_review(
                case_id=run_case_id(base / "original"), target_type=target_type, target_id=target_id,
                status="relevant", note="reviewed",
            )
            _, replay_summary = self.index(base / "replay", evidence, replayed)
            (mark,) = carry_review_decisions(
                original_output=base / "original", recorded_output_dir=str(base / "original"),
                recorded_root=str(evidence), replay_output=base / "replay", replay_summary=replay_summary,
            )["case_db_marks"]
            return mark

    @staticmethod
    def index(folder: Path, evidence: Path, payload: dict) -> tuple[CaseDatabase, dict]:
        folder.mkdir()
        path = folder / "macos.json"
        path.write_text(json.dumps(finalize_artifact_payload(copy.deepcopy(payload))), encoding="utf-8")
        summary = {"root": str(evidence), "outputs": {OUTPUT: str(path)}}
        (folder / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        database = CaseDatabase(folder / CASE_DB_FILE_NAME)
        database.initialize()
        database.import_run_output(summary, case_id=run_case_id(folder), hash_files=False)
        return database, summary

    def test_mark_on_a_row_recorded_without_the_wal_identity_is_carried(self) -> None:
        mark = self.carry(lambda details: details.pop("source_snapshot", None))
        self.assertTrue(mark["carried"], mark)

    def test_another_database_or_wal_digest_stops_the_mark(self) -> None:
        def other_database(details: dict) -> None:
            details.pop("source_snapshot", None)
            if "source_hashes" in details:
                details["source_hashes"] = {"sha256": "0" * 64}

        def other_wal(details: dict) -> None:
            if "source_snapshot" in details:
                details["source_snapshot"]["files"][1]["sha256"] = "0" * 64

        for change in (other_database, other_wal):
            with self.subTest(change=change.__name__):
                mark = self.carry(change)
                self.assertFalse(mark["carried"], mark)
                self.assertEqual(mark["reason"], "row-changed")


if __name__ == "__main__":
    unittest.main()
