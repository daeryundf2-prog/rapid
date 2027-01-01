"""Synthetic boundary cases for exported records and their source attribution."""

import sqlite3
import tempfile
import unittest
from pathlib import Path


class ExportRegressionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def database(self, path):
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        return connection

    def test_rerun_does_not_remove_unrelated_review_files(self):
        p = self.root / "example.db"
        self.database(p).execute("create table data(value)")
        output = self.root / "out"
        first = self.preview(p, output)
        directory = Path(first["safe_copy"]["copy_directory"])
        memo = directory / "review.txt"
        memo.write_text("keep", encoding="utf-8")
        second = self.preview(p, output)
        self.assertNotEqual(str(directory), second["safe_copy"]["copy_directory"])
        self.assertEqual(memo.read_text(encoding="utf-8"), "keep")

    def preview(self, p, output=None):
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        return build_sqlite_wal_preview(
            database_path=p, output_dir=output, tool_resolver=lambda _: None
        )

    def test_preview_rerun_ignores_old_exports(self):

        import subprocess

        p = self.root / "notes.db"
        with self.database(p) as db:
            db.execute("create table note(body)")
        output = self.root / "review"
        self.preview(p, output)
        old = output / "trusted-tool-output" / "old.csv"
        old.write_text("rowid,name\n1,Tea\n", encoding="utf-8")
        from rapidtriage.core.sqlite_wal import build_sqlite_wal_preview

        r = build_sqlite_wal_preview(
            database_path=p,
            output_dir=output,
            tool_resolver=lambda _: "stub",
            command_runner=lambda cmd, **kw: subprocess.CompletedProcess(
                cmd, 0, "", ""
            ),
        )
        self.assertTrue(old.exists())
        self.assertEqual(r["trusted_tool_profile"]["exports"], [])
        self.assertFalse(
            r["trusted_tool_profile"]["summary"]["ready_for_candidate_diff"]
        )

    def diff(self, data):
        from rapidtriage.core.sqlite_wal.trusted_diff import (
            sqlite_trusted_semantic_diff_profile,
        )

        path = self.root / "export.csv"
        path.write_text("rowid,id,name,body\n" + data, encoding="utf-8")
        cols = [
            {"name": k, "value_preview": {"text_preview": v}}
            for k, v in [("id", "19"), ("name", "Bo"), ("body", "lunch")]
        ]
        candidate = {
            "candidate_index": 1,
            "rowid": 7,
            "schema_mapping": {"columns": cols},
        }
        wal = {
            "frames": [
                {
                    "page_profile": {
                        "deleted_record_candidate_profile": {"candidates": [candidate]}
                    }
                }
            ]
        }
        return sqlite_trusted_semantic_diff_profile(
            wal, {"status": "complete", "exports": [{"path": str(path)}]}
        )

    def test_explicit_rowid_outranks_ordinary_id(self):

        self.assertEqual(self.diff("12,7,Bo,dinner\n")["status"], "no-match")
        self.assertEqual(self.diff("7,19,Bo,lunch\n")["status"], "matched")

    def test_mboxcl_body(self):
        from rapidtriage.artifacts.email.sources import collect_mbox

        p = self.root / "menu.mbox"
        body = "오늘\n\nFrom me Tue Jun 10 10:00:00 2025\nSee you\n".encode()
        p.write_bytes(
            b"From a\nSubject: Lunch\nContent-Length: %d\n\n" % len(body)
            + body
            + b"\nFrom b\nSubject: Dinner\n\nHello"
        )
        self.assertEqual(
            [
                r.details["subject"]
                for r in collect_mbox(p)
                if r.artifact_type == "email-message"
            ],
            ["Lunch", "Dinner"],
        )

    def test_incomplete_csv_cannot_prove_a_miss(self):

        result = self.diff("9,1,Yu,coffee\n" * 10000 + "7,19,Bo,lunch\n")
        self.assertEqual(result["status"], "partial-comparison")
        self.assertTrue(result["anomalies"])

    def test_wal_presence_is_not_a_copy(self):

        p = self.root / "memo.db"
        db = self.database(p)
        db.executescript("pragma journal_mode=wal;create table test(n);")
        r = self.preview(p)
        self.assertTrue(r["recovery_scope"]["wal_detected"])
        self.assertFalse(r["safe_copy"]["wal_copied"])
