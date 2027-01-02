"""Case-memory brief snapshots and their change cursors."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import (
    MemoryDraft,
    MemorySource,
    build_brief,
    get_entry,
    write_entries,
)
from rapidtriage.core.case_db.earlier_decisions import ANSWER_TABLE, ANSWER_TABLE_SQL
from rapidtriage.core.run.persist import run_case_id


class CaseMemoryBriefTests(unittest.TestCase):
    def test_note_committed_between_list_and_watermark_appears_in_next_delta(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / "case.db"
            database = CaseDatabase(path)
            database.create_case(case_id="sample", name="sample")

            def add_note(text: str) -> str:
                with database.write_transaction() as writer:
                    entry, = write_entries(writer, "sample", [MemoryDraft("open_item", text)], author="operator")
                    return str(entry["citation_id"])

            add_note("first")
            added = []
            with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as reader:
                def commit_before_watermark(sql: str) -> None:
                    if not added and "MAX(id)" in sql and "case_memory_event" in sql:
                        added.append(add_note("second"))

                reader.set_trace_callback(commit_before_watermark)
                first = build_brief(reader, "sample")
                reader.set_trace_callback(None)
                delta = build_brief(reader, "sample", since=first["brief_id"])
                fresh = build_brief(reader, "sample")

            self.assertEqual((first["counts"]["active"], fresh["counts"]["active"]), (1, 2))
            self.assertEqual(len(added), 1)
            self.assertEqual([change["citation_id"] for change in delta["changes_since"]], added)

    def test_same_named_run_briefs_distinguish_content_and_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            previous = None
            # WHY: each independent DB uses the same case ID, citation ID, timestamp and watermarks.
            for index, (text, author) in enumerate((
                ("first note", "operator"), ("second note", "operator"), ("second note", "reviewer"),
            )):
                path = Path(folder) / str(index) / "output" / "case.db"
                case_id = run_case_id(path.parent)
                database = CaseDatabase(path)
                database.create_case(case_id=case_id, name="sample")
                with database.write_transaction() as writer:
                    write_entries(writer, case_id, [MemoryDraft("open_item", text)], author=author,
                                  created_at="2026-01-01T00:00:00Z")
                    current = build_brief(writer, case_id)
                    if previous is not None:
                        self.assertNotEqual(previous["text"], current["text"])
                        self.assertNotEqual(previous["brief_id"], current["brief_id"])
                        delta = build_brief(writer, case_id, since=previous["brief_id"])
                        self.assertFalse(delta["unchanged"])
                previous = current

    def test_repeated_citations_share_verdict_and_schema_reads(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            database = CaseDatabase(Path(folder) / "case.db")
            database.create_case(case_id="sample", name="sample")
            source = MemorySource("timeline", "", "/events/0", "event", "1", "a" * 64)
            with database.write_transaction() as writer:
                drafts = [MemoryDraft("fact", f"sample {index}", sources=[source]) for index in range(50)]
                write_entries(writer, "sample", drafts, author="operator")
            with closing(sqlite3.connect(database.path)) as reader:
                first = build_brief(reader, "sample")
                queries = Counter()
                reader.set_trace_callback(lambda sql: queries.update([sql.lstrip().split()[0].upper()]))
                delta = build_brief(reader, "sample", since=first["brief_id"])
                reader.set_trace_callback(None)
            self.assertTrue(delta["unchanged"])
            self.assertEqual(delta["text"], "")
            # WHY: fixed case metadata reads and one batch of sources and verdicts (no per-row SQLite query).
            self.assertLessEqual(queries["SELECT"] + queries["PRAGMA"], 12, queries)

    def test_one_note_does_not_scan_unrelated_confirmations(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            database = CaseDatabase(Path(folder) / "case.db")
            database.create_case(case_id="sample")
            source = MemorySource("files", "", "/candidates/0", "file_record", "1", "a" * 64)
            with database.write_transaction() as writer:
                entry, = write_entries(writer, "sample", [MemoryDraft("fact", "sample", sources=[source])], author="operator")
                writer.execute(ANSWER_TABLE_SQL)
                writer.executemany(
                    f"INSERT INTO {ANSWER_TABLE} VALUES ('sample', 'file_record', ?, 'confirmed', ?, 'operator', '')",
                    [(str(i), str(i + 10000)) for i in range(2, 10002)],
                )
                # A full scan takes more than 10,000 VM instructions even before reading the verdict.
                writer.set_progress_handler(lambda: 1, 10000)
                try:
                    result = get_entry(writer, "sample", entry["citation_id"])
                finally:
                    writer.set_progress_handler(None, 0)
                self.assertEqual(result["sources"][0]["verdict_now"]["status"], "unreviewed")
