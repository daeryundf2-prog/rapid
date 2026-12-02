"""Case-memory brief snapshots and their change cursors."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.case_memory import MemoryDraft, build_brief, write_entries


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
