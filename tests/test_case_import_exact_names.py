"""Import should preserve all candidates and link an event only to the named file."""

import sqlite3
import unittest
from unittest.mock import patch

from rapidtriage.core.case_db.database import run_import
from tests.test_axiom_e3_review_tools import _insert_source, apply_schema


class ExactImportTests(unittest.TestCase):
    def test_case_distinct_files_and_archive_members(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.row_factory = sqlite3.Row
        apply_schema(db)
        db.execute("INSERT INTO case_record(case_id,name,citation_prefix,created_at,updated_at) VALUES('C','C','C','0','0')")
        source = _insert_source(db, "C", "demo")
        importer = run_import.RunImports()
        importer.connect = lambda: db
        importer._file_ids, importer._artifact_ids = {}, {}
        importer._unread_outputs, importer._hash_record_count = set(), 0
        importer._import_progress, importer.bulk_load = None, False
        output = {
            "candidates": [{"path": "A.txt", "size": 1}, {"path": "a.txt", "size": 2}],
            "inventory": [{"path": "B.bin"}, {"path": "b.bin"}],
            "events": [{"path": "a.txt", "timestamp": "2024-01-01T00:00:00Z"}],
        }
        with patch.object(run_import, "iter_output_member", lambda x, n, member, **kw: iter(output[member])):
            self.assertEqual(importer._import_files("C", source, {}, hash_files=False), 4)
            importer._import_timeline("C", source, {})
        row = db.execute("SELECT e.target,f.path,f.size_bytes FROM event e JOIN file_record f ON e.file_record_id=f.id").fetchone()
        self.assertEqual(tuple(row), ("a.txt", "a.txt", 2))
        self.assertIsNone(importer._file_id_for("A.TXT"))
        self.assertNotEqual(
            importer._document_file_id(db, "C", source, "demo.zip::X.txt", {}),
            importer._document_file_id(db, "C", source, "demo.zip::x.txt", {}),
        )
