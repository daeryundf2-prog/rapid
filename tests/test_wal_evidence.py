import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.sqlite_wal.preview import build_sqlite_wal_preview
from rapidtriage.core.sqlite_wal.trusted_diff import (
    sqlite_trusted_semantic_diff_profile,
)


class WalEvidenceTests(unittest.TestCase):
    def create(self, column="id INTEGER PRIMARY KEY"):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "sample.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(f"PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA secure_delete=OFF;"
                              f"CREATE TABLE sms({column},sender,body); PRAGMA wal_checkpoint(TRUNCATE);")

    def preview(self, limit=20):
        return build_sqlite_wal_preview(database_path=self.path, max_frames=limit, tool_resolver=lambda _: None)["wal"]

    def test_checkpoint(self):
        self.create()
        self.db.executescript("INSERT INTO sms VALUES(NULL,'a','hello');ALTER TABLE sms RENAME TO notes;"
                              "ALTER TABLE notes RENAME COLUMN sender TO owner;PRAGMA wal_checkpoint(PASSIVE);")
        for limit in (1, 20):
            with self.subTest(limit=limit):
                page = self.preview(limit)["frames"][0]["page_profile"]
                self.assertNotIn("table_name", page.get("schema_mapping", {}))
                self.assertNotIn("schema_mapping", page["cell_profile"]["cells"][0])

    def test_growth(self):
        self.create()
        text = "x" * 900
        self.db.executescript("".join(f"INSERT INTO sms VALUES(NULL,'a','{text}');" for _ in range(9)) + "PRAGMA wal_checkpoint(PASSIVE);")
        for limit in (1, 20):
            with self.subTest(limit=limit):
                wal = self.preview(limit)
                self.assertEqual(wal["frames"][0]["page_profile"]["schema_mapping"]["table_name"], "sms")
                self.assertEqual(wal["earlier_frames_schema"], "same")

    def test_desc(self):
        self.create("id INTEGER PRIMARY KEY DESC")
        self.db.executescript("INSERT INTO sms VALUES(NULL,'a','hello');")
        self.assertIsNone(self.db.execute("SELECT id FROM sms").fetchone()[0])
        cell = self.preview()["frames"][0]["page_profile"]["cell_profile"]["cells"][0]
        self.assertNotIn("rowid_alias_value", cell["schema_mapping"]["columns"][0])

    def compare(self, csv):
        path = self.path.with_suffix(".csv")
        path.write_text(csv, encoding="utf-8")
        result = sqlite_trusted_semantic_diff_profile(self.preview(), {"status": "complete", "exports": [{"path": str(path)}]})
        self.assertEqual(result["status"], "no-match")

    def deleted(self):
        self.create()
        self.db.executescript("INSERT INTO sms VALUES(1,'a','hello'),(2,'b','world'),(3,'c','other'),(4,'d','still');"
                              "PRAGMA wal_checkpoint(TRUNCATE);BEGIN;DELETE FROM sms WHERE id=3;DELETE FROM sms WHERE id=2;COMMIT;")

    def test_identity(self):
        self.deleted()
        self.compare("table,id,sender,body\nsms,2,z,wrong")

    def test_bom(self):
        self.deleted()
        self.compare("\ufefftable,id,sender,body\nnotes,2,b,world")

    def test_shadow(self):
        self.create("rowid TEXT")
        self.db.executescript("INSERT INTO sms VALUES(NULL,'a','hello'),(NULL,'b','world'),(NULL,'c','other'),('2','b','wrong');"
                              "PRAGMA wal_checkpoint(TRUNCATE);BEGIN;DELETE FROM sms WHERE _rowid_=3;DELETE FROM sms WHERE _rowid_=2;COMMIT;")
        self.compare("table,rowid,_rowid_,sender,body\nsms,2,4,b,wrong")
