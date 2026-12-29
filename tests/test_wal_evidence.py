import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.sqlite_wal.preview import build_sqlite_wal_preview
from rapidtriage.core.sqlite_wal.trusted_diff import sqlite_trusted_semantic_diff_profile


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

    def test_desc(self):
        self.create("id INTEGER PRIMARY KEY DESC")
        self.db.executescript("INSERT INTO sms VALUES(NULL,'a','hello');")
        self.assertIsNone(self.db.execute("SELECT id FROM sms").fetchone()[0])
        cell = self.preview()["frames"][0]["page_profile"]["cell_profile"]["cells"][0]
        self.assertNotIn("rowid_alias_value", cell["schema_mapping"]["columns"][0])
