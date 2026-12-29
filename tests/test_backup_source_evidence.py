import io
import sqlite3
import tarfile
import tempfile
import unittest
import zlib
from pathlib import Path

from rapidtriage.artifacts.mobile.adb_backup import collect_adb_backup
from rapidtriage.artifacts.mobile.collector.ios_sources import collect_ios_manifest_db


class BackupSourceTests(unittest.TestCase):
    def test_files(self):
        for columns in ("FILEID,DOMAIN,RELATIVEPATH,FLAGS", "fileid,domain,relativepath,flags"):
            with self.subTest(columns=columns), tempfile.TemporaryDirectory() as root:
                path = Path(root) / "Manifest.db"
                conn = sqlite3.connect(path)
                conn.execute(f"CREATE TABLE Files({columns})")
                paths = ["Library/SMS/sms.db", "Library/CallHistoryDB/CallHistory.storedata", "Library/AddressBook/AddressBook.sqlitedb"]
                conn.executemany("INSERT INTO Files VALUES(?,?,?,1)", [("a" * 40, "HomeDomain", p) for p in paths])
                conn.commit()
                conn.close()
                rows = [r.details for r in collect_ios_manifest_db(path) if r.artifact_type == "ios-backup-file"]
                self.assertEqual([r["file_id"] for r in rows], ["a" * 40] * 3)
                self.assertTrue(all(p in r["logical_path"] for p, r in zip(paths, rows, strict=True)))
