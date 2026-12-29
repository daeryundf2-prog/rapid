import gzip
import plistlib
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider


class CollectionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def put(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def collect(self):
        return [r.details for r in MacOsSystemArtifactsProvider().collect(self.root)]

    def test_native_only_volume(self):
        body = "Users/u/문서.txt".encode() + b"\0" + struct.pack("<QIQ", 12, 1, 43)
        self.put(
            ".fseventsd/000000000000000c",
            gzip.compress(struct.pack("<4s4xI", b"2SLD", 12 + len(body)) + body),
        )
        self.put("etc/crontab", "0 8 * * * u date")
        (row,) = self.collect()
        self.assertEqual(row["fsevents_status"], "parsed")
        self.assertEqual(row["fsevents_records"][0]["event_id"], 12)

    def test_launch_agent_owner(self):
        self.put(
            "Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", Program="/bin/date", RunAtLoad=True)),
        )
        self.assertEqual(
            [r["owner"] for r in self.collect() if "owner" in r], [self.root.name]
        )
        self.put("System/Library/test", "")
        (row,) = self.collect()
        self.assertEqual(row["owner"], "system")

    def test_empty_argument(self):
        args = ["/bin/echo", "", "test"]
        self.put(
            "Users/u/Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", ProgramArguments=args)),
        )
        self.assertEqual(
            [r["program_arguments"] for r in self.collect() if "owner" in r], [args]
        )

    def history(self, count="visit_count", title="title"):
        path = self.put("Users/u/Library/Safari/History.db", "")
        with sqlite3.connect(path) as db:
            db.executescript(f"""
                CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT,{count} INTEGER);
                INSERT INTO history_items VALUES(1,'https://a.test',12),(2,'https://b.test',0);
                CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item INTEGER,visit_time REAL,{title} TEXT);
                INSERT INTO history_visits VALUES(7,1,700000000.25,'문서');
            """)
        db.close()

    def summary(self):
        return next(r for r in self.collect() if "history_count" in r)

    def test_visit_citation(self):
        self.history()
        history = [
            c["source_viewer_locator"]
            for c in self.summary()["browser_history_download_citation_manifest"][
                "history_citations"
            ]
        ]
        self.assertEqual(
            [(r["source_table"], r["source_row_id"]) for r in history],
            [("history_visits", 7), ("history_items", 2)],
        )

    def test_visit_columns(self):
        self.history("Visit_Count", "Title")
        row = self.summary()["history"][0]
        self.assertEqual((row["visit_count"], row["title"]), (12, "문서"))
