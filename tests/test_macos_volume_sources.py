import gzip
import plistlib
import sqlite3
import struct

from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from tests.test_export_row_readers import TemporaryRoot


class MacVolumeTests(TemporaryRoot):
    def collect(self):
        return [r.details for r in MacOsSystemArtifactsProvider().collect(self.root)]

    def test_native_only_volume(self):
        body = "Users/u/문서.txt".encode() + b"\0" + struct.pack("<QIQ", 12, 1, 43)
        self.write(
            ".fseventsd/000000000000000c",
            gzip.compress(struct.pack("<4s4xI", b"2SLD", 12 + len(body)) + body),
        )
        self.write("etc/crontab", "0 8 * * * u date")
        (row,) = self.collect()
        self.assertEqual(row["fsevents_status"], "parsed")
        self.assertEqual(row["fsevents_records"][0]["event_id"], 12)

    def test_login_items_beside_system_files(self):
        self.write("private/etc/hosts", "")
        self.write(
            "Library/Preferences/com.apple.loginitems.plist",
            plistlib.dumps({"SessionItems": {"CustomListItems": [{"Name": "Calendar"}]}}),
        )
        profile, item = self.collect()
        self.assertEqual((profile["user_name"], item["user"], item["item_name"]), ("", "", "Calendar"))
        self.write(".zsh_history", "ls")
        rows = self.collect()
        self.assertEqual({row.get("user") or row.get("user_name") for row in rows}, {self.root.name})

    def test_mixed_background_store_is_examined(self):
        self.write("Library/Extensions/.keep", "")
        self.write("Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm", b"broken")
        self.assertIn("login-items-unreadable", [row.get("reason") for row in self.collect()])

    def test_launch_agent_owner(self):
        self.write(
            "Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", Program="/bin/date", RunAtLoad=True)),
        )
        self.assertEqual([r["owner"] for r in self.collect() if "owner" in r], [self.root.name])
        self.write("System/Library/test", "")
        (row,) = self.collect()
        self.assertEqual(row["owner"], "system")

    def test_empty_argument(self):
        args = ["/bin/echo", "", "test"]
        self.write(
            "Users/u/Library/LaunchAgents/a.plist",
            plistlib.dumps(dict(Label="demo", ProgramArguments=args)),
        )
        self.assertEqual([r["program_arguments"] for r in self.collect() if "owner" in r], [args])

    def history(self, count="visit_count", title="title"):
        path = self.write("Users/u/Library/Safari/History.db", "")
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
            for c in self.summary()["browser_history_download_citation_manifest"]["history_citations"]
        ]
        self.assertEqual(
            [(r["source_table"], r["source_row_id"]) for r in history],
            [("history_visits", 7), ("history_items", 2)],
        )

    def test_visit_columns(self):
        self.history("Visit_Count", "Title")
        row = self.summary()["history"][0]
        self.assertEqual((row["visit_count"], row["title"]), (12, "문서"))

    def quarantine(self, data, origin):
        path = self.write(
            "Users/u/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
            "",
        )
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE LSQuarantineEvent(LSQuarantineTimeStamp,LSQuarantineAgentName,"
                "LSQuarantineDataURLString,LSQuarantineOriginURLString,LSQuarantineSenderName)"
            )
            db.execute(
                "INSERT INTO LSQuarantineEvent VALUES(700000000.5,'Safari',?,?,'')",
                (data, origin),
            )
        db.close()
        return path

    def test_quarantine_without_history(self):
        path = self.quarantine("https://a.test/a", "https://a.test")
        row = self.summary()
        self.assertEqual((row["download_count"], row["source_path"]), (1, str(path.resolve())))

    def test_download_urls(self):
        self.history()
        for data in ("HTTPS://a.test/a", None):
            with self.subTest(data=data):
                origin = "HTTPS://a.test" if data else "https://a.test"
                self.quarantine(data, origin)
                (download,) = self.summary()["downloads"]
                self.assertEqual((download["source_url"], download["tab_url"]), (data or "", origin))

    def test_home_files_beside_system_folders(self):
        self.write("private/var/db/x", "")
        self.write(".zsh_history", "id")
        self.write("Library/LaunchAgents/a.plist", plistlib.dumps(dict(Label="demo", Program="/bin/date")))
        rows = self.collect()
        self.assertEqual([r["command"] for r in rows if "command" in r], ["id"])
        self.assertEqual([r["owner"] for r in rows if "owner" in r], ["system"])

    def test_system_library_without_system_folder(self):
        self.write("Library/LaunchAgents/a.plist", plistlib.dumps(dict(Label="demo", Program="/bin/date")))
        self.write("Library/Preferences/SystemConfiguration/preferences.plist", plistlib.dumps({}))
        self.assertEqual([r["owner"] for r in self.collect() if "owner" in r], ["system"])

    def test_unreadable_event_log_is_named(self):
        self.write(".fseventsd/000000000000000c", "x" * 50)
        self.write(".fseventsd/fseventsd-uuid", "6F0E3A5C-0000-4000-8000-000000000000")
        reasons = [r["reason"] for r in self.collect() if "reason" in r]
        self.assertEqual(reasons, ["fsevents-unreadable"])
