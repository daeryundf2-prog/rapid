"""The evidence user is read below the evidence root, never from the folder where the examiner keeps the copy.

Windows keeps one folder per account under ``Users`` (``Documents and Settings`` before Vista), with ``AppData`` below
it (KNOWNFOLDERID: FOLDERID_UserProfiles, FOLDERID_Profile, FOLDERID_LocalAppData). An examiner's work folder has the
same ``Users\\<name>`` prefix, so a name taken from the absolute path is the examiner's own.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.cloud_sync.clients import profile_for
from rapidtriage.artifacts.windows.browser import values
from rapidtriage.artifacts.windows.browser.ai_exports import (
    collect_ai_service_export_artifacts,
)
from rapidtriage.artifacts.windows.browser.cloud_sync import (
    collect_desktop_cloud_sync_db_artifacts,
)
from rapidtriage.artifacts.windows.browser.webcache import collect_webcachev01_artifacts
from rapidtriage.artifacts.windows.common import evidence_profile_folder
from rapidtriage.artifacts.windows.remote_access import WindowsRemoteAccessProvider
from rapidtriage.artifacts.windows.system import windows_user_profile_attribution
from rapidtriage.artifacts.windows.system.wer import collect_wer_reports
from rapidtriage.artifacts.windows.system_extras.values import user_of
from tests import browser_cache_fixtures as cfx


class EvidenceUserTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.case = Path(temp.name) / "Users" / "examiner" / "case"

    def write(self, relative: str, data: bytes = b"x") -> Path:
        path = self.case / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_profile_folder_by_evidence_root(self) -> None:
        store = ["AppData", "Local", "Microsoft", "Windows", "WebCache", "WebCacheV01.dat"]
        for root, below, expected in (
            ("Users/examiner/case", ("Users", "alice", *store), "alice"),
            ("Users/examiner/case", ("C", "Documents and Settings", "kim", "a.db"), "kim"),
            ("Users/examiner/case", ("export", "a.db"), None),
            ("Users/examiner/case", ("Users", "desktop.ini"), None),
            ("Users/examiner/AppData/Local/Temp/case", ("export", "a.db"), None),
            ("Users/examiner/AppData/Local/RapidTriage/case", ("export", "a.db"), None),
            ("Users/examiner/case/Users", ("alice", *store), "alice"),
            ("Users/examiner/case/Users/alice", tuple(store), "alice"),
            ("Users/examiner/case/Users/alice/AppData/Local", tuple(store[2:]), "alice"),
            ("mount/Users/alice/AppData/Local/Google/Chrome", ("User Data", "Default", "History"), "alice"),
        ):
            with self.subTest(root=root, below=below):
                folder = evidence_profile_folder(Path(root, *below), Path(root))
                self.assertEqual(folder.name if folder else None, expected)
        self.assertIsNone(evidence_profile_folder(Path("Users/examiner/a.db"), Path("Users/examiner/case")))

    def test_browser_rows_name_the_evidence_user(self) -> None:
        blob, _expected = cfx.sample_webcache()
        self.write("Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", blob)
        self.write("export/WebCacheV01.dat", blob)
        rows = list(collect_webcachev01_artifacts(self.case))
        for row in rows:
            user = "alice" if "alice" in Path(row.path).parts else ""
            self.assertEqual(row.details.get("user", user), user)
        profiles = [row.details["source_profile"] for row in rows if row.artifact_type == "webcachev01-ese-file"]
        self.assertEqual(
            {(p["profile_name"], p["attribution_basis"]) for p in profiles},
            {("alice", "path-under-users-profile"), ("", "not-under-users-profile")},
        )
        (alice,) = [p for p in profiles if p["profile_name"]]
        self.assertEqual(Path(alice["profile_root"]), (self.case / "Users" / "alice").resolve())
        self.assertEqual(Path(alice["relative_path"]), Path("AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"))

    def test_sync_database_and_ai_export_outside_a_profile_have_no_user(self) -> None:
        database = self.write("export/OneDrive/SyncEngineDatabase.db", b"")
        with closing(sqlite3.connect(database)) as db:
            db.execute("CREATE TABLE files (name TEXT)")
            db.commit()
        self.write("export/conversations.json", b'[{"title": "t", "mapping": {"a": {"message": {"author": {"role": "user"}, "content": {"parts": ["hello there"]}, "create_time": 1700000000}}}}]')
        (sync,) = [r for r in collect_desktop_cloud_sync_db_artifacts(self.case) if r.artifact_type == "desktop-cloud-sync-db"]
        self.assertEqual(sync.details["source_profile"]["profile_name"], "")
        (export,) = collect_ai_service_export_artifacts(self.case)
        self.assertNotIn("examiner", (export.details["user"], export.details["source_profile"]["profile_name"]))
        self.assertEqual(profile_for(database, self.case), "")

    def test_sync_client_is_named_from_the_evidence_side_of_the_path(self) -> None:
        store = "AppData/Local/Google/DriveFS/1/metadata_sqlite_db"
        for root, relative, expected in (
            ("OneDrive/case", f"Users/kim/{store}", ["google-drive"]),
            ("OneDrive/case", "Users/kim/notes.db", []),
            ("case/OneDrive", "settings/Personal/x.db", ["onedrive"]),
            ("copy/DriveFS/1157", "metadata_sqlite_db", ["google-drive"]),
            ("copy/DriveFS/1157", "mirror/x.sqlite", ["google-drive"]),
            ("copy/1157", "metadata_sqlite_db", ["google-drive"]),
            ("copy/OneDrive/settings/Personal", "SyncEngineDatabase.db", ["onedrive"]),
            ("copy/OneDrive/settings/Personal", "other.db", ["onedrive"]),
            ("copy/Personal", "SyncEngineDatabase.db", ["onedrive"]),
            ("case/Users/kim/AppData/Local/Google/DriveFS/1", "metadata_sqlite_db", ["google-drive"]),
            ("case/Users/kim/AppData/Local/Google/DriveFS/1", "mirror/x.sqlite", ["google-drive"]),
        ):
            with self.subTest(root=root, relative=relative), tempfile.TemporaryDirectory() as folder:
                evidence = Path(folder) / "Users" / "examiner" / root
                (evidence / relative).parent.mkdir(parents=True)
                with closing(sqlite3.connect(evidence / relative)) as db:
                    db.execute("CREATE TABLE files (name TEXT)")
                    db.commit()
                rows = list(collect_desktop_cloud_sync_db_artifacts(evidence))
                self.assertEqual([row.details["sync_provider"] for row in rows], expected)
                for row in rows:
                    self.assertIn(f"desktop-cloud-sync:{expected[0]}", row.details["risk_flags"])

    def test_remote_control_template_flag_is_about_the_evidence_profile(self) -> None:
        """Only ``Users\\Default`` is the template for new accounts; a Chrome profile folder is named Default too."""
        self.write("Users/Default/AppData/Roaming/teamviewer.log")
        self.write("Users/alice/AppData/Local/Google/Chrome/User Data/Default/teamviewer.log")
        self.write("default/teamviewer.log")
        rows = [r for r in WindowsRemoteAccessProvider().collect(self.case) if r.artifact_type == "third-party-remote-control-artifact"]
        self.assertEqual(
            {Path(r.path).relative_to(self.case.resolve()).parts[:2]: r.details["profile_template"] for r in rows},
            {("Users", "Default"): True, ("Users", "alice"): False, ("default", "teamviewer.log"): False},
        )

    def test_machine_error_report_is_not_a_user_store(self) -> None:
        """Machine-wide reports are under ``ProgramData\\Microsoft\\Windows\\WER``, per-user ones under the profile."""
        report = "Version=1\r\nEventType=APPCRASH\r\n".encode("utf-16")
        self.write("ProgramData/Microsoft/Windows/WER/a/Report.wer", report)
        self.write("Users/alice/AppData/Local/Microsoft/Windows/WER/b/Report.wer", report)
        self.assertEqual(
            {Path(r.path).parent.name: r.details["report_store"] for r in collect_wer_reports(self.case)},
            {"a": "unknown", "b": "user-wer"},
        )

    def test_a_source_outside_the_root_has_no_known_user(self) -> None:
        outside = self.case.parent / "a.db"
        self.case.mkdir(parents=True)
        self.assertEqual(user_of(outside, self.case), "")
        self.assertEqual(windows_user_profile_attribution(outside, root=self.case)["profile_name"], "")
        self.assertEqual(values.windows_browser_user_profile(outside, root=self.case)["profile_name"], "")


if __name__ == "__main__":
    unittest.main()
