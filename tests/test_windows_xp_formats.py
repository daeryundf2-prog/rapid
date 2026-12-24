"""Stores of Windows XP and older: what is read, and that what is not read is named."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider

PROFILE = "Documents and Settings/Kim"
DBX = bytes.fromhex("cfad12fec5fd746f") + bytes(100)


class XpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / PROFILE / "Application Data").mkdir(parents=True)

    def put(self, relative: str, data: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def collect(self, provider):
        rows = list(provider.collect(self.root))
        return rows, " ".join(provider.collection_notes)


class UnreadStoreNoteTests(XpTestCase):
    def test_outlook_express_stores_are_named_and_not_reported_as_a_missing_mail_client(self) -> None:
        folder = f"{PROFILE}/Local Settings/Application Data/Identities/{{A}}/Microsoft/Outlook Express"
        self.put(f"{folder}/alt.example.dbx", DBX)
        self.put(f"{PROFILE}/Application Data/Dropbox/config.dbx", b"encrypted database of another program")
        rows, notes = self.collect(EmailClientsProvider())
        [row] = rows
        self.assertEqual(("email-client-profile", "Kim", "Outlook Express"), (row.artifact_type, row.details["user"], row.details["mail_client"]))
        self.assertEqual(["alt.example"], [item["folder"] for item in row.details["mail_folders"]])
        self.assertIn("alt.example.dbx", notes)
        self.assertNotIn("config.dbx", notes)
        self.assertNotIn("발견되지 않았습니다", notes)

    def test_program_folders_at_their_xp_place_are_named(self) -> None:
        self.put(f"{PROFILE}/Application Data/Thunderbird/Profiles/a.default/prefs.js", b"")
        self.put(f"{PROFILE}/Local Settings/Application Data/Google/Chrome/User Data/Default/History", b"")
        _, mail = self.collect(EmailClientsProvider())
        _, web = self.collect(WindowsBrowserArtifactsProvider())
        self.assertIn("Thunderbird", mail)
        self.assertNotIn("발견되지 않았습니다", mail)
        self.assertIn("chrome", web)

    def test_windows_98_registry_is_named(self) -> None:
        self.put("WINDOWS/SYSTEM.DAT", b"CREG" + bytes(60))
        self.put("Games/system.dat", b"not a registry")
        _, notes = self.collect(WindowsOsAccountProvider())
        self.assertIn("SYSTEM.DAT", notes)
        self.assertNotIn("Games", notes)


if __name__ == "__main__":
    unittest.main()
