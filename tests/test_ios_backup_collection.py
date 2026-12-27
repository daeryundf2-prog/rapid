"""Collection of synthetic iOS backup manifests and their companion files."""

import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider


class BackupCollectionTests(unittest.TestCase):
    def backup(self, name: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve() / name
        root.mkdir()
        with sqlite3.connect(root / "Manifest.db") as db:
            db.execute("CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
            db.execute("INSERT INTO Files VALUES ('abc', 'HomeDomain', 'Documents/note.txt', 1)")
        (root / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Fixture"}))
        (root / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": "finished"}))
        return root

    def check_manifest(self, root: Path):
        rows = list(MobileExportProvider().collect(root))
        self.assertEqual([r.details['relative_path'] for r in rows if r.artifact_type == 'ios-backup-file'], ['Documents/note.txt'])
        self.assertEqual([r.details['row_count'] for r in rows if r.artifact_type == 'ios-backup-source'], [1])
        return rows

    def test_manifest_role_precedes_parent_name_hint(self):
        rows = self.check_manifest(self.backup('keychain-review'))
        self.assertFalse(any(r.artifact_type == 'ios-keychain-inventory' for r in rows))

    def test_backup_rows_cite_the_discovered_spelling(self):
        root = self.backup("B")
        for path in root.iterdir():
            path.rename(path.with_name(path.name.lower()))
        rows = self.check_manifest(root)
        self.assertEqual({Path(r.path).name for r in rows}, {"manifest.db", "info.plist", "status.plist"})
        profile = next(r.details["ios_backup_root_profile"] for r in rows if r.artifact_type == "ios-backup-source")
        self.assertEqual(profile["device_name"], "Fixture")
        self.assertEqual(profile["snapshot_state"], "finished")
        self.assertEqual({Path(f["path"]).name for f in profile["required_files"].values()},
                         {"manifest.db", "info.plist", "status.plist"})

    def test_case_colliding_companion_names_are_not_a_device_identification(self):
        from rapidtriage.artifacts.mobile.ios.backup import (
            build_ios_backup_root_profile,
        )

        root = self.backup("B")
        other = root / "info.plist"
        if not other.exists():
            other.write_bytes(plistlib.dumps({"Device Name": "Other"}))
        entries = [root / "Info.plist", other, root / "Status.plist"]
        # A case-insensitive host cannot itself enumerate both names of a case-sensitive backup.
        with patch.object(Path, "glob", return_value=iter(entries)):
            profile = build_ios_backup_root_profile(root / "Manifest.db", [], {"opened_readonly": True})
        self.assertCountEqual(profile["required_files"]["Info.plist"]["candidate_paths"], [str(p) for p in entries[:2]])
        self.assertEqual(profile["device_name"], "")
        self.assertEqual(profile["snapshot_state"], "finished")

    def test_unreadable_companion_does_not_fail_the_manifest(self):
        root = self.backup("Backup")
        read = Path.open

        def open_except_info(path, *args, **kwargs):
            if path == root / "Info.plist":
                raise PermissionError(13, "Permission denied", str(path))
            return read(path, *args, **kwargs)

        with patch.object(Path, "open", open_except_info):
            rows = self.check_manifest(root)
        self.assertEqual([Path(r.path).name for r in rows if r.artifact_type == "collection-error"], ["Info.plist"])
        source = next(r.details for r in rows if r.artifact_type == "ios-backup-source")
        profile = source["ios_backup_root_profile"]
        info = profile["required_files"]["Info.plist"]
        self.assertTrue(info["present"])
        self.assertTrue(info["read_error"])
        self.assertNotIn("sha256", info)
        self.assertEqual(profile["snapshot_state"], "finished")
        self.assertEqual(profile["validation_status"], "review-required")
        ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
        self.assertNotIn("backup-root-required-files", ready)
        self.assertNotIn("plist-device-status-metadata", ready)

    def test_recognized_backup_layouts(self):
        for name, companion in [('Backup', 'both'), ('device', 'Info.plist'), ('MobileSync', 'Status.plist'),
                                ('phone', 'keychain-2.db'), ('Archive', 'Manifest.plist')]:
            with self.subTest(name=name):
                root = self.backup(name)
                if companion in {'Info.plist', 'Status.plist'}:
                    (root / companion).unlink()
                elif companion == 'keychain-2.db':
                    with sqlite3.connect(root / companion) as db:
                        db.execute('CREATE TABLE genp(id INTEGER)')
                elif companion == 'Manifest.plist':
                    (root / companion).write_bytes(plistlib.dumps({'IsEncrypted': False}))
                rows = self.check_manifest(root)
                self.assertEqual([Path(r.path).name for r in rows if r.artifact_type == 'ios-keychain-inventory'],
                                 ['keychain-2.db'] if companion == 'keychain-2.db' else [])
