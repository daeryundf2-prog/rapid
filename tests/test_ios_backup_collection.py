"""Collection of synthetic iOS backup manifests and their companion files."""

import contextlib
import plistlib
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.row_conditions import row_content_types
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
        # WHY: a case-insensitive host cannot itself enumerate both names of a case-sensitive evidence backup.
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

    def source(self, root: Path) -> dict:
        return next(r.details for r in MobileExportProvider().collect(root) if r.artifact_type == "ios-backup-source")

    def test_companion_stat_failure_is_not_a_missing_file_or_a_failed_manifest(self):
        from rapidtriage.artifacts.mobile.ios.backup import (
            build_ios_backup_root_profile,
        )

        root = self.backup("B")
        real = Path.lstat

        def denied(path):
            if path.name == "Info.plist":
                raise PermissionError(13, "denied")
            return real(path)

        with patch.object(Path, "lstat", denied):
            profile = build_ios_backup_root_profile(root / "Manifest.db", [], {"opened_readonly": True})
        info = profile["required_files"]["Info.plist"]
        self.assertIsNone(info["present"])
        self.assertIn("denied", info["read_error"])
        self.assertNotIn("Info.plist", profile["missing_required_files"])
        self.assertEqual(profile["snapshot_state"], "finished")
        self.assertEqual(profile["validation_status"], "review-required")

    def test_optional_companions_use_evidence_spelling(self):
        root = self.backup("B")
        (root / "MANIFEST.PLIST").write_bytes(plistlib.dumps({"IsEncrypted": True}))
        with contextlib.closing(sqlite3.connect(root / "KEYCHAIN-2.DB")) as db:
            db.execute("CREATE TABLE genp(id INTEGER)")
        rows = self.check_manifest(root)
        source = next(r.details for r in rows if r.artifact_type == "ios-backup-source")
        profile = source["ios_backup_root_profile"]
        self.assertEqual(profile["encrypted_backup_state"], "encrypted-or-unknown")
        self.assertEqual(profile["manifest_plist"]["name"], "MANIFEST.PLIST")
        self.assertEqual(profile["keychain_file"]["name"], "KEYCHAIN-2.DB")
        self.assertEqual([Path(r.path).name for r in rows if r.artifact_type == "ios-keychain-inventory"], ["KEYCHAIN-2.DB"])

    def test_unreadable_encryption_flag_cannot_clear_authority_check(self):
        root = self.backup("B")
        (root / "Manifest.plist").write_bytes(b"<plist>")
        source = self.source(root)
        profile = source["ios_backup_root_profile"]
        self.assertTrue(profile["manifest_plist"]["metadata_error"])
        self.assertEqual(profile["encrypted_backup_state"], "encrypted-or-unknown")
        ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
        self.assertNotIn("encrypted-backup-authority", ready)

    def test_row_of_the_wal_names_the_wal(self):
        root = self.backup("B")
        live = root.parent / "live.db"
        with contextlib.closing(sqlite3.connect(live)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
            db.execute("INSERT INTO Files VALUES ('abc', 'HomeDomain', 'Documents/note.txt', 1)")
            db.commit()
            shutil.copy(live, root / "Manifest.db")
            shutil.copy(f"{live}-wal", root / "Manifest.db-wal")
        row = next(r.details for r in self.check_manifest(root) if r.artifact_type == "ios-backup-file")
        self.assertIn("Manifest.db-wal", str(row["source_snapshot"]))
        self.assertEqual(row["ios_backup_parser_manifest"]["source_snapshot"], row["source_snapshot"])
        plain = next(r.details for r in self.check_manifest(self.backup("C")) if r.artifact_type == "ios-backup-file")
        self.assertNotIn("source_snapshot", plain)

    def test_backup_without_a_files_table_has_no_file_mapping(self):
        root = self.backup("B")
        checks = lambda: self.source(root)["core_accuracy_gates"][0]["satisfied_checks"]
        with contextlib.closing(sqlite3.connect(root / "Manifest.db")) as db:
            db.execute("DELETE FROM Files")
            db.commit()
            self.assertIn("Manifest.db domain/fileID mapping", checks())
            self.assertEqual(self.source(root)["ios_backup_root_profile"]["validation_status"], "inventory-ready")
            db.execute("ALTER TABLE Files RENAME TO Other")
            db.commit()
        self.assertNotIn("Manifest.db domain/fileID mapping", checks())
        self.assertEqual(self.source(root)["ios_backup_root_profile"]["validation_status"], "review-required")

    def test_status_plist_that_is_not_readable_is_not_complete(self):
        root = self.backup("B")
        self.assertIsNone(self.source(root)["ios_backup_root_profile"]["is_full_backup"])
        (root / "Status.plist").write_bytes(b"<plist><dict>")
        source = self.source(root)
        profile = source["ios_backup_root_profile"]
        self.assertIsNone(profile["is_full_backup"])
        self.assertTrue(profile["required_files"]["Status.plist"]["metadata_error"])
        self.assertEqual((profile["device_name"], profile["validation_status"]), ("Fixture", "review-required"))
        ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
        self.assertNotIn("plist-device-status-metadata", ready)
        self.assertIn("backup-root-required-files", ready)

    def test_content_type_is_the_one_of_the_listed_file(self):
        root = self.backup("B")
        with contextlib.closing(sqlite3.connect(root / "Manifest.db")) as db:
            db.execute("UPDATE Files SET relativePath = 'Media/DCIM/100APPLE/a.jpg'")
            db.execute("INSERT INTO Files VALUES ('abd', 'HomeDomain', 'Library', 2)")
            db.commit()
        rows = [r.to_dict() for r in MobileExportProvider().collect(root) if r.artifact_type == "ios-backup-file"]
        self.assertEqual([row_content_types(row, "artifacts") for row in rows], [{"image"}, set()])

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
