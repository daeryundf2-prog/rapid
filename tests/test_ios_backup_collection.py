"""Collection of synthetic iOS backup manifests and their companion files."""

import hashlib
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider


class BackupCollectionTests(unittest.TestCase):
    def backup(self, name: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve() / name
        root.mkdir()
        with closing(sqlite3.connect(root / "Manifest.db")) as db, db:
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

    def test_manifest_takes_precedence_over_folder_name(self):
        root = self.backup("keychain-review")
        with closing(sqlite3.connect(root / "keychain-2.db")) as db:
            db.execute("CREATE TABLE genp(id INTEGER)")
        rows = self.check_manifest(root)
        self.assertEqual([Path(r.path).name for r in rows if r.artifact_type == "ios-keychain-inventory"], ["keychain-2.db"])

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

    def test_wal_backed_files_cite_the_snapshot_in_the_row_and_manifest(self):
        root = self.backup("Backup")
        path = root / "Manifest.db"
        wal = root / "Manifest.db-wal"
        with closing(sqlite3.connect(path)) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                UPDATE Files SET relativePath='Library/SMS/sms.db';
            """)
            original = path.read_bytes(), wal.read_bytes()
            records = list(MobileExportProvider().collect(root))
            self.assertEqual((path.read_bytes(), wal.read_bytes()), original)
        row, = [r.details for r in records if r.artifact_type == "ios-backup-file"]
        self.assertEqual(row["relative_path"], "Library/SMS/sms.db")
        source = next(r.details for r in records if r.artifact_type == "ios-backup-source")
        for details in (row, source):
            snapshot = details["source_snapshot"]
            self.assertEqual(snapshot, details["ios_backup_parser_manifest"]["source_snapshot"])
            hashes = {f["name"]: f["sha256"] for f in snapshot["files"]}
            self.assertEqual(hashes[wal.name], hashlib.sha256(original[1]).hexdigest())

    def test_only_an_extra_file_makes_the_manifest_incomplete(self):
        root = self.backup("Backup")
        with patch("rapidtriage.artifacts.mobile.collector.ios_sources.MAX_IOS_BACKUP_FILES", 1):
            exact = self.check_manifest(root)
            with closing(sqlite3.connect(root / "Manifest.db")) as db, db:
                db.execute("INSERT INTO Files VALUES ('def', 'HomeDomain', 'Library/SMS/sms.db', 1)")
            over = self.check_manifest(root)

        for rows, cut in ((exact, False), (over, True)):
            errors = [r.details for r in rows if r.artifact_type == "collection-error"]
            self.assertEqual(len(errors), int(cut))
            if cut:
                self.assertTrue(errors[0]["truncated"])
                self.assertEqual((errors[0]["rows_read"], errors[0]["rows_total"]), (1, 2))
            source = next(r.details for r in rows if r.artifact_type == "ios-backup-source")
            self.assertIs(source["ios_backup_scope_profile"]["truncated_by_row_limit"], cut)
            manifest = source["ios_backup_deep_parser_manifest"]
            self.assertIs(manifest["manifest_db"]["truncated_by_row_limit"], cut)
            self.assertEqual(manifest["app_database_candidates"]["candidate_count"], 0)
            self.assertEqual(source["ios_backup_root_profile"]["validation_status"], "review-required" if cut else "inventory-ready")
            ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
            self.assertEqual("app-database-candidate-map" in ready, not cut)

    def test_broken_manifest_cannot_confirm_an_empty_candidate_map(self):
        for damage in ("schema", "data", "columns"):
            with self.subTest(damage=damage):
                root = self.backup("Backup")
                path = root / "Manifest.db"
                with closing(sqlite3.connect(path)) as db:
                    if damage == "columns":
                        db.execute("ALTER TABLE Files RENAME COLUMN relativePath TO other")
                    page_size = db.execute("PRAGMA page_size").fetchone()[0]
                if damage != "columns":
                    with path.open("r+b") as handle:
                        handle.truncate(200 if damage == "schema" else page_size)
                        if damage == "data":
                            handle.seek(page_size)
                            handle.write(bytes(page_size))
                source = self.source(root)
                self.assertEqual(source["collection_status"], "unreadable-partial")
                self.assertEqual(source["row_count"], int(damage == "columns"))
                self.assertEqual(source["ios_backup_root_profile"]["validation_status"], "review-required")
                ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
                self.assertNotIn("manifest-files-table-readonly-open", ready)
                self.assertNotIn("app-database-candidate-map", ready)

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

    def test_backup_flags_require_a_known_boolean_value(self):
        root = self.backup("Backup")
        for value, expected in ((0, False), ("false", False), (1, True), (True, True), ("?", None), ([], None)):
            with self.subTest(value=value):
                (root / "Status.plist").write_bytes(plistlib.dumps({"IsFullBackup": value}))
                (root / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": value}))
                profile = self.source(root)["ios_backup_root_profile"]
                self.assertIs(profile["is_full_backup"], expected)
                self.assertEqual(profile["encrypted_backup_state"], "not-indicated" if expected is False else "encrypted-or-unknown")

    def test_unreadable_encryption_flag_cannot_clear_authority_check(self):
        root = self.backup("B")
        (root / "Manifest.plist").write_bytes(b"<plist>")
        source = self.source(root)
        profile = source["ios_backup_root_profile"]
        self.assertTrue(profile["manifest_plist"]["metadata_error"])
        self.assertEqual(profile["encrypted_backup_state"], "encrypted-or-unknown")
        ready = source["ios_backup_report_grade_validation_plan"]["ready_slot_ids"]
        self.assertNotIn("encrypted-backup-authority", ready)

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
