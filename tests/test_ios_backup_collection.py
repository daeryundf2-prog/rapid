"""Collection of synthetic iOS backup manifests and their companion files."""

import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.collector.provider import MobileExportProvider


class BackupCollectionTests(unittest.TestCase):
    def backup(self, name: str) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name) / name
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
