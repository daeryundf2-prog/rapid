"""Case backup and restore: commits in the WAL, damaged backups and leftover logs."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.core.backup import (
    BACKUP_MANIFEST_NAME,
    BackupError,
    build_case_backup,
    restore_case_backup,
)


class CaseBackupTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.database = self.root / "case.db"
        writer = sqlite3.connect(self.database)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("CREATE TABLE review (verdict TEXT)")
        writer.commit()
        writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        writer.execute("INSERT INTO review VALUES ('relevant')")
        writer.commit()
        self.backup = self.root / "backup"
        build_case_backup(database_path=self.database, output_dir=self.backup)

    def verdicts(self, path: Path) -> list[str]:
        with closing(sqlite3.connect(path)) as connection:
            return [row[0] for row in connection.execute("SELECT verdict FROM review")]

    def restore(self, folder: Path, output: Path, **options: bool) -> dict[str, object]:
        return restore_case_backup(manifest_path=folder / BACKUP_MANIFEST_NAME, output_path=output, **options)

    def test_commits_still_in_the_wal_are_restored(self) -> None:
        payload = self.restore(self.backup, self.root / "restored.db")
        self.assertEqual(self.verdicts(self.root / "restored.db"), ["relevant"])
        self.assertTrue(payload["hash_verified"])
        self.assertTrue(payload["wal_applied"])
        self.assertEqual([path.name for path in self.root.glob("*restored.db*")], ["restored.db"])

    def test_damaged_backup_leaves_the_existing_database_alone(self) -> None:
        target = self.root / "target.db"
        with closing(sqlite3.connect(target)) as connection:
            connection.execute("CREATE TABLE review (verdict TEXT)")
            connection.execute("INSERT INTO review VALUES ('kept')")
            connection.commit()
        with (self.backup / "case.db").open("ab") as handle:
            handle.write(b"x")
        with self.assertRaises(BackupError):
            self.restore(self.backup, target, overwrite=True)
        self.assertEqual(self.verdicts(target), ["kept"])

    def test_leftover_log_of_the_replaced_database_is_not_replayed(self) -> None:
        target = self.root / "target.db"
        for suffix in ("", "-wal", "-shm", "-journal"):
            target.with_name(target.name + suffix).write_bytes(b"old")
        self.restore(self.backup, target, overwrite=True)
        self.assertEqual([path.name for path in self.root.glob("target.db*")], ["target.db"])
        self.assertEqual(self.verdicts(target), ["relevant"])

    def test_moved_backup_folder_restores(self) -> None:
        moved = self.root / "moved"
        shutil.move(self.backup, moved)
        self.restore(moved, self.root / "restored.db")
        self.assertEqual(self.verdicts(self.root / "restored.db"), ["relevant"])

    def test_overwritten_backup_holds_no_log_of_the_previous_one(self) -> None:
        single = self.root / "single" / "case.db"
        single.parent.mkdir()
        with closing(sqlite3.connect(single)) as connection:
            connection.execute("CREATE TABLE review (verdict TEXT)")
            connection.commit()
        build_case_backup(database_path=single, output_dir=self.backup, overwrite=True)
        manifest = json.loads((self.backup / BACKUP_MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual([item["label"] for item in manifest["files"]], ["case_database"])
        self.assertFalse((self.backup / "case.db-wal").exists())


if __name__ == "__main__":
    unittest.main()
