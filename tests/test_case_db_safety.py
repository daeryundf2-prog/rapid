"""A case DB keeps its verdicts: backup and restore with a live WAL, versioned atomic migrations, odd folder names."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.core.backup import (
    BACKUP_MANIFEST_NAME,
    BackupError,
    build_case_backup,
    restore_case_backup,
)
from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
from rapidtriage.core.case_db import schema as case_schema
from rapidtriage.core.case_db.constants import SCHEMA_SQL, SCHEMA_VERSION
from rapidtriage.core.cross_case import correlate_case_databases
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.large_case_readiness.case_db_profile import profile_case_db
from rapidtriage.core.sqlite_files import sqlite_file_uri

CASE_ID = "CASE-SAFE"
ODD_FOLDER = "사건 #1 100%25 증거%"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def seeded_case(path: Path) -> CaseDatabase:
    database = CaseDatabase(path)
    database.create_case(case_id=CASE_ID, name="합성 사건")
    with database.connect() as connection:
        connection.executemany(
            "INSERT INTO artifact (citation_id, case_id, artifact_type, parser_name, created_at) VALUES (?, ?, 'x', 'x', 't')",
            [("ART-1", CASE_ID), ("ART-2", CASE_ID)],
        )
    return database


def mark(database: CaseDatabase, target: str, status: str) -> None:
    database.mark_review(case_id=CASE_ID, target_type="artifact", target_id=target, status=status, reviewer="분석관")


def verdicts(path: Path) -> dict[str, str]:
    with closing(sqlite3.connect(sqlite_file_uri(path), uri=True)) as connection:
        return dict(connection.execute("SELECT target_id, status FROM review_mark").fetchall())


def legacy_database(path: Path, *drops: str) -> None:
    """A version-1 case DB with one verdict and one document, without the parts named by ``drops``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        connection.executescript(SCHEMA_SQL)
        for statement in drops:
            connection.execute(statement)
        connection.execute("INSERT INTO schema_info VALUES ('schema_version', '1')")
        connection.execute(
            "INSERT INTO case_record (case_id, name, citation_prefix, created_at, updated_at) VALUES (?, '옛 사건', 'OLD', 't', 't')",
            (CASE_ID,),
        )
        connection.execute(
            "INSERT INTO review_mark (citation_id, case_id, target_type, target_id, status, tags_json, note, reviewer, "
            "created_at, updated_at) VALUES ('OLD-REV-1', ?, 'artifact', 'a1', 'relevant', '[\"북마크\", \"사용자\"]', '메모', "
            "'분석관', 't', 't')",
            (CASE_ID,),
        )
        connection.execute(
            "INSERT INTO indexed_document (citation_id, case_id, source_type, title, body, indexed_at) "
            "VALUES ('OLD-DOC-1', ?, 'document', '계약서', '비밀계약서를 전달', 't')",
            (CASE_ID,),
        )
        connection.commit()


LEGACY_SHAPES = {
    "base tables only": (),
    "before assignment fields": tuple(
        f"ALTER TABLE review_mark DROP COLUMN {name}"
        for name in ("assignee", "priority", "due_at", "source_citation_package_json")
    ),
    "before saved searches and acquisition": ("DROP TABLE saved_search", "DROP TABLE acquisition_metadata"),
    "before append-only history": (
        "DROP TRIGGER review_mark_history_no_update",
        "DROP TRIGGER review_mark_history_no_delete",
        "DROP TRIGGER audit_event_no_update",
    ),
    "before full-text triggers": (
        "DROP TRIGGER artifact_fts_ai", "DROP TRIGGER artifact_fts_ad", "DROP TRIGGER artifact_fts_au",
        "DROP TABLE artifact_fts", "DROP TABLE event_fts", "DROP TRIGGER event_fts_ai",
        "DROP TRIGGER event_fts_ad", "DROP TRIGGER event_fts_au",
    ),
    "plain mark index": ("CREATE INDEX idx_review_mark_case_target ON review_mark(case_id, target_type, target_id)",),
}


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


class BackupTests(TempCase):
    def test_verdicts_still_in_an_open_wal_survive_backup_and_restore(self) -> None:
        database = seeded_case(self.root / "case.db")
        with closing(sqlite3.connect(database.path)) as console:
            console.execute("SELECT count(*) FROM review_mark").fetchone()
            mark(database, "1", "relevant")
            mark(database, "2", "not-relevant")
            alone = self.root / "main-only.db"
            shutil.copyfile(database.path, alone)
            self.assertEqual(verdicts(alone), {}, "the verdicts must still be in the WAL for this test")
            manifest = build_case_backup(database_path=database.path, output_dir=self.root / "backup")
        self.assertEqual(
            sorted(path.name for path in (self.root / "backup").iterdir()), ["case.db", BACKUP_MANIFEST_NAME]
        )
        self.assertEqual(manifest["copied_count"], 1)
        restored = self.root / "out" / "restored.db"
        payload = restore_case_backup(manifest_path=self.root / "backup" / BACKUP_MANIFEST_NAME, output_path=restored)
        self.assertTrue(payload["hash_verified"])
        self.assertEqual(payload["hashes"]["sha256"], payload["source_hashes"]["sha256"])
        self.assertEqual(verdicts(restored), {"1": "relevant", "2": "not-relevant"})
        self.assertEqual([path.name for path in restored.parent.iterdir()], ["restored.db"])

    def test_a_stale_wal_never_reaches_the_restored_database(self) -> None:
        database = seeded_case(self.root / "case.db")
        mark(database, "1", "relevant")
        build_case_backup(database_path=database.path, output_dir=self.root / "backup")
        manifest = self.root / "backup" / BACKUP_MANIFEST_NAME
        target = self.root / "restored.db"
        with closing(sqlite3.connect(database.path)) as console:
            console.execute("SELECT count(*) FROM review_mark").fetchone()
            mark(database, "1", "not-relevant")
            shutil.copyfile(self.root / "case.db-wal", self.root / "restored.db-wal")
        stale = sha256(self.root / "restored.db-wal")
        with self.assertRaisesRegex(BackupError, "변경 기록 파일이 남아"):
            restore_case_backup(manifest_path=manifest, output_path=target)
        self.assertFalse(target.exists())
        self.assertEqual(sha256(self.root / "restored.db-wal"), stale)

        payload = restore_case_backup(manifest_path=manifest, output_path=target, overwrite=True)
        self.assertTrue(payload["hash_verified"])
        self.assertEqual(verdicts(target), {"1": "relevant"})

    def test_restore_does_not_replace_a_database_in_use(self) -> None:
        database = seeded_case(self.root / "case.db")
        build_case_backup(database_path=database.path, output_dir=self.root / "backup")
        with closing(sqlite3.connect(database.path)) as console:
            console.execute("SELECT count(*) FROM review_mark").fetchone()
            mark(database, "1", "relevant")
            with self.assertRaisesRegex(BackupError, "다른 프로그램이 쓰고"):
                restore_case_backup(
                    manifest_path=self.root / "backup" / BACKUP_MANIFEST_NAME, output_path=database.path, overwrite=True
                )
        self.assertEqual(verdicts(database.path), {"1": "relevant"})

    def test_a_damaged_backup_is_refused_before_anything_is_replaced(self) -> None:
        database = seeded_case(self.root / "case.db")
        build_case_backup(database_path=database.path, output_dir=self.root / "backup")
        with (self.root / "backup" / "case.db").open("r+b") as handle:
            handle.seek(5000)
            handle.write(b"\xff" * 64)
        target = self.root / "current.db"
        target.write_bytes(b"keep")
        with self.assertRaisesRegex(BackupError, "SHA-256 불일치"):
            restore_case_backup(
                manifest_path=self.root / "backup" / BACKUP_MANIFEST_NAME, output_path=target, overwrite=True
            )
        self.assertEqual(target.read_bytes(), b"keep")

    def test_a_backup_of_an_earlier_version_restores_its_wal_from_a_moved_folder(self) -> None:
        database = seeded_case(self.root / "case.db")
        backup = self.root / "old-backup"
        backup.mkdir()
        files = []
        with closing(sqlite3.connect(database.path)) as console:
            console.execute("SELECT count(*) FROM review_mark").fetchone()
            mark(database, "1", "relevant")
            for label, suffix in (("case_database", ""), ("wal", "-wal"), ("shm", "-shm")):
                copy = backup / f"case.db{suffix}"
                shutil.copyfile(self.root / f"case.db{suffix}", copy)
                files.append({"label": label, "backup_path": f"E:\\없는 폴더\\{copy.name}", "hashes": {"sha256": sha256(copy)}})
        (backup / BACKUP_MANIFEST_NAME).write_text(json.dumps({"files": files}), encoding="utf-8")
        before = {path.name: sha256(path) for path in backup.iterdir()}
        payload = restore_case_backup(manifest_path=backup / BACKUP_MANIFEST_NAME, output_path=self.root / "restored.db")
        self.assertTrue(payload["hash_verified"])
        self.assertEqual(verdicts(self.root / "restored.db"), {"1": "relevant"})
        self.assertEqual({path.name: sha256(path) for path in backup.iterdir()}, before)

        (backup / "case.db-wal").unlink()
        with self.assertRaisesRegex(BackupError, "not found"):
            restore_case_backup(manifest_path=backup / BACKUP_MANIFEST_NAME, output_path=self.root / "second.db")

    def test_backup_into_the_databases_own_folder_is_refused(self) -> None:
        database = seeded_case(self.root / "case.db")
        with self.assertRaisesRegex(BackupError, "원본 DB가 있는 폴더"):
            build_case_backup(database_path=database.path, output_dir=self.root, overwrite=True)
        self.assertEqual(verdicts(database.path), {})


class MigrationTests(TempCase):
    def test_every_version_1_shape_opens_with_its_data_and_a_backup(self) -> None:
        for number, (label, drops) in enumerate(LEGACY_SHAPES.items()):
            with self.subTest(shape=label):
                path = self.root / str(number) / "case.db"
                legacy_database(path, *drops)
                database = CaseDatabase(path)
                self.assertEqual(database.initialize()["schema_version"], SCHEMA_VERSION)
                (review,) = database.list_review_marks(CASE_ID)
                self.assertEqual(
                    (review["status"], review["note"], review["tags"]), ("relevant", "메모", ["북마크", "사용자"])
                )
                found = database.search_case(case_id=CASE_ID, keywords=["계약서"])
                self.assertEqual([hit["citation_id"] for hit in found["matches"]], ["OLD-DOC-1"])
                with closing(sqlite3.connect(path)) as connection:
                    self.assertTrue(case_schema.schema_is_complete(connection))
                (backup,) = path.parent.glob("case.db.schema-v1-*.bak")
                with closing(sqlite3.connect(backup)) as connection:
                    self.assertEqual(connection.execute("SELECT value FROM schema_info").fetchall(), [("1",)])
                    self.assertEqual(connection.execute("SELECT status FROM review_mark").fetchall(), [("relevant",)])
                before = sha256(path)
                CaseDatabase(path).initialize()
                self.assertEqual(sha256(path), before)

    def test_an_interrupted_migration_leaves_the_original_as_it_was(self) -> None:
        path = self.root / "case.db"
        legacy_database(path)
        with closing(sqlite3.connect(path)) as connection:
            before = list(connection.iterdump())
        with mock.patch.object(
            case_schema, "_SCHEMA_EXTENSIONS", [*case_schema._SCHEMA_EXTENSIONS, mock.Mock(side_effect=OSError("disk"))]
        ), self.assertRaises(OSError):
            CaseDatabase(path).initialize()
        with closing(sqlite3.connect(path)) as connection:
            self.assertEqual(list(connection.iterdump()), before)
        self.assertEqual(list(self.root.glob("*.bak")), [])
        CaseDatabase(path).initialize()
        self.assertEqual(CaseDatabase(path).schema_version(), SCHEMA_VERSION)

    def test_no_migration_without_a_backup(self) -> None:
        path = self.root / "case.db"
        legacy_database(path)
        with mock.patch.object(case_schema, "copy_database", side_effect=sqlite3.OperationalError("database or disk is full")):
            with self.assertRaisesRegex(CaseDatabaseError, "백업을 만들지 못해 중단"):
                CaseDatabase(path).initialize()
        with closing(sqlite3.connect(path)) as connection:
            self.assertEqual(connection.execute("SELECT value FROM schema_info").fetchall(), [("1",)])
            self.assertFalse(case_schema.schema_is_complete(connection))

    def test_a_newer_database_is_refused_unchanged_by_every_opener(self) -> None:
        path = self.root / "case.db"
        seeded_case(path)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA journal_mode = DELETE").fetchone()
            connection.execute("UPDATE schema_info SET value = '99' WHERE key = 'schema_version'")
            connection.commit()
        before = sha256(path)
        database = CaseDatabase(path)
        for opener in (
            database.initialize,
            database.list_cases,
            lambda: mark(database, "1", "relevant"),
            lambda: database.export_reviewed_items(case_id=CASE_ID),
            lambda: CaseWorkspace(RunJobStore(), path).intake.list_cases(),
        ):
            with self.assertRaisesRegex(CaseDatabaseError, "더 새로운 버전의 Rapid.*99"):
                opener()
        self.assertEqual(sha256(path), before)
        self.assertEqual(list(self.root.glob("*.bak")), [])

    def test_read_only_openers_do_not_migrate(self) -> None:
        paths = [self.root / name / "case.db" for name in ("left", "right")]
        for path in paths:
            legacy_database(path)
        before = [sha256(path) for path in paths]
        self.assertEqual(correlate_case_databases(paths)["summary"]["scope_count"], 2)
        profile_case_db(paths[0])
        self.assertEqual([sha256(path) for path in paths], before)
        self.assertEqual(list(self.root.rglob("*.bak")), [])

    def test_the_workspace_database_is_backed_up_before_it_is_migrated(self) -> None:
        path = self.root / "rapidtriage-cases.db"
        legacy_database(path)
        intake = CaseWorkspace(RunJobStore(), path).intake
        self.assertEqual(intake.get_case(CASE_ID)["name"], "옛 사건")
        self.assertEqual(len(list(self.root.glob("rapidtriage-cases.db.schema-v1-*.bak"))), 1)


class FolderNameTests(TempCase):
    def test_uri_characters_in_folder_names(self) -> None:
        folders = [self.root / ODD_FOLDER / side for side in ("왼쪽", "right")]
        for folder in folders:
            seeded_case(folder / "case.db")
        paths = [folder / "case.db" for folder in folders]
        mark(CaseDatabase(paths[0]), "1", "relevant")
        self.assertEqual(correlate_case_databases(paths)["summary"]["scope_count"], 2)
        self.assertEqual(profile_case_db(paths[0])["table_counts"]["case_record"], 1)
        build_case_backup(database_path=paths[0], output_dir=self.root / ODD_FOLDER / "백업#")
        payload = restore_case_backup(
            manifest_path=self.root / ODD_FOLDER / "백업#" / BACKUP_MANIFEST_NAME, output_path=folders[1] / "복원?".replace("?", "%3F.db")
        )
        self.assertTrue(payload["hash_verified"])
        self.assertEqual(verdicts(Path(payload["restored_database"])), {"1": "relevant"})

    def test_uri_escapes_what_sqlite_would_read_as_syntax(self) -> None:
        uri = sqlite_file_uri(self.root / "a#b%20c?mode=rwc" / "case.db")
        self.assertIn("a%23b%2520c%3Fmode%3Drwc/case.db?mode=ro", uri)
        self.assertEqual(uri.count("?"), 1)


if __name__ == "__main__":
    unittest.main()
