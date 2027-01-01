"""A restored case database holds what the case database held when it was backed up."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest

from rapidtriage.core import backup
from rapidtriage.core.case_db import open_case_database


def _notes(path: Path) -> list[str]:
    with contextlib.closing(sqlite3.connect(path)) as connection:
        assert connection.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return [row[0] for row in connection.execute("SELECT action FROM audit_event WHERE action != 'audit.head-recorded' ORDER BY id")]


@contextlib.contextmanager
def _open_case(path: Path) -> Iterator[sqlite3.Connection]:
    """The case DB while the app still has it open: its last commits are in the ``-wal`` file."""
    open_case_database(path).create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(path)) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        _write(connection, "first")
        yield connection


def _write(connection: sqlite3.Connection, action: str) -> None:
    connection.execute(
        "INSERT INTO audit_event (citation_id, case_id, action, timestamp) VALUES (?, 'C-1', ?, 't')", (action, action)
    )
    connection.commit()


def test_backup_of_an_open_case_restores_its_last_commits(tmp_path: Path) -> None:
    source, restored = tmp_path / "case.db", tmp_path / "restored.db"
    with _open_case(source):
        backup.build_case_backup(database_path=source, output_dir=tmp_path / "b")
        payload = backup.restore_case_backup(manifest_path=tmp_path / "b" / backup.BACKUP_MANIFEST_NAME, output_path=restored)

    assert payload["hash_verified"] is True
    assert _notes(restored) == ["first"]


def test_backup_holds_one_moment_while_the_case_is_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, restored = tmp_path / "case.db", tmp_path / "restored.db"
    with _open_case(source) as connection:
        copy = backup.copy_database

        def copy_then_write(src: Path, dst: Path) -> None:
            copy(src, dst)
            _write(connection, "during-backup")
            connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")

        monkeypatch.setattr(backup, "copy_database", copy_then_write)
        backup.build_case_backup(database_path=source, output_dir=tmp_path / "b")
        monkeypatch.undo()
        backup.restore_case_backup(manifest_path=tmp_path / "b" / backup.BACKUP_MANIFEST_NAME, output_path=restored)

    assert _notes(restored) == ["first"]


def test_backup_made_with_a_separate_wal_file_restores_it(tmp_path: Path) -> None:
    source, folder, restored = tmp_path / "case.db", tmp_path / "old", tmp_path / "restored.db"
    folder.mkdir()
    files = []
    with _open_case(source):
        for label, name in (("case_database", "case.db"), ("wal", "case.db-wal")):
            shutil.copy2(tmp_path / name, folder / name)
            files.append(
                {"label": label, "backup_path": str(folder / name), "hashes": backup.compute_hashes_fresh(folder / name)}
            )
    manifest = folder / backup.BACKUP_MANIFEST_NAME
    manifest.write_text(json.dumps({"files": files}), encoding="utf-8")

    payload = backup.restore_case_backup(manifest_path=manifest, output_path=restored)

    assert payload["hash_verified"] is True
    assert _notes(restored) == ["first"]


def test_restore_over_a_case_drops_the_replaced_case_s_wal(tmp_path: Path) -> None:
    source, target = tmp_path / "case.db", tmp_path / "target.db"
    with _open_case(source):
        backup.build_case_backup(database_path=source, output_dir=tmp_path / "b")
    with _open_case(tmp_path / "other.db") as connection:
        _write(connection, "other-case")
        for suffix in ("", "-wal"):
            shutil.copy2(tmp_path / f"other.db{suffix}", tmp_path / f"target.db{suffix}")

    backup.restore_case_backup(
        manifest_path=tmp_path / "b" / backup.BACKUP_MANIFEST_NAME, output_path=target, overwrite=True
    )

    assert _notes(target) == ["first"]


def test_restore_hash_check_reads_the_stored_bytes(tmp_path: Path) -> None:
    source, target = tmp_path / "case.db", tmp_path / "target.db"
    with _open_case(source):
        payload = backup.build_case_backup(database_path=source, output_dir=tmp_path / "b")
    stored = Path(payload["files"][0]["backup_path"])
    manifest = tmp_path / "b" / backup.BACKUP_MANIFEST_NAME
    assert backup.restore_case_backup(manifest_path=manifest, output_path=target)["hash_verified"] is True
    before, data = stored.stat(), bytearray(stored.read_bytes())
    data[-1] ^= 0xFF
    for path in (stored, target):
        with path.open("r+b") as handle:
            handle.write(data)
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))

    with pytest.raises(backup.BackupError, match="SHA-256"):
        backup.restore_case_backup(manifest_path=manifest, output_path=target, overwrite=True)
    assert target.read_bytes() == bytes(data)
    forced = backup.restore_case_backup(manifest_path=manifest, output_path=target, overwrite=True, force=True)
    assert forced["hash_verified"] is False


@pytest.mark.parametrize("recorded", ["other", None])
def test_a_backup_that_does_not_match_its_manifest_replaces_nothing(tmp_path: Path, recorded: str | None) -> None:
    source, target = tmp_path / "case.db", tmp_path / "target.db"
    with _open_case(source):
        backup.build_case_backup(database_path=source, output_dir=tmp_path / "b")
    manifest = tmp_path / "b" / backup.BACKUP_MANIFEST_NAME
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    payload["files"][0]["hashes"] = {"sha256": "0" * 64} if recorded else {}
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    target.write_bytes(b"the case in use")

    with pytest.raises(backup.BackupError, match="SHA-256"):
        backup.restore_case_backup(manifest_path=manifest, output_path=target, overwrite=True)

    assert target.read_bytes() == b"the case in use"
    assert sorted(path.name for path in tmp_path.glob("*target*")) == ["target.db"]
    assert backup.restore_case_backup(manifest_path=manifest, output_path=target, overwrite=True, force=True)["hash_verified"] is False
    assert _notes(target) == ["first"]


NUMBERED = ("CREATE TABLE schema_info (key TEXT PRIMARY KEY, value)", "INSERT INTO schema_info VALUES ('schema_version', 3)")


@pytest.mark.parametrize(
    "tables",
    [
        (),
        ("CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)", "INSERT INTO messages (body) VALUES ('a')"),
        NUMBERED,
        (*NUMBERED, "CREATE TABLE case_record (case_id TEXT)", "UPDATE schema_info SET value = '1.2.3'"),
        (*NUMBERED, "CREATE TABLE case_record (case_id TEXT)", "UPDATE schema_info SET value = NULL"),
    ],
)
def test_backup_of_a_database_that_is_no_case_db_is_refused_unchanged(tmp_path: Path, tables: tuple[str, ...]) -> None:
    """An evidence database whose rows are only in its ``-wal``, or one without tables, is no case DB."""
    live, evidence = tmp_path / "live.db", tmp_path / "evidence.db"
    with contextlib.closing(sqlite3.connect(live)) as connection:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        for statement in tables:
            connection.execute(statement)
        connection.commit()
        shutil.copy(live, evidence)
        if tables:
            shutil.copy(tmp_path / "live.db-wal", tmp_path / "evidence.db-wal")
    seized = {path.name: path.read_bytes() for path in tmp_path.glob("evidence.db*")}

    with pytest.raises(backup.BackupError, match="케이스 DB가 아니라"):
        backup.build_case_backup(database_path=evidence, output_dir=tmp_path / "b")

    assert {path.name: path.read_bytes() for path in tmp_path.glob("evidence.db*")} == seized
    assert not (tmp_path / "b").exists()


def test_a_case_whose_tables_are_only_in_its_wal_is_backed_up(tmp_path: Path) -> None:
    live, copied = tmp_path / "live.db", tmp_path / "case.db"
    with contextlib.closing(sqlite3.connect(live)) as holder:
        holder.execute("PRAGMA journal_mode = WAL")
        holder.execute("BEGIN")
        holder.execute("SELECT count(*) FROM sqlite_master").fetchone()
        with contextlib.closing(sqlite3.connect(live)) as writer:
            writer.execute("PRAGMA wal_autocheckpoint = 0")
            writer.execute("CREATE TABLE schema_info (key TEXT PRIMARY KEY, value TEXT)")
            writer.execute("INSERT INTO schema_info VALUES ('schema_version', ?)", (str(backup.SCHEMA_VERSION),))
            writer.execute("CREATE TABLE case_record (case_id TEXT PRIMARY KEY)")
            writer.commit()
            shutil.copy(live, copied)
            shutil.copy(tmp_path / "live.db-wal", tmp_path / "case.db-wal")
    assert b"schema_info" not in copied.read_bytes()

    backup._refuse_other_database(copied)
