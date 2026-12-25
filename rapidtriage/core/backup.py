from __future__ import annotations

import contextlib
import datetime as dt
import json
import logging
import os
import shutil
import sqlite3
import tempfile
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from .case_db import SCHEMA_VERSION, CaseDatabase, CaseDatabaseError
from .case_db.audit_trail import record_audit_heads
from .hash_cache import compute_hashes_fresh
from .sqlite_files import (
    CONTENT_DIGEST_ALGORITHM,
    SIDECAR_SUFFIXES,
    content_digest,
    copy_database,
    integrity_problem,
    open_read_only,
    sidecar,
)
from .write_probe import probe_write

LOGGER = logging.getLogger(__name__)


class BackupError(ValueError):
    """Raised when a case backup or restore operation is invalid."""


BACKUP_MANIFEST_NAME = "rapidtriage-case-backup-manifest.json"


def _inspect_database(path: Path, *, subject: str, damaged_allowed: bool = False) -> dict[str, object]:
    """Content digest of a sound database; ``BackupError`` when it is damaged or no SQLite file.

    With ``damaged_allowed`` a damaged database gives the finding instead of a digest."""
    try:
        with contextlib.closing(open_read_only(path)) as connection:
            problem = integrity_problem(connection)
            digest = content_digest(connection) if problem is None else ""
    except sqlite3.DatabaseError as exc:
        problem, digest = str(exc), ""
    if problem is not None and damaged_allowed:
        return {"algorithm": CONTENT_DIGEST_ALGORITHM, "sha256": "", "integrity_check": problem}
    if problem is not None:
        raise BackupError(
            f"{subject}이(가) 손상됐거나 SQLite DB가 아닙니다: {path} (검사 결과: {problem}). "
            "파일을 그대로 보관하고 다른 백업을 쓰세요."
        )
    return {"algorithm": CONTENT_DIGEST_ALGORITHM, "sha256": digest, "integrity_check": "ok"}


def _same_file(left: Path, right: Path) -> bool:
    return right.exists() and os.path.samefile(left, right)


def _replace_database(staged: Path, destination: Path, *, overwrite: bool) -> None:
    """Move ``staged`` to ``destination`` without a leftover ``-wal``/``-shm`` beside it, or refuse.

    A leftover ``-wal`` would be replayed into the restored DB. It can also hold changes of
    the DB it belongs to, so it is only removed on ``overwrite`` and when nothing uses that DB.
    """
    leftovers = [path for suffix in SIDECAR_SUFFIXES if (path := sidecar(destination, suffix)).exists()]
    if destination.exists() and not overwrite:
        raise BackupError(f"저장할 위치에 파일이 이미 있습니다: {destination}. 다른 경로를 지정하거나 --overwrite를 쓰세요.")
    if leftovers and not overwrite:
        raise BackupError(
            f"저장할 위치에 이전 DB의 변경 기록 파일이 남아 있습니다: {', '.join(path.name for path in leftovers)} "
            f"({destination.parent}). 이 파일이 있으면 새로 쓴 DB에 이전 내용이 섞입니다. "
            "다른 경로를 지정하거나, 필요 없는 파일이면 --overwrite를 쓰세요."
        )
    if destination.exists():
        try:
            with contextlib.closing(sqlite3.connect(destination, timeout=2.0)) as connection:
                connection.execute("PRAGMA journal_mode = DELETE").fetchone()
                connection.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            raise BackupError(
                f"덮어쓸 DB를 다른 프로그램이 쓰고 있습니다: {destination} (원인: {exc}). "
                "Rapid 창과 실행 중인 작업을 닫은 뒤 다시 시도하세요."
            ) from exc
        except sqlite3.DatabaseError:
            pass
    try:
        for path in leftovers:
            path.unlink(missing_ok=True)
        os.replace(staged, destination)
    except OSError as exc:
        raise BackupError(
            f"DB 파일을 {destination}에 쓰지 못했습니다: {exc}. "
            "그 DB를 쓰는 프로그램을 닫고 폴더의 쓰기 권한을 확인한 뒤 다시 시도하세요."
        ) from exc


def build_case_backup(
    *,
    database_path: Path,
    output_dir: Path,
    overwrite: bool = False,
) -> dict[str, object]:
    """Copy every committed change of a case DB (also one in use) to one verified file plus a manifest."""
    source = database_path.expanduser().resolve()
    if not source.is_file():
        raise BackupError(f"case database not found: {source}")
    destination_dir = output_dir.expanduser().resolve()
    if destination_dir.exists() and any(destination_dir.iterdir()) and not overwrite:
        raise BackupError(f"backup output directory is not empty: {destination_dir}")
    destination = destination_dir / source.name
    if _same_file(source, destination):
        raise BackupError(f"백업 폴더가 원본 DB가 있는 폴더입니다: {destination_dir}. 다른 폴더를 지정하세요.")
    audit_heads = _record_backup_audit_heads(source)
    destination_dir.mkdir(parents=True, exist_ok=True)
    probe_write(destination_dir)
    with tempfile.TemporaryDirectory(prefix=".rapidtriage-backup-", dir=destination_dir) as staging:
        staged = Path(staging) / source.name
        try:
            copy_database(source, staged)
        except sqlite3.DatabaseError as exc:
            raise BackupError(
                f"케이스 DB를 읽어 백업하지 못했습니다: {source} (원인: {exc}). "
                "파일이 케이스 DB인지, 백업 폴더에 여유 공간이 있는지 확인하세요."
            ) from exc
        content = _inspect_database(staged, subject="백업한 케이스 DB")
        _replace_database(staged, destination, overwrite=overwrite)
    copied = [
        {
            "label": "case_database",
            "source_path": str(source),
            "backup_path": str(destination),
            "hashes": compute_hashes_fresh(destination),
            "size_bytes": destination.stat().st_size,
            "sqlite_content": content,
        }
    ]
    schema = inspect_case_database_schema(destination)
    manifest = {
        "command": "case-backup",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "database": str(source),
        "output_dir": str(destination_dir),
        "schema": schema,
        "copied_count": len(copied),
        "files": copied,
        # WHY: a digest kept outside the evidence database it covers still shows a change after someone rewrote that database.
        "audit_heads": audit_heads,
        "restore_guidance": "Run rapidtriage case-restore BACKUP_MANIFEST --output restored-case.db, then verify hashes.",
    }
    (destination_dir / BACKUP_MANIFEST_NAME).write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    return manifest


def _record_backup_audit_heads(source: Path) -> list[dict[str, object]]:
    """The audit chain heads of ``source``, stored in it as well, so the backup holds them too."""
    try:
        with CaseDatabase(source).connect(preserve_journal_mode=True) as connection:
            connection.execute("BEGIN IMMEDIATE")
            return record_audit_heads(connection, reason="case-backup")
    except (sqlite3.Error, CaseDatabaseError) as exc:
        LOGGER.warning("audit chain heads were not recorded for the backup of %s: %s", source, exc)
        return []


def restore_case_backup(
    *,
    manifest_path: Path,
    output_path: Path,
    overwrite: bool = False,
    force: bool = False,
) -> dict[str, object]:
    """Restore a backup whose bytes match its manifest; ``force`` restores one that does not (``hash_verified`` false)."""
    manifest_file = manifest_path.expanduser().resolve()
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BackupError(f"failed to read backup manifest: {exc}") from exc
    files = manifest.get("files")
    if not isinstance(files, list):
        raise BackupError("backup manifest does not contain files")
    entries = {str(item.get("label") or ""): item for item in files if isinstance(item, dict)}
    database_file = entries.get("case_database")
    if database_file is None:
        raise BackupError("backup manifest does not include case_database")
    source = _backup_file(database_file, manifest_file)
    destination = output_path.expanduser().resolve()
    if _same_file(source, destination):
        raise BackupError(f"백업 파일 자신에게는 복원할 수 없습니다: {destination}. 다른 경로를 지정하세요.")
    destination.parent.mkdir(parents=True, exist_ok=True)
    probe_write(destination.parent)
    with tempfile.TemporaryDirectory(prefix=".rapidtriage-restore-", dir=destination.parent) as staging:
        staged, content, matched = _stage_backup(entries, manifest_file, Path(staging), force=force)
        _replace_database(staged, destination, overwrite=overwrite)
    hashes = compute_hashes_fresh(destination)
    source_hashes = dict(database_file.get("hashes", {}))
    restored_content = _inspect_database(destination, subject="복원한 케이스 DB", damaged_allowed=force)
    schema = inspect_case_database_schema(destination)
    hash_verified = matched and restored_content == content
    return {
        "command": "case-restore",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "manifest": str(manifest_file),
        "restored_database": str(destination),
        "hashes": hashes,
        "source_hashes": source_hashes,
        "sqlite_content": restored_content,
        "hash_verified": hash_verified,
        "schema": schema,
    }


def _backup_file(entry: Mapping[str, object], manifest_file: Path) -> Path:
    """The backed-up file of a manifest entry: beside the manifest (a moved backup folder), else as recorded."""
    recorded = str(entry.get("backup_path") or "")
    beside = manifest_file.parent / PureWindowsPath(recorded).name
    path = beside if recorded and beside.is_file() else Path(recorded).expanduser().resolve()
    if not path.is_file():
        raise BackupError(f"backup database file not found: {path}")
    return path


def _stage_backup(
    entries: Mapping[str, Mapping[str, object]], manifest_file: Path, staging: Path, *, force: bool
) -> tuple[Path, dict[str, object], bool]:
    """The backup as one database file in ``staging``, its content digest and whether it matches the manifest.

    A backup that does not match is refused unless ``force``.

    A backup of an earlier version may hold the ``-wal`` as a second file: committed changes
    that are not in the main file yet. Both are copied first, so the backup itself is only read.
    """
    staged = staging / "case.db"
    matched = True
    for label, suffix in (("case_database", ""), ("wal", "-wal")):
        entry = entries.get(label)
        if entry is None:
            continue
        path = _backup_file(entry, manifest_file)
        copy = sidecar(staged, suffix)
        shutil.copyfile(path, copy)
        expected = dict(entry.get("hashes") or {}).get("sha256")
        if compute_hashes_fresh(copy).get("sha256") != expected:
            if not force:
                raise BackupError(
                    f"백업 파일이 백업할 때와 다릅니다(SHA-256 불일치): {path}. 복원하지 않았습니다. "
                    "다른 백업을 쓰거나 백업 매체를 확인하세요. 그래도 복원하려면 --force를 쓰세요."
                )
            matched = False
    recorded = entries["case_database"].get("sqlite_content")
    if recorded is None:
        merged = staging / "merged.db"
        try:
            copy_database(staged, merged)
        except sqlite3.DatabaseError as exc:
            raise BackupError(
                f"백업한 DB와 변경 기록(-wal)을 합치지 못했습니다: {exc}. 복원하지 않았습니다. 다른 백업을 쓰세요."
            ) from exc
        staged = merged
    content = _inspect_database(staged, subject="백업 파일", damaged_allowed=force)
    if recorded is not None and recorded != content:
        if not force:
            raise BackupError(
                "백업한 DB의 내용이 백업 기록과 다릅니다. 복원하지 않았습니다. 다른 백업을 쓰세요. 그래도 복원하려면 --force를 쓰세요."
            )
        matched = False
    return staged, content, matched


def inspect_case_database_schema(path: Path) -> dict[str, object]:
    try:
        with contextlib.closing(open_read_only(path)) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute("SELECT value FROM schema_info WHERE key = 'schema_version'").fetchone()
            table_rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            ).fetchall()
            tables = [str(item["name"]) for item in table_rows]
    except sqlite3.DatabaseError:
        return {
            "current_schema_version": None,
            "expected_schema_version": SCHEMA_VERSION,
            "schema_supported": False,
            "tables": [],
        }
    current = int(row["value"]) if row and str(row["value"]).isdigit() else None
    return {
        "current_schema_version": current,
        "expected_schema_version": SCHEMA_VERSION,
        "schema_supported": current is None or current <= SCHEMA_VERSION,
        "tables": tables,
        "table_count": len(tables),
    }
