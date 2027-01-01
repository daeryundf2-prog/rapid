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
from .case_db.schema import get_schema_version
from .evidence_text import json_sha256
from .forensic_accuracy import build_accuracy_gate
from .hash_cache import compute_hashes_fresh
from .sqlite_files import (
    CONTENT_DIGEST_ALGORITHM,
    SIDECAR_SUFFIXES,
    content_digest,
    copy_database,
    integrity_problem,
    open_read_only,
    sidecar,
    sqlite_file_uri,
)
from .sqlite_snapshot import open_sqlite_snapshot
from .validation_state import move_unrecorded_slots
from .write_probe import probe_write

LOGGER = logging.getLogger(__name__)


class BackupError(ValueError):
    """Raised when a case backup or restore operation is invalid."""


BACKUP_MANIFEST_NAME = "rapidtriage-case-backup-manifest.json"
BACKUP_RESTORE_MIGRATION_GAP_ID = "#111"
BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111 = "trusted-backup-restore-rehearsal-diff-missing"
BACKUP_RESTORE_TRUSTED_TOOLS = {"backup-restore-rehearsal-log", "migration-corpus-run", "scheduled-backup-drill"}
BACKUP_RESTORE_REPORT_GRADE_VALIDATION_PLAN_VERSION = "backup-restore-report-grade-validation-plan-v1"
BACKUP_RESTORE_REPORT_GRADE_BLOCKERS = [
    BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111,
    "restore-drill-log-required",
    "migration-corpus-run-required",
    "scheduled-backup-drill-required",
    "cross-version-restore-smoke-required",
    "release-host-backup-restore-smoke-required",
    "independent-backup-restore-review-required",
]
FUNCTIONAL_OPS_BATCH_ID = "commercial-uplift-061-065"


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
    trusted_diff: Mapping[str, object] | None = None,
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
    _refuse_other_database(source)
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
    if trusted_diff is None:
        trusted_diff = missing_backup_restore_trusted_diff()
    blockers = []
    if trusted_diff.get("status") != "pass":
        blockers.append(BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111)
    schema = inspect_case_database_schema(destination)
    manifest = {
        "command": "case-backup",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "functional_priority_profile": backup_restore_functional_profile(
            command="case-backup",
            copied=copied,
            schema=schema,
            restored=False,
            hash_verified=False,
            trusted_diff=trusted_diff,
        ),
        "database": str(source),
        "output_dir": str(destination_dir),
        "schema": schema,
        "migration_readiness": build_migration_readiness(destination),
        "trusted_backup_restore_diff": trusted_diff,
        "blockers": blockers,
        "core_accuracy_gates": backup_restore_core_accuracy_gates(
            copied=copied,
            schema=schema,
            restored=False,
            hash_verified=False,
            trusted_diff=trusted_diff,
        ),
        "copied_count": len(copied),
        "files": copied,
        # WHY: a digest kept outside the evidence database it covers still shows a change after someone rewrote that database.
        "audit_heads": audit_heads,
        "restore_guidance": "Run rapidtriage case-restore BACKUP_MANIFEST --output restored-case.db, then verify hashes.",
    }
    _attach_report_grade_evidence(
        manifest,
        source_database=str(source),
        backup_manifest_path=str((destination_dir / BACKUP_MANIFEST_NAME).resolve()),
        files=copied,
        restored_database="",
        trusted_diff=trusted_diff,
        restored=False,
        hash_verified=False,
    )
    (destination_dir / BACKUP_MANIFEST_NAME).write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", errors="backslashreplace")
    return manifest


def _refuse_other_database(source: Path) -> None:
    """Refuse a file that is no case DB before anything opens it for writing.

    WHY: an evidence database can be named here; a writable connection checkpoints its ``-wal`` into it when it closes."""
    reason = "케이스 정보 표가 없습니다"
    try:
        if _stored_case_version(source) > 0:
            return
    except sqlite3.DatabaseError as exc:
        reason = str(exc)
    except (TypeError, ValueError):
        reason = "케이스 DB의 판 번호가 숫자가 아닙니다"
    raise BackupError(
        f"케이스 DB가 아니라 백업하지 않았습니다: {source} (원인: {reason}). 파일은 바꾸지 않았습니다. "
        "Rapid가 만든 케이스 DB(rapidtriage-case.db 등)를 지정하세요."
    )


def _stored_case_version(source: Path) -> int:
    """The case DB version in ``source``, read without creating a ``-shm`` beside it; 0 for a database of another kind."""
    wal = sidecar(source, "-wal")
    try:
        with contextlib.closing(sqlite3.connect(sqlite_file_uri(source, "mode=ro&immutable=1"), uri=True)) as connection:
            version = _case_version(connection)
    except sqlite3.DatabaseError:
        if not wal.exists():
            raise
        version = 0
    if version > 0 or not wal.exists() or not wal.stat().st_size:
        return version
    # WHY: SQLite format: what a new case DB holds can still be only in its ``-wal``.
    with open_sqlite_snapshot(source) as connection:
        return _case_version(connection)


def _case_version(connection: sqlite3.Connection) -> int:
    """WHY: an evidence database of another program can have a ``schema_info`` table too; only a case DB has ``case_record`` beside it."""
    if connection.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'case_record'").fetchone() is None:
        return 0
    return get_schema_version(connection)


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
    trusted_diff: Mapping[str, object] | None = None,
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
    if trusted_diff is None:
        trusted_diff = missing_backup_restore_trusted_diff()
    blockers = []
    if trusted_diff.get("status") != "pass":
        blockers.append(BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111)
    schema = inspect_case_database_schema(destination)
    hash_verified = matched and restored_content == content
    payload = {
        "command": "case-restore",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "functional_priority_profile": backup_restore_functional_profile(
            command="case-restore",
            copied=[database_file],
            schema=schema,
            restored=True,
            hash_verified=hash_verified,
            trusted_diff=trusted_diff,
        ),
        "manifest": str(manifest_file),
        "restored_database": str(destination),
        "hashes": hashes,
        "source_hashes": source_hashes,
        "sqlite_content": restored_content,
        "hash_verified": hash_verified,
        "schema": schema,
        "migration_readiness": manifest.get("migration_readiness", {}),
        "trusted_backup_restore_diff": trusted_diff,
        "blockers": blockers,
        "core_accuracy_gates": backup_restore_core_accuracy_gates(
            copied=[database_file],
            schema=schema,
            restored=True,
            hash_verified=hash_verified,
            trusted_diff=trusted_diff,
        ),
    }
    _attach_report_grade_evidence(
        payload,
        source_database=str(source),
        backup_manifest_path=str(manifest_file),
        files=[database_file],
        restored_database=str(destination),
        trusted_diff=trusted_diff,
        restored=True,
        hash_verified=hash_verified,
    )
    return payload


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


def _attach_report_grade_evidence(
    payload: dict[str, object],
    *,
    source_database: str,
    backup_manifest_path: str,
    files: list[dict[str, object]],
    restored_database: str,
    trusted_diff: Mapping[str, object],
    restored: bool,
    hash_verified: bool,
) -> None:
    """Add the evidence and continuity manifests, the report-grade plan and the resulting gates."""
    evidence_manifest = build_backup_restore_evidence_manifest(
        payload,
        trusted_diff=trusted_diff,
        restored=restored,
        hash_verified=hash_verified,
    )
    continuity_manifest = build_backup_restore_continuity_manifest(
        command=payload["command"],
        source_database=source_database,
        backup_manifest_path=backup_manifest_path,
        files=files,
        schema=payload["schema"],
        migration_readiness=payload["migration_readiness"],
        restored_database=restored_database,
        hash_verified=hash_verified,
    )
    payload["backup_restore_evidence_manifest"] = evidence_manifest
    payload["backup_restore_evidence_manifest_hash"] = evidence_manifest["manifest_hash"]
    payload["backup_restore_evidence_matrix_hash"] = evidence_manifest["rehearsal_evidence_matrix_hash"]
    payload["backup_restore_continuity_manifest"] = continuity_manifest
    payload["backup_restore_continuity_manifest_hash"] = continuity_manifest["manifest_hash"]
    payload["rehearsal_evidence_slots"] = evidence_manifest["rehearsal_evidence_slots"]
    plan = build_backup_restore_report_grade_validation_plan(
        payload=payload,
        evidence_manifest=evidence_manifest,
        continuity_manifest=continuity_manifest,
        trusted_diff=trusted_diff,
        restored=restored,
        hash_verified=hash_verified,
    )
    payload["backup_restore_report_grade_validation_plan"] = plan
    payload["backup_restore_report_grade_validation_plan_hash"] = plan["validation_plan_hash"]
    payload["backup_restore_report_grade_ready_slot_count"] = plan["ready_slot_count"]
    payload["backup_restore_report_grade_blocking_slot_count"] = plan["blocking_slot_count"]
    payload["blockers"] = sorted({*payload["blockers"], *plan["blockers"]})
    payload["core_accuracy_gates"] = backup_restore_core_accuracy_gates(
        copied=files,
        schema=payload["schema"],
        restored=restored,
        hash_verified=hash_verified,
        trusted_diff=trusted_diff,
        evidence_manifest=evidence_manifest,
        continuity_manifest=continuity_manifest,
        report_grade_validation_plan=plan,
    )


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


def build_migration_readiness(path: Path) -> dict[str, object]:
    schema = inspect_case_database_schema(path)
    current = schema.get("current_schema_version")
    expected = schema.get("expected_schema_version")
    return {
        "status": "ready" if current == expected else "review-required",
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "current_schema_version": current,
        "expected_schema_version": expected,
        "backup_before_migration": True,
        "restore_rehearsal_required": True,
        "rehearsal_steps": [
            "Restore this manifest to a temporary database.",
            "Open the restored database with the target RapidTriage version.",
            "Run case-db list/report smoke checks against the restored copy.",
            "Compare source/restored SHA256 and record any schema migration warnings.",
        ],
        "core_accuracy_gates": [
            build_accuracy_gate(
                111,
                satisfied_checks=[
                    *(["schema inventory captured"] if schema.get("table_count") is not None else []),
                    "migration rehearsal requirement recorded",
                ],
                evidence_refs=[f"current_schema_version:{current}", f"expected_schema_version:{expected}"],
            )
        ],
    }


def backup_restore_functional_profile(
    *,
    command: str,
    copied: list[dict[str, object]],
    schema: Mapping[str, object],
    restored: bool,
    hash_verified: bool,
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    copied_labels = {str(item.get("label") or "") for item in copied if isinstance(item, Mapping)}
    failed_checks = [
        "trusted-backup-restore-rehearsal-diff-required",
        "migration-corpus-not-attached",
    ]
    if restored and not hash_verified:
        failed_checks.append("restored-database-hash-mismatch")
    if trusted_diff and trusted_diff.get("status") == "pass":
        failed_checks = [item for item in failed_checks if item != "trusted-backup-restore-rehearsal-diff-required"]
    return {
        "batch_id": FUNCTIONAL_OPS_BATCH_ID,
        "item_number": 62,
        "implementation_track": "backup-restore-migration",
        "command": command,
        "status": "usable-local-backup-restore-migration-corpus-required",
        "implemented_controls": {
            "case_database_backup_manifest": True,
            "consistent_single_file_backup": True,
            "content_verified_after_copy": any(item.get("sqlite_content") for item in copied),
            "database_hashes_captured": any(item.get("hashes") for item in copied),
            "schema_version_recorded": schema.get("current_schema_version") is not None,
            "table_inventory_recorded": schema.get("table_count") is not None,
            "restore_hash_verified": bool(restored and hash_verified),
            "backup_restore_continuity_manifest_emitted": True,
            "backup_restore_report_grade_validation_plan_emitted": True,
            "migration_rehearsal_required": True,
        },
        "evidence_counts": {
            "copied_file_count": len(copied),
            "wal_present": "wal" in copied_labels,
            "shm_present": "shm" in copied_labels,
            "table_count": int(schema.get("table_count") or 0),
        },
        "failed_validation_check_ids": failed_checks,
        "ready_for_commercial_release": False,
    }


def backup_restore_core_accuracy_gates(
    *,
    copied: list[dict[str, object]],
    schema: dict[str, object],
    restored: bool,
    hash_verified: bool,
    trusted_diff: Mapping[str, object] | None = None,
    evidence_manifest: Mapping[str, object] | None = None,
    continuity_manifest: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["backup manifest generated", "migration rehearsal requirement recorded"]
    if any(item.get("hashes") for item in copied):
        satisfied.append("database hashes captured")
    if schema.get("table_count") is not None:
        satisfied.append("schema inventory captured")
    if restored and hash_verified:
        satisfied.append("restore hash verified")
    if evidence_manifest:
        if evidence_manifest.get("manifest_hash"):
            satisfied.append("backup restore evidence manifest hash emitted")
        if evidence_manifest.get("rehearsal_evidence_slots"):
            satisfied.append("backup restore rehearsal evidence slots emitted")
        if evidence_manifest.get("rehearsal_evidence_matrix_hash"):
            satisfied.append("backup restore rehearsal evidence matrix hash emitted")
    if continuity_manifest:
        if continuity_manifest.get("manifest_hash"):
            satisfied.append("backup restore continuity manifest hash emitted")
        if continuity_manifest.get("hash_verified") is True:
            satisfied.append("continuity hash verification recorded")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted backup/restore rehearsal diff pass")
    if report_grade_validation_plan:
        if report_grade_validation_plan.get("validation_plan_hash"):
            satisfied.append("backup restore report-grade validation plan")
        if int(report_grade_validation_plan.get("ready_slot_count") or 0) > 0:
            satisfied.append("backup restore report-grade ready slots")
    evidence_refs = [
        f"copied_count:{len(copied)}",
        f"schema_version:{schema.get('current_schema_version')}",
        f"restored:{restored}",
        f"hash_verified:{hash_verified}",
    ]
    if continuity_manifest and continuity_manifest.get("manifest_hash"):
        evidence_refs.append(f"backup_restore_continuity_manifest_sha256:{continuity_manifest['manifest_hash']}")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_hash"):
        evidence_refs.append(
            f"backup_restore_report_grade_validation_plan_sha256:{report_grade_validation_plan['validation_plan_hash']}"
        )
        evidence_refs.append(
            f"backup_restore_report_grade_ready_slots:{report_grade_validation_plan.get('ready_slot_count')}"
        )
        evidence_refs.append(
            f"backup_restore_report_grade_blocking_slots:{report_grade_validation_plan.get('blocking_slot_count')}"
        )
    return [
        build_accuracy_gate(
            111,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def missing_backup_restore_trusted_diff() -> dict[str, object]:
    return {
        "status": "missing",
        "trusted_tool": None,
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "blocker": BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111,
        "required_trusted_tools": sorted(BACKUP_RESTORE_TRUSTED_TOOLS),
    }


def build_backup_restore_report_grade_validation_plan(
    *,
    payload: Mapping[str, object],
    evidence_manifest: Mapping[str, object],
    continuity_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object],
    restored: bool,
    hash_verified: bool,
) -> dict[str, object]:
    command = str(payload.get("command") or "")
    schema = payload.get("schema") if isinstance(payload.get("schema"), Mapping) else {}
    migration_readiness = (
        payload.get("migration_readiness") if isinstance(payload.get("migration_readiness"), Mapping) else {}
    )
    file_hashes = (
        continuity_manifest.get("file_hashes") if isinstance(continuity_manifest.get("file_hashes"), list) else []
    )
    ready_slots = [
        {
            "slot_id": "backup-restore-command-payload-json",
            "status": "ready",
            "evidence_ref": f"rapidtriage {command} --json",
            "evidence_hash": json_sha256(
                {
                    "command": command,
                    "restored": restored,
                    "hash_verified": hash_verified,
                    "copied_count": payload.get("copied_count", len(file_hashes)),
                    "schema": schema,
                    "migration_readiness": migration_readiness,
                }
            ),
        },
        {
            "slot_id": "backup-restore-evidence-manifest",
            "status": "ready",
            "evidence_ref": f"{command}.backup_restore_evidence_manifest_hash",
            "evidence_hash": str(evidence_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "backup-restore-continuity-manifest",
            "status": "ready",
            "evidence_ref": f"{command}.backup_restore_continuity_manifest_hash",
            "evidence_hash": str(continuity_manifest.get("manifest_hash") or ""),
        },
        {
            "slot_id": "backup-restore-file-hash-inventory",
            "status": "ready",
            "evidence_ref": f"{command}.backup_restore_continuity_manifest.file_hashes",
            "evidence_hash": json_sha256(file_hashes) if file_hashes else "",
        },
        {
            "slot_id": "backup-restore-schema-migration-readiness",
            "status": "ready",
            "evidence_ref": f"{command}.schema + {command}.migration_readiness",
            "evidence_hash": json_sha256({"schema": schema, "migration_readiness": migration_readiness}),
        },
        {
            "slot_id": "backup-restore-hash-verification-boundary",
            "status": "ready" if restored and hash_verified else "ready-with-backup-only-boundary",
            "evidence_ref": f"{command}.hash_verified",
            "evidence_hash": json_sha256({"restored": restored, "hash_verified": hash_verified}),
        },
        {
            "slot_id": "backup-restore-rehearsal-evidence-matrix",
            "status": "ready",
            "evidence_ref": f"{command}.backup_restore_evidence_matrix_hash",
            "evidence_hash": str(evidence_manifest.get("rehearsal_evidence_matrix_hash") or ""),
        },
        {
            "slot_id": "trusted-backup-restore-diff-boundary",
            "status": "ready" if trusted_diff.get("status") == "pass" else "ready-with-blocker",
            "evidence_ref": f"{command}.trusted_backup_restore_diff",
            "evidence_hash": json_sha256(trusted_diff),
        },
    ]
    blocking_slots = []
    if trusted_diff.get("status") != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-backup-restore-rehearsal-diff",
                "status": "blocking",
                "blocker": BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111,
                "required_evidence": "trusted restore rehearsal log comparing backup, restore, schema, hashes, and evidence slots",
            }
        )
    for slot_id, blocker, required_evidence in (
        (
            "restore-drill-log",
            "restore-drill-log-required",
            "restore drill transcript with source/backup/restored SHA256 comparison",
        ),
        (
            "migration-corpus-run",
            "migration-corpus-run-required",
            "multi-version case database migration corpus run against supported release versions",
        ),
        (
            "scheduled-backup-drill",
            "scheduled-backup-drill-required",
            "scheduled backup and restore drill from a production-scale or representative large case",
        ),
        (
            "cross-version-restore-smoke",
            "cross-version-restore-smoke-required",
            "restore smoke proving older backup manifests open under the target RapidForensic version",
        ),
        (
            "release-host-backup-restore-smoke",
            "release-host-backup-restore-smoke-required",
            "backup and restore smoke produced from the signed/notarized/release package",
        ),
        (
            "independent-backup-restore-review",
            "independent-backup-restore-review-required",
            "independent reviewer confirmation of backup, restore, and migration evidence reproducibility",
        ),
    ):
        blocking_slots.append(
            {
                "slot_id": slot_id,
                "status": "blocking",
                "current_attachment_status": "not-attached",
                "blocker": blocker,
                "required_evidence": required_evidence,
            }
        )
    move_unrecorded_slots(ready_slots, blocking_slots)
    blockers = sorted({str(slot["blocker"]) for slot in blocking_slots if slot.get("blocker")})
    plan: dict[str, object] = {
        "profile_version": BACKUP_RESTORE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 111,
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "commercial_claim_allowed": False,
        "command": command,
        "restored": restored,
        "hash_verified": hash_verified,
        "file_hash_count": len(file_hashes),
        "schema_snapshot_hash": json_sha256(schema),
        "migration_readiness_hash": json_sha256(migration_readiness),
        "backup_restore_evidence_manifest_hash": str(evidence_manifest.get("manifest_hash") or ""),
        "backup_restore_continuity_manifest_hash": str(continuity_manifest.get("manifest_hash") or ""),
        "backup_restore_evidence_matrix_hash": str(evidence_manifest.get("rehearsal_evidence_matrix_hash") or ""),
        "trusted_diff_status": str(trusted_diff.get("status") or ""),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "external_blocker_catalog": list(BACKUP_RESTORE_REPORT_GRADE_BLOCKERS),
        "blockers": blockers,
        "reporting_boundary": (
            "Local backup/restore is usable with manifest, hashes, schema inventory, and restore hash checks; "
            "commercial continuity claims require restore drills, migration corpus runs, release-host smoke, "
            "and independent review evidence."
        ),
    }
    plan["validation_plan_hash"] = json_sha256(plan)
    return plan


def build_backup_restore_continuity_manifest(
    *,
    command: str,
    source_database: str,
    backup_manifest_path: str,
    files: list[dict[str, object]],
    schema: Mapping[str, object],
    migration_readiness: Mapping[str, object],
    restored_database: str,
    hash_verified: bool,
) -> dict[str, object]:
    file_hashes = [
        {
            "label": item.get("label", ""),
            "backup_path": item.get("backup_path", ""),
            "sha256": dict(item.get("hashes", {})).get("sha256", "") if isinstance(item.get("hashes"), Mapping) else "",
            "size_bytes": item.get("size_bytes", 0),
        }
        for item in files
        if isinstance(item, Mapping)
    ]
    labels = {str(item.get("label") or "") for item in files if isinstance(item, Mapping)}
    manifest: dict[str, object] = {
        "profile_version": "backup-restore-continuity-manifest-v1",
        "item_number": 62,
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "command": command,
        "source_database": source_database,
        "restored_database": restored_database,
        "backup_manifest_path": backup_manifest_path,
        "file_hashes": file_hashes,
        "file_count": len(file_hashes),
        "wal_present": "wal" in labels,
        "shm_present": "shm" in labels,
        "hash_verified": bool(hash_verified),
        "schema_snapshot": dict(schema),
        "schema_snapshot_hash": json_sha256(schema),
        "migration_readiness": dict(migration_readiness),
        "migration_readiness_hash": json_sha256(migration_readiness),
        "continuity_controls": {
            "source_backup_hash_linked": any(item.get("sha256") for item in file_hashes),
            "restore_hash_verification_recorded": command == "case-restore",
            "schema_version_recorded": schema.get("current_schema_version") is not None,
            "migration_rehearsal_required": bool(migration_readiness.get("restore_rehearsal_required")),
        },
        "external_evidence_required": [
            "restore drill transcript",
            "multi-version migration corpus run",
            "scheduled backup drill on production-scale case",
            "trusted backup/restore rehearsal diff",
        ],
        "validation_status": "implemented-usable-external-rehearsal-required",
    }
    manifest["manifest_hash"] = json_sha256(manifest)
    return manifest


def build_backup_restore_evidence_manifest(
    payload: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object],
    restored: bool,
    hash_verified: bool,
) -> dict[str, object]:
    files = payload.get("files") if isinstance(payload.get("files"), list) else []
    if not files and isinstance(payload.get("source_hashes"), Mapping):
        files = [{"label": "restored_database", "hashes": payload.get("source_hashes")}]
    schema = payload.get("schema") if isinstance(payload.get("schema"), Mapping) else {}
    rehearsal_evidence_slots = {
        "restore_drill_log": {
            "status": "not-attached",
            "expected_material": "Restore rehearsal transcript and restored database hash comparison",
            "required_before_commercial_claim": True,
        },
        "migration_corpus_run": {
            "status": "not-attached",
            "expected_material": "Multi-version migration corpus run log",
            "required_before_commercial_claim": True,
        },
        "scheduled_backup_drill": {
            "status": "not-attached",
            "expected_material": "Scheduled backup and restore drill evidence from a production-scale case",
            "required_before_commercial_claim": True,
        },
    }
    rehearsal_evidence_matrix = build_backup_restore_rehearsal_evidence_matrix(
        payload=payload,
        slots=rehearsal_evidence_slots,
    )
    manifest: dict[str, object] = {
        "profile_version": "backup-restore-rehearsal-manifest-v1",
        "item_number": 111,
        "commercial_gap_ids": [BACKUP_RESTORE_MIGRATION_GAP_ID],
        "commercial_claim_allowed": False,
        "command": payload.get("command"),
        "copied_or_verified_file_count": len(files),
        "schema_snapshot_hash": json_sha256(schema),
        "migration_readiness_hash": json_sha256(payload.get("migration_readiness", {})),
        "restored": restored,
        "hash_verified": hash_verified,
        "rehearsal_evidence_slots": rehearsal_evidence_slots,
        "rehearsal_evidence_matrix": rehearsal_evidence_matrix,
        "rehearsal_evidence_matrix_hash": rehearsal_evidence_matrix["matrix_hash"],
        "trusted_diff_status": trusted_diff.get("status"),
        "trusted_diff_blocker": trusted_diff.get("blocker"),
        "blockers": [BACKUP_RESTORE_TRUSTED_DIFF_BLOCKER_111],
    }
    manifest["manifest_hash"] = json_sha256(manifest)
    return manifest


def build_backup_restore_rehearsal_evidence_matrix(
    *,
    payload: Mapping[str, object],
    slots: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    rows = []
    for slot_name, slot in sorted(slots.items()):
        row_core = {
            "slot": slot_name,
            "status": slot.get("status", ""),
            "attached": slot.get("status") not in {"not-attached", "missing", ""},
            "required_before_commercial_claim": bool(slot.get("required_before_commercial_claim")),
            "expected_material_hash": json_sha256(slot.get("expected_material", "")),
        }
        rows.append({**row_core, "row_hash": json_sha256(row_core)})
    matrix: dict[str, object] = {
        "profile_version": "backup-restore-rehearsal-evidence-matrix-v1",
        "item_number": 111,
        "command": payload.get("command"),
        "payload_hash": json_sha256(
            {
                "command": payload.get("command"),
                "schema": payload.get("schema", {}),
                "migration_readiness": payload.get("migration_readiness", {}),
                "copied_count": payload.get("copied_count", 0),
                "hash_verified": payload.get("hash_verified", False),
            }
        ),
        "slot_count": len(rows),
        "required_slot_count": sum(1 for row in rows if row["required_before_commercial_claim"]),
        "attached_slot_count": sum(1 for row in rows if row["attached"]),
        "missing_required_slot_count": sum(
            1 for row in rows if row["required_before_commercial_claim"] and not row["attached"]
        ),
        "rows": rows,
        "commercial_claim_allowed": False,
    }
    matrix["matrix_hash"] = json_sha256(matrix)
    return matrix
