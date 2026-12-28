"""Sidecar paths, file hashes and stable digests for SQLite sources."""

from __future__ import annotations

import tempfile
from pathlib import Path

from ..artifact_store import sha256_file as file_sha256


def fresh_directory(path: Path) -> Path:
    """Keep the original first-run layout, never reuse or clear an existing directory."""
    try:
        path.mkdir(parents=True)
    except FileExistsError:
        return Path(tempfile.mkdtemp(prefix=path.name + "-", dir=path.parent))
    return path


def path_is_relative_to(path: Path, base: Path) -> bool:
    try:
        path.resolve().relative_to(base.resolve())
    except ValueError:
        return False
    return True


def tail_text(value: str, limit: int = 4000) -> str:
    return str(value or "")[-limit:]


def missing_safe_copy(database_path: Path) -> dict[str, object]:
    return {
        "profile_version": "sqlite-sidecar-safe-copy-v1",
        "copy_directory": None,
        "analysis_database_path": None,
        "copied_count": 0,
        "source_stable": None,
        "database_copied": False,
        "wal_copied": database_path.with_name(database_path.name + "-wal").is_file(),
        "sidecars": [],
        "purpose": "No output directory was supplied, so no working copy was created.",
    }


def sqlite_sidecar_paths(database_path: Path) -> tuple[Path, Path, Path]:
    return (database_path, database_path.with_name(database_path.name + "-wal"), database_path.with_name(database_path.name + "-shm"))


def missing_file_row(path: Path) -> dict[str, object]:
    return {"path": str(path), "exists": False, "size_bytes": 0, "sha256": None}


def file_row(path: Path) -> dict[str, object]:
    stat = path.stat()
    return {"path": str(path), "exists": True, "size_bytes": stat.st_size, "sha256": file_sha256(path)}
