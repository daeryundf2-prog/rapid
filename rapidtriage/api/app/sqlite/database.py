"""Database metadata, sidecar state, table list and SQL value helpers."""

from __future__ import annotations

import datetime as dt
import sqlite3
import struct
from collections.abc import Collection, Sequence
from pathlib import Path

from ....core.source_reader.sqlite_tables import (
    quote_sqlite_identifier,
    sqlite_number,
    sqlite_rowid_name,
    sqlite_text_only_sql,
)
from ....core.sqlite_snapshot import open_sqlite_snapshot
from ..constants import (
    SQLITE_WAL_FRAME_HEADER_SIZE,
    SQLITE_WAL_HEADER_SIZE,
    SQLITE_WAL_MAGIC_VALUES,
)
from ..helpers import (
    compute_hashes_for_bytes,
    is_sqlite_candidate,
    optional_int_for_api,
    stable_payload_sha256,
)
from .viewer_snapshot import _sqlite_interrupted


def first_sqlite_table_name(source_path: Path) -> str:
    if not is_sqlite_candidate(source_path):
        return ""
    try:
        with open_sqlite_snapshot(source_path) as connection:
            row = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name LIMIT 1"
            ).fetchone()
    except (sqlite3.DatabaseError, OSError):
        return ""
    return str(row[0]) if row else ""


def list_sqlite_tables(connection: sqlite3.Connection) -> list[str]:
    rows = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type IN ('table', 'view')
          AND name NOT LIKE 'sqlite!_%' ESCAPE '!'
        ORDER BY name
        """
    ).fetchall()
    return [str(row["name"]) for row in rows]


def sqlite_database_metadata(connection: sqlite3.Connection, source_path: Path) -> dict[str, object]:
    metadata: dict[str, object] = {
        "path": str(source_path),
        "journal_mode": "",
        "user_version": None,
        "schema_version": None,
        "page_size": None,
        "page_count": None,
        "freelist_count": None,
        "encoding": "",
        "database_list": [],
        "sidecar_state_profile": sqlite_sidecar_state_profile(source_path),
    }
    pragma_names = {
        "journal_mode": "journal_mode",
        "user_version": "user_version",
        "schema_version": "schema_version",
        "page_size": "page_size",
        "page_count": "page_count",
        "freelist_count": "freelist_count",
        "encoding": "encoding",
    }
    for key, pragma in pragma_names.items():
        try:
            row = connection.execute(f"PRAGMA {pragma}").fetchone()
        except sqlite3.DatabaseError:
            row = None
        if row is not None:
            metadata[key] = row[0]
    page_size = optional_int_for_api(metadata.get("page_size")) or 0
    page_count = optional_int_for_api(metadata.get("page_count")) or 0
    metadata["estimated_database_bytes"] = page_size * page_count if page_size and page_count else source_path.stat().st_size
    try:
        database_rows = connection.execute("PRAGMA database_list").fetchall()
        metadata["database_list"] = [
            {"sequence": row[0], "name": str(row[1]), "file": str(source_path) if row[1] == "main" else ""}
            for row in database_rows
        ]
    except sqlite3.DatabaseError:
        metadata["database_list"] = []
    return metadata


def sqlite_sidecar_state_profile(source_path: Path) -> dict[str, object]:
    wal_path = source_path.with_name(source_path.name + "-wal")
    shm_path = source_path.with_name(source_path.name + "-shm")
    journal_path = source_path.with_name(source_path.name + "-journal")
    wal_info = sqlite_wal_sidecar_info(wal_path)
    sidecars = {
        "wal": wal_info,
        "shm": sqlite_basic_sidecar_info(shm_path, "shm"),
        "rollback_journal": sqlite_basic_sidecar_info(journal_path, "rollback-journal"),
    }
    detected = [name for name, info in sidecars.items() if bool(info.get("exists"))]
    profile_core = {
        "profile_version": "sqlite-sidecar-state-profile-v1",
        "source_path": str(source_path),
        "sidecars": sidecars,
        "detected_sidecars": detected,
        "wal_detected": bool(wal_info.get("exists")),
        "rollback_journal_detected": bool(sidecars["rollback_journal"].get("exists")),
        "shm_detected": bool(sidecars["shm"].get("exists")),
        "requires_wal_review": bool(detected),
        "hash_policy": "metadata-only-in-source-preview-use-sqlite-wal-preview-for-hashed-working-copy",
        "recommended_cli": "rapidtriage sqlite-wal-preview <database> --output-dir <case-output>/sqlite-wal-review --json",
        "source_viewer_warning": (
            "SQLite sidecar files are present. Preview rows may not represent all committed or recoverable evidence until WAL/journal review is completed."
            if detected
            else "No SQLite sidecar files were detected next to this database at preview time."
        ),
    }
    return {**profile_core, "profile_hash": stable_payload_sha256(profile_core)}


def sqlite_basic_sidecar_info(path: Path, kind: str) -> dict[str, object]:
    if not path.is_file():
        return {"kind": kind, "path": str(path), "exists": False, "size_bytes": 0, "hash_status": "missing"}
    stat = path.stat()
    return {
        "kind": kind,
        "path": str(path),
        "exists": True,
        "size_bytes": stat.st_size,
        "modified_at": dt.datetime.fromtimestamp(stat.st_mtime, tz=dt.timezone.utc).isoformat(),
        "hash_status": "not-computed-in-source-preview",
    }


def sqlite_wal_sidecar_info(path: Path) -> dict[str, object]:
    info = sqlite_basic_sidecar_info(path, "wal")
    if not info.get("exists"):
        return info
    header: dict[str, object] = {"status": "not-read"}
    try:
        with path.open("rb") as handle:
            raw = handle.read(SQLITE_WAL_HEADER_SIZE)
        if len(raw) < SQLITE_WAL_HEADER_SIZE:
            header = {"status": "invalid-short-header", "bytes_read": len(raw)}
        else:
            magic, version, page_size, checkpoint_sequence, salt1, salt2, checksum1, checksum2 = struct.unpack(">IIIIIIII", raw)
            endian = SQLITE_WAL_MAGIC_VALUES.get(magic, "unknown")
            valid_page_size = 512 <= page_size <= 65536 and not page_size & (page_size - 1)
            frame_size = SQLITE_WAL_FRAME_HEADER_SIZE + page_size if valid_page_size else 0
            size_bytes = int(info.get("size_bytes") or 0)
            estimated_frames = max(0, (size_bytes - SQLITE_WAL_HEADER_SIZE) // frame_size) if frame_size else 0
            header = {
                "status": "unknown-magic" if endian == "unknown" else "parsed" if valid_page_size else "invalid-page-size",
                "magic_hex": f"0x{magic:08x}",
                "endian": endian,
                "version": version,
                "page_size": page_size,
                "checkpoint_sequence": checkpoint_sequence,
                "salt1": salt1,
                "salt2": salt2,
                "checksum1": checksum1,
                "checksum2": checksum2,
                "estimated_frame_count": estimated_frames,
                "frame_count_is_estimate": True,
            }
    except OSError as exc:
        header = {"status": "read-error", "error": str(exc)}
    return {**info, "header": header}


def sqlite_preview_value(value: object, *, max_length: int = 240) -> object:
    if value is None or isinstance(value, (int, float)):
        return sqlite_number(value)
    if isinstance(value, bytes):
        return f"<blob {len(value)} bytes sha256={compute_hashes_for_bytes(value)['sha256'][:16]}>"
    text = str(value)
    return text if len(text) <= max_length else text[:max_length] + "...[truncated]"


def sqlite_primary_key_columns(column_rows: Sequence[sqlite3.Row]) -> list[str]:
    """Primary key columns of ``PRAGMA table_info`` rows, in key order."""
    return [
        str(row["name"])
        for row in sorted(column_rows, key=lambda item: int(item["pk"] or 0))
        if int(row["pk"] or 0) > 0
    ]


def select_sqlite_rows(
    connection: sqlite3.Connection,
    columns: Sequence[str],
    source_sql: str,
    params: Sequence[object],
    *,
    text_only: Collection[str] = (),
) -> tuple[sqlite3.Cursor, bool]:
    """``(cursor, rowid_available)`` of ``columns`` FROM ``source_sql``.

    The rowid is selected as ``__rapid_source_rowid``; an object without one (a view, a WITHOUT ROWID
    table) is read without it. A ``text_only`` column is NULL where its value is not text.
    """
    select_clause = ", ".join(
        sqlite_text_only_sql(column) if column in text_only else quote_sqlite_identifier(column) for column in columns
    )
    try:
        rowid_name = sqlite_rowid_name(connection, source_sql, params)
        if rowid_name:
            return connection.execute(f"SELECT {rowid_name} AS __rapid_source_rowid, {select_clause} FROM {source_sql}", params), True
    except sqlite3.DatabaseError as exc:
        if _sqlite_interrupted(exc):
            raise
    return connection.execute(f"SELECT {select_clause} FROM {source_sql}", params), False
