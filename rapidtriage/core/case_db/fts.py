"""FTS index health and rebuild helpers."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager

from ..textnorm import normalize_nfc
from .helpers import (
    count_rows,
)

# Unicode note: FTS5 ``unicode61`` folds case and strips diacritics but does not
# compose Hangul jamo, so NFD Korean (macOS names/text) never matches an NFC
# query unless both sides are NFC. Every FTS insert path stores NFC text and
# build_fts_query NFCs the MATCH terms. Source tables keep their original
# values, except indexed_document (the external-content table of
# indexed_document_fts), which stores NFC so 'rebuild' and snippet() agree.


def sync_fts_row_nfc(
    connection: sqlite3.Connection,
    fts_table: str,
    rowid: int,
    values: Mapping[str, str],
) -> bool:
    """Rewrite trigger-copied FTS columns in NFC when the source text is not NFC.

    The ``*_fts_ai`` triggers copy source columns verbatim (SQLite has no NFC
    function). Only rows with non-NFC text are touched; ASCII is skipped.
    """
    changed: dict[str, str] = {}
    for column, value in values.items():
        if not value or value.isascii():
            continue
        normalized = normalize_nfc(value)
        if normalized != value:
            changed[column] = normalized
    if not changed:
        return False
    assignments = ", ".join(f"{column} = ?" for column in changed)
    connection.execute(
        f"UPDATE {fts_table} SET {assignments} WHERE rowid = ?",
        (*changed.values(), rowid),
    )
    return True


@contextmanager
def batched_fts_rows(connection: sqlite3.Connection, source_table: str) -> Iterator[list[tuple[object, ...]]]:
    """Collect the ``<source_table>_fts`` rows of the rows inserted inside; they are written together at the end.

    Each is ``(rowid, every index column)`` with NFC text, what the insert trigger and :func:`sync_fts_row_nfc` leave.
    For one transaction that commits after the block: until then the table has no insert trigger.
    """
    # WHY: FTS5 writes its pending index out at every savepoint, and a statement that fires a trigger opens one: a
    # segment and its merges for each row. 5,110 indicator rows next to 545,000 artifacts took 23 s that way.
    trigger = f"{source_table}_fts_ai"
    create = connection.execute("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?", (trigger,)).fetchone()[0]
    columns = [str(row[1]) for row in connection.execute(f"PRAGMA table_info({source_table}_fts)")]
    rows: list[tuple[object, ...]] = []
    connection.execute(f"DROP TRIGGER {trigger}")
    yield rows
    connection.executemany(
        f"INSERT INTO {source_table}_fts(rowid, {', '.join(columns)}) VALUES (?{', ?' * len(columns)})", rows
    )
    connection.execute(create)


def case_db_search_index_health(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    profiles = [
        case_db_fts_health_profile(
            connection,
            case_id=case_id,
            source="documents",
            source_table="indexed_document",
            fts_table="indexed_document_fts",
            source_label="extracted document/OCR text",
        ),
        case_db_fts_health_profile(
            connection,
            case_id=case_id,
            source="files",
            source_table="file_record",
            fts_table="file_record_fts",
            source_label="file path, extension, and hash metadata",
        ),
        case_db_fts_health_profile(
            connection,
            case_id=case_id,
            source="artifacts",
            source_table="artifact",
            fts_table="artifact_fts",
            source_label="artifact and indicator title/summary/metadata",
        ),
        case_db_fts_health_profile(
            connection,
            case_id=case_id,
            source="timeline",
            source_table="event",
            fts_table="event_fts",
            source_label="timeline event type/time/target/description/source",
        ),
    ]
    missing_total = sum(int(profile["missing_index_rows"]) for profile in profiles)
    orphan_total = sum(int(profile["orphan_fts_rows"]) for profile in profiles)
    error_count = sum(1 for profile in profiles if profile.get("error"))
    status = "healthy" if missing_total == 0 and orphan_total == 0 and error_count == 0 else "needs-rebuild"
    return {
        "profile_version": "case-db-search-index-health-v1",
        "case_id": case_id,
        "status": status,
        "ready_for_large_case_search": status == "healthy",
        "summary": {
            "source_count": len(profiles),
            "missing_index_rows": missing_total,
            "orphan_fts_rows": orphan_total,
            "error_count": error_count,
        },
        "indexes": profiles,
        "blockers": []
        if status == "healthy"
        else ["run rapidtriage case-db <db> --case-id <case> --rebuild-search-indexes before relying on complete search"],
    }


def case_db_fts_health_profile(
    connection: sqlite3.Connection,
    *,
    case_id: str,
    source: str,
    source_table: str,
    fts_table: str,
    source_label: str,
) -> dict[str, object]:
    try:
        source_rows = count_rows(connection, source_table, case_id)
        indexed_rows = count_case_fts_rows(connection, source_table=source_table, fts_table=fts_table, case_id=case_id)
        missing_rows = count_missing_fts_rows(connection, source_table=source_table, fts_table=fts_table, case_id=case_id)
        orphan_rows = count_orphan_fts_rows(connection, source_table=source_table, fts_table=fts_table)
        status = "healthy" if missing_rows == 0 and orphan_rows == 0 else "needs-rebuild"
        error = ""
    except sqlite3.OperationalError as exc:
        source_rows = 0
        indexed_rows = 0
        missing_rows = 0
        orphan_rows = 0
        status = "error"
        error = str(exc)
    return {
        "source": source,
        "source_table": source_table,
        "fts_table": fts_table,
        "source_label": source_label,
        "status": status,
        "source_rows": source_rows,
        "indexed_rows": indexed_rows,
        "missing_index_rows": missing_rows,
        "orphan_fts_rows": orphan_rows,
        "error": error,
        "recommendation": "rebuild-search-indexes" if status != "healthy" else "none",
    }


def count_case_fts_rows(
    connection: sqlite3.Connection,
    *,
    source_table: str,
    fts_table: str,
    case_id: str,
) -> int:
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS count
        FROM {fts_table}
        JOIN {source_table} ON {fts_table}.rowid = {source_table}.id
        WHERE {source_table}.case_id = ?
        """,
        (case_id,),
    ).fetchone()
    return int(row["count"] if row is not None else 0)


def count_missing_fts_rows(
    connection: sqlite3.Connection,
    *,
    source_table: str,
    fts_table: str,
    case_id: str,
) -> int:
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS count
        FROM {source_table}
        LEFT JOIN {fts_table} ON {fts_table}.rowid = {source_table}.id
        WHERE {source_table}.case_id = ?
          AND {fts_table}.rowid IS NULL
        """,
        (case_id,),
    ).fetchone()
    return int(row["count"] if row is not None else 0)


def count_orphan_fts_rows(
    connection: sqlite3.Connection,
    *,
    source_table: str,
    fts_table: str,
) -> int:
    row = connection.execute(
        f"""
        SELECT COUNT(*) AS count
        FROM {fts_table}
        LEFT JOIN {source_table} ON {fts_table}.rowid = {source_table}.id
        WHERE {source_table}.id IS NULL
        """
    ).fetchone()
    return int(row["count"] if row is not None else 0)


def rebuild_case_db_search_indexes(connection: sqlite3.Connection, case_id: str) -> dict[str, object]:
    before = case_db_search_index_health(connection, case_id)
    actions: list[dict[str, object]] = []
    actions.append(rebuild_external_content_fts(connection, fts_table="indexed_document_fts"))
    actions.append(
        rebuild_standalone_fts(
            connection,
            case_id=case_id,
            source="files",
            source_table="file_record",
            fts_table="file_record_fts",
            columns=("path", "extension", "hashes"),
            select_sql="""
                SELECT
                    id,
                    path,
                    extension,
                    trim(COALESCE(hash_md5, '') || ' ' || COALESCE(hash_sha1, '') || ' ' || COALESCE(hash_sha256, ''))
                FROM file_record
                WHERE case_id = ?
                ORDER BY id ASC
            """,
        )
    )
    actions.append(
        rebuild_standalone_fts(
            connection,
            case_id=case_id,
            source="artifacts",
            source_table="artifact",
            fts_table="artifact_fts",
            columns=("title", "summary", "metadata"),
            select_sql="""
                SELECT id, title, summary, rt_artifact_data(data_json, data_blob, data_codec) AS data_json
                FROM artifact
                WHERE case_id = ?
                ORDER BY id ASC
            """,
        )
    )
    actions.append(
        rebuild_standalone_fts(
            connection,
            case_id=case_id,
            source="timeline",
            source_table="event",
            fts_table="event_fts",
            columns=("event_type", "timestamp", "target", "description", "source"),
            select_sql="""
                SELECT id, event_type, timestamp, target, description, source
                FROM event
                WHERE case_id = ?
                ORDER BY id ASC
            """,
        )
    )
    after = case_db_search_index_health(connection, case_id)
    return {
        "profile_version": "case-db-search-index-rebuild-v1",
        "case_id": case_id,
        "status": "rebuilt" if after["status"] == "healthy" else "partial",
        "before": before,
        "after": after,
        "actions": actions,
    }


def rebuild_external_content_fts(connection: sqlite3.Connection, *, fts_table: str) -> dict[str, object]:
    try:
        connection.execute(f"INSERT INTO {fts_table}({fts_table}) VALUES('rebuild')")
        status = "rebuilt"
        error = ""
    except sqlite3.OperationalError as exc:
        status = "error"
        error = str(exc)
    return {
        "source": "documents",
        "fts_table": fts_table,
        "status": status,
        "scope": "all-cases",
        "error": error,
    }


def rebuild_standalone_fts(
    connection: sqlite3.Connection,
    *,
    case_id: str,
    source: str,
    source_table: str,
    fts_table: str,
    columns: Sequence[str],
    select_sql: str,
) -> dict[str, object]:
    try:
        row_ids = [
            int(row["id"])
            for row in connection.execute(
                f"SELECT id FROM {source_table} WHERE case_id = ? ORDER BY id ASC",
                (case_id,),
            ).fetchall()
        ]
        for row_id in row_ids:
            connection.execute(f"DELETE FROM {fts_table} WHERE rowid = ?", (row_id,))
        placeholders = ", ".join("?" for _ in columns)
        column_sql = ", ".join(columns)
        inserted = 0
        for row in connection.execute(select_sql, (case_id,)).fetchall():
            values = [
                normalize_nfc(value) if isinstance(value, str) else value
                for value in (row[column] for column in row.keys() if column != "id")
            ]
            connection.execute(
                f"INSERT INTO {fts_table}(rowid, {column_sql}) VALUES (?, {placeholders})",
                (row["id"], *values),
            )
            inserted += 1
        return {
            "source": source,
            "fts_table": fts_table,
            "status": "rebuilt",
            "deleted_rows": len(row_ids),
            "inserted_rows": inserted,
            "scope": "case",
            "error": "",
        }
    except sqlite3.OperationalError as exc:
        return {
            "source": source,
            "fts_table": fts_table,
            "status": "error",
            "deleted_rows": 0,
            "inserted_rows": 0,
            "scope": "case",
            "error": str(exc),
        }
