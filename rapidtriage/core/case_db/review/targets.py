"""Review targets: whether a target row exists and what a match on it shows."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from ...evidence_text import flagged, stored_path
from ..constants import ANALYSIS_ID_RE, ANALYSIS_ROW_TARGET, REVIEW_TARGET_TABLES
from ..helpers import (
    artifact_match_source,
    artifact_search_metadata,
    artifact_source_path,
    compact_text,
    optional_int,
    optional_str,
    parse_json_object,
)
from ..schema import (
    EVENT_TARGET_KEY_SQL,
    artifact_data_select_sql,
    artifact_row_data_json,
)


def load_review_target_match(
    connection: sqlite3.Connection,
    case_id: str,
    *,
    target_type: str,
    target_id: str,
) -> dict[str, object] | None:
    load = _TARGET_MATCHES.get(target_type)
    try:
        numeric_id = int(target_id)
    except ValueError:
        return None
    return load(connection, case_id, numeric_id) if load is not None else None


def _indexed_document_match(connection: sqlite3.Connection, case_id: str, row_id: int) -> dict[str, object] | None:
    locator = "indexed_document.candidate_locator" if any(
        column[1] == "candidate_locator" for column in connection.execute("PRAGMA table_info(indexed_document)")
    ) else "NULL"
    row = connection.execute(
        f"""
        SELECT
            {locator} AS candidate_locator,
            indexed_document.citation_id,
            indexed_document.id,
            indexed_document.source_type,
            indexed_document.field_name,
            indexed_document.title,
            indexed_document.body,
            file_record.path AS file_path,
            file_record.normalized_path AS file_path_key,
            file_record.hash_md5 AS file_hash_md5,
            file_record.hash_sha1 AS file_hash_sha1,
            file_record.hash_sha256 AS file_hash_sha256,
            artifact.parser_name AS artifact_parser,
            artifact.parser_version AS artifact_parser_version,
            artifact.confidence AS artifact_confidence,
            evidence_source.original_path AS evidence_path,
            evidence_source.hash_md5 AS evidence_hash_md5,
            evidence_source.hash_sha1 AS evidence_hash_sha1,
            evidence_source.hash_sha256 AS evidence_hash_sha256
        FROM indexed_document
        LEFT JOIN file_record ON indexed_document.file_record_id = file_record.id
        LEFT JOIN artifact ON indexed_document.artifact_id = artifact.id
        LEFT JOIN evidence_source ON indexed_document.evidence_source_id = evidence_source.id
        WHERE indexed_document.case_id = ? AND indexed_document.id = ?
        """,
        (case_id, row_id),
    ).fetchone()
    if row is None:
        return None
    body = str(row["body"] or "")
    file_path = stored_path(str(row["file_path"] or ""), str(row["file_path_key"] or ""))
    if not file_path and row["candidate_locator"]:
        try:
            candidate = json.loads(row["candidate_locator"])
        except (ValueError, TypeError):
            candidate = None
        if isinstance(candidate, list) and len(candidate) == 2 and isinstance(candidate[1], str):
            file_path = candidate[1]
    source_path = file_path or str(row["evidence_path"] or row["title"] or "")
    file_hashes = {
        name: row[f"file_hash_{name}"] for name in ("md5", "sha1", "sha256") if row[f"file_hash_{name}"]
    }
    evidence_hashes = {
        name: row[f"evidence_hash_{name}"] for name in ("md5", "sha1", "sha256") if row[f"evidence_hash_{name}"]
    }
    match: dict[str, object] = {
        "source": "documents",
        "citation_id": str(row["citation_id"]),
        "target_type": "indexed_document",
        "target_id": str(row["id"]),
        "title": str(row["title"] or "indexed document"),
        "kind": str(row["field_name"] or row["source_type"] or ""),
        "path": source_path,
        "preview": compact_text(body, 240),
        "metadata": {
            "source_path": source_path,
            "source_type": str(row["source_type"] or ""),
            "field_name": str(row["field_name"] or ""),
            "parser": str(row["artifact_parser"] or row["source_type"] or ""),
            "parser_version": str(row["artifact_parser_version"] or "1"),
            "parser_confidence": row["artifact_confidence"] if row["artifact_confidence"] is not None else 0.65,
            "source_index": optional_int(row["id"]),
            "source_hashes": file_hashes if file_path else evidence_hashes,
            "evidence_path": str(row["evidence_path"] or ""),
            "evidence_hashes": evidence_hashes,
            "evidence_strength": "indexed-document-match",
            "reportability": "reviewed-report-candidate",
        },
    }
    return flagged(match, source_path)


def _file_record_match(connection: sqlite3.Connection, case_id: str, row_id: int) -> dict[str, object] | None:
    row = connection.execute(
        """
        SELECT citation_id, id, path, normalized_path, extension, size_bytes, modified_at, hash_md5, hash_sha1, hash_sha256
        FROM file_record
        WHERE case_id = ? AND id = ?
        """,
        (case_id, row_id),
    ).fetchone()
    if row is None:
        return None
    path = stored_path(str(row["path"] or ""), str(row["normalized_path"]))
    match: dict[str, object] = {
        "source": "files",
        "citation_id": str(row["citation_id"]),
        "target_type": "file_record",
        "target_id": str(row["id"]),
        "title": Path(path).name,
        "kind": str(row["extension"] or ""),
        "path": path,
        "preview": str(row["path"] or ""),
        "metadata": {
            "size_bytes": optional_int(row["size_bytes"]),
            "modified_at": optional_str(row["modified_at"]),
            "source_hashes": {
                key: str(row[column])
                for key, column in (("md5", "hash_md5"), ("sha1", "hash_sha1"), ("sha256", "hash_sha256"))
                if row[column]
            },
        },
    }
    return flagged(match, path)


def _artifact_match(connection: sqlite3.Connection, case_id: str, row_id: int) -> dict[str, object] | None:
    row = connection.execute(
        f"""
        SELECT citation_id, id, artifact_type, title, summary, {artifact_data_select_sql(connection)}
        FROM artifact
        WHERE case_id = ? AND id = ?
        """,
        (case_id, row_id),
    ).fetchone()
    if row is None:
        return None
    artifact_row = parse_json_object(artifact_row_data_json(row))
    metadata = artifact_search_metadata(artifact_row)
    return {
        "source": artifact_match_source(str(row["artifact_type"])),
        "citation_id": str(row["citation_id"]),
        "target_type": "artifact",
        "target_id": str(row["id"]),
        "title": str(row["title"] or row["artifact_type"]),
        "kind": str(row["artifact_type"]),
        "path": artifact_source_path(artifact_row),
        "preview": str(row["summary"] or row["artifact_type"]),
        "metadata": metadata,
    }


def _event_match(connection: sqlite3.Connection, case_id: str, row_id: int) -> dict[str, object] | None:
    row = connection.execute(
        f"""
        SELECT citation_id, id, event_type, timestamp, target, description, source, {EVENT_TARGET_KEY_SQL}
        FROM event
        WHERE case_id = ? AND id = ?
        """,
        (case_id, row_id),
    ).fetchone()
    if row is None:
        return None
    path = stored_path(str(row["target"] or ""), str(row["target_key"] or ""))
    match: dict[str, object] = {
        "source": "timeline",
        "citation_id": str(row["citation_id"]),
        "target_type": "event",
        "target_id": str(row["id"]),
        "title": str(row["description"] or row["event_type"]),
        "kind": str(row["event_type"]),
        "timestamp": str(row["timestamp"]),
        "path": path,
        "preview": str(row["description"] or row["target"] or row["event_type"]),
        "metadata": {
            "timestamp": str(row["timestamp"] or ""),
            "timeline_source": str(row["source"] or ""),
        },
    }
    return flagged(match, path)


_TARGET_MATCHES = {
    "indexed_document": _indexed_document_match,
    "file_record": _file_record_match,
    "artifact": _artifact_match,
    "event": _event_match,
}


def review_target_exists(connection: sqlite3.Connection, case_id: str, target_type: str, target_id: str) -> bool:
    """Whether the case holds the review target: its own row, never a same-id row of another case.

    ``target_type`` must be one of ``REVIEW_TARGET_TYPES``. An ``analysis_row`` is not imported
    into the case DB, so only its ``<analysis_id>/<record_index>`` form can be checked here. A row
    target's id must be the row id's own decimal text (``"7"``, never ``"007"`` or ``" 7"``).
    """
    if target_type == ANALYSIS_ROW_TARGET:
        analysis_id, _, index = target_id.partition("/")
        return index.isdigit() and ANALYSIS_ID_RE.fullmatch(analysis_id) is not None
    # WHY: SQLite compares the INTEGER id column with numeric affinity, so "007" finds row 7 while the mark is
    # stored under the text "007": a second, invisible mark on the same evidence row (row identity).
    if not (target_id.isascii() and target_id.isdigit()) or str(int(target_id)) != target_id:
        return False
    return (
        connection.execute(
            f"SELECT 1 FROM {REVIEW_TARGET_TABLES[target_type]} WHERE id = ? AND case_id = ? LIMIT 1",
            (target_id, case_id),
        ).fetchone()
        is not None
    )
