"""What a file record, artifact or event row shows as a search match or as a review target."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from ..evidence_text import flagged, stored_path
from .helpers import (
    artifact_match_source,
    artifact_search_metadata,
    artifact_source_path,
    optional_int,
    optional_str,
    parse_json_object,
)


def file_match(row: sqlite3.Row, hits: list[str], preview: str, *, from_fts: bool = False) -> dict[str, object]:
    path = stored_path(str(row["path"]), str(row["normalized_path"]))
    match: dict[str, object] = {
        "source": "files",
        "citation_id": str(row["citation_id"]),
        "target_type": "file_record",
        "target_id": str(row["id"]),
        "title": Path(path).name,
        "kind": str(row["extension"] or ""),
        "path": path,
        "matched_keywords": hits,
        "preview": preview,
        "metadata": {
            "size_bytes": optional_int(row["size_bytes"]),
            "modified_at": optional_str(row["modified_at"]),
            **({"search_backend": "sqlite-fts5"} if from_fts else {}),
            "source_hashes": {
                key: str(row[column])
                for key, column in (("md5", "hash_md5"), ("sha1", "hash_sha1"), ("sha256", "hash_sha256"))
                if row[column]
            },
        },
    }
    return flagged(match, path)


def artifact_match(row: sqlite3.Row, data_json: str, hits: list[str], preview: str) -> dict[str, object]:
    artifact_row = parse_json_object(data_json)
    return {
        "source": artifact_match_source(str(row["artifact_type"])),
        "citation_id": str(row["citation_id"]),
        "target_type": "artifact",
        "target_id": str(row["id"]),
        "title": str(row["title"] or row["artifact_type"]),
        "kind": str(row["artifact_type"]),
        "path": artifact_source_path(artifact_row),
        "matched_keywords": hits,
        "preview": preview,
        "metadata": artifact_search_metadata(artifact_row),
    }


def event_match(
    row: sqlite3.Row, hits: list[str], preview: str, metadata: dict[str, object] | None = None
) -> dict[str, object]:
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
        "matched_keywords": hits,
        "preview": preview,
        **({"metadata": metadata} if metadata is not None else {}),
    }
    return flagged(match, path)
