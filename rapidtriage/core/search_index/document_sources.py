"""Bind a search document locator to the exact candidate the full index read."""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from contextlib import closing
from itertools import islice
from pathlib import Path
from typing import TypeVar

from ..case_db.helpers import stable_payload_sha256
from ..json_stream import iter_array_items
from .schema import open_read_only

T = TypeVar("T")


def remember_document_source(
    connection: sqlite3.Connection, position: int, row: Mapping[str, T], revision: str
) -> None:
    connection.execute(
        "INSERT INTO search_document_source VALUES (?, ?, ?)",
        (position, stable_payload_sha256(row), revision),
    )

def expected_document_source(
    index: Path, build_id: str, position: int
) -> tuple[str, str] | None:
    """Look up an ordinal within this output directory's exact index build."""
    with closing(open_read_only(index)) as connection:
        if not connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'search_document_source'"
        ).fetchone():
            return None
        matched = connection.execute(
            """
            SELECT source.row_sha256, source.file_revision FROM search_document_source AS source
            JOIN search_meta AS build ON build.key = 'build_id' AND build.value = ?
            WHERE source.position = ?
            """,
            (build_id, position),
        ).fetchone()
        if matched is not None:
            return str(matched[0]), str(matched[1])
        return None


def verified_candidate_path(docs_path: Path, position: int, expected_digest: str) -> str | None:
    with closing(iter_array_items(docs_path, "candidates")) as candidates:
        row = next(islice(candidates, position, position + 1), None)
    if not isinstance(row, dict) or stable_payload_sha256(row) != expected_digest:
        return None
    path = row.get("path")
    return path if isinstance(path, str) and path else None
