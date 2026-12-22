"""Hash records of a CASE/UCO export point at the object they describe."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

from rapidtriage.core import case_export
from rapidtriage.core.case_db import CaseDatabase, open_case_database


def _case(tmp_path: Path) -> CaseDatabase:
    """Rows as ``import_run_output`` writes them: ``hash_record.target_id`` is the file's row id."""
    database = open_case_database(tmp_path / "case.db")
    database.create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        for row_id, name in ((7, "a.txt"), (8, "b.txt")):
            connection.execute(
                "INSERT INTO file_record (id, citation_id, case_id, path) VALUES (?, ?, 'C-1', ?)", (row_id, f"C-1-FILE-{row_id}", name)
            )
        connection.execute(
            "INSERT INTO hash_record (citation_id, case_id, target_type, target_id, hash_scope, algorithm, value, calculated_at) "
            "VALUES ('C-1-HASH-1', 'C-1', 'file_record', '8', 'file-content', 'sha256', 'ab', 't')"
        )
        connection.commit()
    return database


def _document(database: CaseDatabase) -> dict[str, object]:
    with database.connect() as connection:
        return case_export.build_case_uco_document(connection, "C-1")


def test_imported_hash_is_linked_to_its_file(tmp_path: Path) -> None:
    graph = _document(_case(tmp_path))["@graph"]

    links = [node for node in graph if node.get("uco-core:kindOfRelationship") == "hash-of"]
    assert [(link["uco-core:source"]["@id"], link["uco-core:target"]["@id"]) for link in links] == [
        ("kb:hash-C-1-HASH-1", "kb:file-C-1-FILE-8")
    ]
    facet = next(node for node in graph if node["@id"] == "kb:hash-C-1-HASH-1")["uco-core:hasFacet"][0]
    assert facet["rapidtriage:targetCitationId"] == "C-1-FILE-8"


def test_counts_and_rows_describe_one_moment(tmp_path: Path, monkeypatch) -> None:
    database = _case(tmp_path)
    count = case_export.count_rows

    def another_writer_then_count(connection: sqlite3.Connection, table: str, case_id: str) -> int:
        if table == "event":
            with contextlib.closing(sqlite3.connect(database.path)) as other:
                other.execute("INSERT INTO event (citation_id, case_id, event_type, timestamp) VALUES ('EV', 'C-1', 'x', 't')")
                other.commit()
        return count(connection, table, case_id)

    monkeypatch.setattr(case_export, "count_rows", another_writer_then_count)
    summary = case_export.export_case_uco_jsonld(database, case_id="C-1", output=tmp_path / "o.jsonld")["summary"]

    assert summary["row_counts"]["event"] == summary["node_counts"]["event"] == 0
    assert summary["truncated"] is False
