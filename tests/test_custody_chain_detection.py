"""Custody and audit exports: every stored field and every event is covered by the exported hashes."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest

from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.case_db.audit_trail import build_audit_integrity_chain
from rapidtriage.core.case_db.custody import build_custody_workflow

EVIDENCE = {
    "display_name": "disk.e01", "source_type": "e01", "original_path": "E:/disk.e01", "staged_path": "D:/work",
    "size_bytes": 1000, "hash_sha256": "ab" * 32, "status": "imported", "added_at": "2026-01-01T00:00:00+00:00",
}


@pytest.fixture
def connection(tmp_path: Path):
    path = tmp_path / "case.db"
    open_case_database(path).create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(path)) as opened:
        opened.row_factory = sqlite3.Row
        opened.execute(
            f"INSERT INTO evidence_source (citation_id, case_id, {', '.join(EVIDENCE)}) "
            f"VALUES ('E-1', 'C-1', {', '.join('?' * len(EVIDENCE))})",
            tuple(EVIDENCE.values()),
        )
        # WHY: a person who alters the evidence record can drop the append-only triggers first.
        for table in ("audit_event", "review_mark_history"):
            for change in ("update", "delete"):
                opened.execute(f"DROP TRIGGER {table}_no_{change}")
        yield opened


def _event(connection: sqlite3.Connection, citation: str, action: str, **values: object) -> None:
    row = {"timestamp": "2026-01-01T00:00:00+00:00", "actor": "kim", "params_json": "{}", **values}
    connection.execute(
        f"INSERT INTO audit_event (citation_id, case_id, action, {', '.join(row)}) VALUES (?, 'C-1', ?, {', '.join('?' * len(row))})",
        (citation, action, *row.values()),
    )


@pytest.mark.parametrize("field", sorted(EVIDENCE))
def test_every_evidence_field_the_custody_export_shows_is_hashed(connection: sqlite3.Connection, field: str) -> None:
    before = build_custody_workflow(connection, "C-1")

    connection.execute(f"UPDATE evidence_source SET {field} = ?", (2 if field == "size_bytes" else "changed",))
    after = build_custody_workflow(connection, "C-1")

    assert after["evidence_sources"] != before["evidence_sources"]
    assert after["custody_manifest_hash"] != before["custody_manifest_hash"]
    assert after["custody_chain_manifest"]["hash_chain_head"] != before["custody_chain_manifest"]["hash_chain_head"]


def test_custody_stage_is_not_read_from_a_path(connection: sqlite3.Connection) -> None:
    _event(connection, "A-1", "run.imported", target_type="run-summary", target_id="C:/Users/mark/custody/report-export/summary.json")

    manifest = build_custody_workflow(connection, "C-1")["custody_chain_manifest"]

    assert manifest["event_stage_counts"] == {"acquisition": 1, "transfer": 0, "review": 0, "export": 0, "report": 0}
    assert manifest["missing_stage_names"] == ["transfer", "review", "export", "report"]


CHANGES: dict[str, Callable[[sqlite3.Connection], object]] = {
    "changed": lambda db: db.execute("UPDATE audit_event SET actor = 'lee' WHERE citation_id = 'A-1'"),
    "last changed": lambda db: db.execute("UPDATE audit_event SET params_json = '{\"status\": \"x\"}' WHERE citation_id = 'A-3'"),
    "last parameters damaged": lambda db: db.execute("UPDATE audit_event SET params_json = '{\"sta' WHERE citation_id = 'A-3'"),
    "removed": lambda db: db.execute("DELETE FROM audit_event WHERE citation_id = 'A-2'"),
    "last removed": lambda db: db.execute("DELETE FROM audit_event WHERE citation_id = 'A-3'"),
    "reordered": lambda db: db.execute("UPDATE audit_event SET id = CASE id WHEN 1 THEN 102 WHEN 2 THEN 101 ELSE id + 100 END"),
    "inserted": lambda db: _event(db, "A-4", "review.marked", timestamp="2025-01-01T00:00:00+00:00"),
}


@pytest.mark.parametrize("change", CHANGES)
def test_audit_chain_head_changes_with_any_single_event(connection: sqlite3.Connection, change: str) -> None:
    for citation in ("A-1", "A-2", "A-3"):
        _event(connection, citation, "review.marked")
    before = build_audit_integrity_chain(connection, "C-1")["summary"]["head_hash"]

    CHANGES[change](connection)
    after = build_audit_integrity_chain(connection, "C-1")

    assert after["summary"]["head_hash"] != before
    if change == "last parameters damaged":
        assert after["events"][-1]["params_unreadable"] == '{"sta'
    assert json.dumps(after)
