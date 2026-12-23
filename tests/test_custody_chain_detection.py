"""Custody and audit exports: every stored field and every event is covered by the exported hashes."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest

from rapidtriage.core.backup import build_case_backup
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


def _rewrite(connection: sqlite3.Connection, change: str) -> None:
    connection.execute("DROP TRIGGER IF EXISTS audit_event_no_update")
    connection.execute("DROP TRIGGER IF EXISTS audit_event_no_delete")
    connection.execute(change)
    connection.commit()


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE audit_event SET actor = 'lee' WHERE citation_id = 'A-1'",
        "DELETE FROM audit_event WHERE citation_id = 'A-1'",
    ],
)
@pytest.mark.parametrize("recorded_by", ["export", "backup"])
def test_an_event_changed_after_an_export_or_backup_is_shown_by_the_next_export(
    tmp_path: Path, change: str, recorded_by: str
) -> None:
    path = tmp_path / "case.db"
    database = open_case_database(path)
    database.create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(path)) as opened:
        for citation in ("A-1", "A-2"):
            _event(opened, citation, "note")
        opened.commit()
    if recorded_by == "export":
        head = database.export_reviewed_items(case_id="C-1")["audit_integrity"]["summary"]["head_hash"]
    else:
        manifest = build_case_backup(database_path=path, output_dir=tmp_path / "b")
        head = next(item["head_hash"] for item in manifest["audit_heads"] if item["case_id"] == "C-1")
    with contextlib.closing(sqlite3.connect(path)) as opened:
        _event(opened, "A-3", "later", timestamp="2025-01-01T00:00:00+00:00")
        opened.commit()

    unchanged = database.export_reviewed_items(case_id="C-1")["audit_integrity"]
    assert [item["recorded_head_hash"] for item in unchanged["recorded_heads"]][0] == head
    assert unchanged["summary"]["recorded_head_mismatch_count"] == 0

    with contextlib.closing(sqlite3.connect(path)) as opened:
        _rewrite(opened, change)
    changed = database.export_reviewed_items(case_id="C-1")["audit_integrity"]
    assert changed["summary"]["recorded_head_mismatch_count"] == changed["summary"]["recorded_head_count"] == 2
    assert "audit-recorded-head-mismatch" in changed["blockers"]


def test_exporting_again_does_not_change_the_exported_chain(tmp_path: Path) -> None:
    database = open_case_database(tmp_path / "case.db")
    database.create_case(case_id="C-1")
    database.add_audit_event(case_id="C-1", action="note", target_type="case", target_id="C-1")
    first, second, third = (database.export_reviewed_items(case_id="C-1") for _ in range(3))

    for section, key in (("audit_integrity", "audit_hash_chain_manifest"), ("custody_workflow", "custody_manifest_hash")):
        assert first[section][key] == second[section][key] == third[section][key]
    assert [export["audit_integrity"]["summary"]["recorded_head_count"] for export in (first, second, third)] == [0, 1, 1]
