"""Numbers, hashes and history of the case DB report export against the case DB."""

from __future__ import annotations

import contextlib
import hashlib
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.core.case_db import CaseDatabase, open_case_database
from rapidtriage.core.case_db.database import report_export


def _case(tmp_path: Path, names: list[str], **evidence: str) -> CaseDatabase:
    database = open_case_database(tmp_path / "case.db")
    database.create_case(case_id="C-1")
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        for index, name in enumerate(names, start=1):
            connection.execute("INSERT INTO file_record (citation_id, case_id, path) VALUES (?, 'C-1', ?)", (f"F-{index}", name))
        if evidence:
            connection.execute(
                "INSERT INTO evidence_source (citation_id, case_id, display_name, source_type, original_path, added_at) "
                "VALUES ('E-1', 'C-1', 'd', 'folder', ?, 't')", (evidence["original_path"],),
            )
        connection.commit()
    return database


def _mark(database: CaseDatabase, row: int, undo: int | None = None, **values: object) -> dict[str, object]:
    return database.mark_reviews_batch(
        case_id="C-1", targets=[{"target_type": "file_record", "target_id": str(row), **({"undo_of_version": undo} if undo else {})}], **values
    )


def test_markdown_hash_is_the_hash_of_the_markdown(tmp_path: Path) -> None:
    database = _case(tmp_path, ["a.txt"])
    _mark(database, 1, status="relevant", include_in_report=True)

    package = database.export_reviewed_items(case_id="C-1")["report_generation_package"]

    assert package["hash_bundle"]["markdown_sha256"] == hashlib.sha256(package["markdown_document"].encode("utf-8")).hexdigest()


def test_items_left_out_by_the_limit_are_counted(tmp_path: Path) -> None:
    database = _case(tmp_path, ["a.txt", "b.txt", "c.txt"])
    for target in (1, 2, 3):
        _mark(database, target, status="relevant", include_in_report=True)

    export = database.export_reviewed_items(case_id="C-1", max_items=2)

    summary = export["summary"]
    assert (summary["exported_item_count"], summary["selected_item_count"], summary["omitted_item_count"]) == (2, 3, 1)
    assert "- Items left out by the item limit: 1" in export["report_generation_package"]["markdown_document"]


def test_all_reviewed_items_omits_cleared_and_assignment_only_marks(tmp_path: Path) -> None:
    database = _case(tmp_path, ["검토.txt", "취소.txt", "배정.txt"])
    _mark(database, 1, note="검토 메모")
    _mark(database, 2, status="relevant", note="취소한 메모", include_in_report=True)
    _mark(database, 2, undo=1)
    _mark(database, 3, assignee="검토팀")

    export = database.export_reviewed_items(case_id="C-1", include_all=True, max_items=1)

    assert [item["title"] for item in export["items"]] == ["검토.txt"]
    assert export["summary"]["selected_item_count"] == 1
    assert export["summary"]["omitted_item_count"] == 0
    assert len(database.list_review_marks("C-1")) == 3


def test_sections_of_one_export_describe_one_moment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    database = _case(tmp_path, ["a.txt"])
    _mark(database, 1, status="relevant", include_in_report=True)
    build = report_export.build_custody_workflow

    def build_then_another_examiner_writes(*args: object, **kwargs: object) -> dict[str, object]:
        workflow = build(*args, **kwargs)
        CaseDatabase(database.path).add_audit_event(case_id="C-1", action="custody.transfer")
        return workflow

    monkeypatch.setattr(report_export, "build_custody_workflow", build_then_another_examiner_writes)
    summary = database.export_reviewed_items(case_id="C-1")["summary"]

    assert summary["custody_event_count"] == summary["audit_chain_event_count"] == 1


def test_history_says_which_version_an_undo_took_back(tmp_path: Path) -> None:
    database = _case(tmp_path, ["a.txt"])
    _mark(database, 1, status="relevant", include_in_report=True, reviewer="lee")
    _mark(database, 1, status="excluded", reviewer="kim")
    _mark(database, 1, undo=2, reviewer="kim")

    first, second, third = database.export_reviewed_items(case_id="C-1")["items"][0]["review_history"]

    assert "undo" not in first and "undo" not in second
    assert third["change_kind"] == "undo"
    assert {key: third["undo"][key] for key in ("undone_version", "undone_reviewer", "restored_version", "restored_reviewer")} == {
        "undone_version": 2, "undone_reviewer": "kim", "restored_version": 1, "restored_reviewer": "lee",
    }
    assert third["row_hash"] != report_export_history_hash_without_undo(third)


def report_export_history_hash_without_undo(row: dict[str, object]) -> str:
    from rapidtriage.core.case_db.reporting.selection_history import (
        evidence_history_row_hash,
    )

    return evidence_history_row_hash({key: value for key, value in row.items() if key not in ("undo", "change_kind")})


def test_evidence_text_cannot_add_report_lines(tmp_path: Path) -> None:
    name = "x`\n## Forged section\n- Review status: `verified`"
    database = _case(tmp_path, [f"C:/{name}"])
    _mark(database, 1, status="relevant", include_in_report=True)

    markdown = database.export_reviewed_items(case_id="C-1")["report_generation_package"]["markdown_document"]

    lines = markdown.splitlines()
    assert "## Forged section" not in lines
    assert [line for line in lines if line.startswith("- Review status:")] == ["- Review status: `relevant` / verification `unverified`"]


def test_unreachable_evidence_source_is_a_contamination_warning(tmp_path: Path) -> None:
    database = _case(tmp_path, [], original_path=str(tmp_path / "unplugged-drive"))

    contamination = database.export_reviewed_items(case_id="C-1")["contamination_warnings"]

    assert "source-path-stat-failed" in [warning["type"] for warning in contamination["warnings"]]
