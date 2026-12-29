"""Review marks: refused tag names, canonical row ids and cleared marks in the case-DB export."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.base import CaseDatabaseError


def _case_with_file(tmp_path: Path) -> tuple[CaseDatabase, str, str]:
    files = tmp_path / "files.json"
    files.write_text(
        json.dumps({"candidates": [{"path": str(tmp_path / "evidence" / "a.bin"), "size": 3}]}),
        encoding="utf-8",
    )
    summary = {"command": "run", "root": str(tmp_path / "evidence"), "outputs": {"files": str(files)}}
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()
    database.import_run_output(summary, case_id="C-1", hash_files=False)
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        case_id, file_id = connection.execute("SELECT case_id, id FROM file_record").fetchone()
    return database, str(case_id), str(file_id)


def _mark_rows(database: CaseDatabase) -> list[tuple[str, str]]:
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        return connection.execute("SELECT target_id, tags_json FROM review_mark").fetchall()


@pytest.mark.parametrize("bad_tag", ["A" * 61, "증거\u200b"])
def test_a_tag_create_case_tag_refuses_is_refused_not_dropped(tmp_path: Path, bad_tag: str) -> None:
    database, case_id, file_id = _case_with_file(tmp_path)

    with pytest.raises(CaseDatabaseError):
        database.mark_review(case_id=case_id, target_type="file_record", target_id=file_id, tags=[bad_tag])
    with pytest.raises(CaseDatabaseError):
        database.mark_review(case_id=case_id, target_type="file_record", target_id=file_id, add_tags=[bad_tag])

    assert _mark_rows(database) == []


def test_a_zero_padded_row_id_is_refused_instead_of_a_second_mark(tmp_path: Path) -> None:
    database, case_id, file_id = _case_with_file(tmp_path)
    database.mark_review(case_id=case_id, target_type="file_record", target_id=file_id, status="relevant")

    with pytest.raises(CaseDatabaseError):
        database.mark_review(
            case_id=case_id, target_type="file_record", target_id=file_id.zfill(3), status="not-relevant"
        )

    assert [row[0] for row in _mark_rows(database)] == [file_id]


def test_include_all_export_leaves_out_a_cleared_mark(tmp_path: Path) -> None:
    database, case_id, file_id = _case_with_file(tmp_path)
    database.mark_review(
        case_id=case_id, target_type="file_record", target_id=file_id, status="relevant", include_in_report=True
    )
    database.mark_review(
        case_id=case_id,
        target_type="file_record",
        target_id=file_id,
        status="unreviewed",
        include_in_report=False,
        tags=[],
        note="",
    )

    export = database.export_reviewed_items(case_id=case_id, include_all=True)

    assert export["items"] == []
    assert export["summary"]["selected_item_count"] == 0
