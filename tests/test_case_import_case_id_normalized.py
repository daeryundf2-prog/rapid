"""A run import files its rows under the normalized case ID the case itself is created with."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase


def test_a_case_id_with_a_space_imports_into_the_normalized_case(tmp_path: Path) -> None:
    output = tmp_path / "rows.json"
    output.write_text(json.dumps({"artifacts": [{"artifact_type": "t", "path": "a"}]}), encoding="utf-8")
    summary = {"command": "run", "root": str(tmp_path), "outputs": {"artifacts_rows": str(output)}}
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()

    first = database.import_run_output(summary, case_id="CASE 01", hash_files=False, only_once=True)
    second = database.import_run_output(summary, case_id="CASE 01", hash_files=False, only_once=True)

    assert first["case_id"] == "CASE-01"
    assert second == {"case_id": "CASE-01", "already_imported": True}
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        assert connection.execute("SELECT case_id FROM case_record").fetchall() == [("CASE-01",)]
        assert connection.execute("SELECT case_id FROM artifact").fetchall() == [("CASE-01",)]
