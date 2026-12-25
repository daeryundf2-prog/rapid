"""A run import files its rows under the same normalized case ID the case itself is created with."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase


def _summary(root: Path) -> dict[str, object]:
    output = root / "good.json"
    output.write_text(json.dumps({"artifacts": [{"artifact_type": "t", "path": "g"}]}), encoding="utf-8")
    return {"command": "run", "root": str(root), "outputs": {"artifacts_good": str(output)}}


def test_a_case_id_with_a_space_imports_into_the_normalized_case_every_time(tmp_path: Path) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()

    first = database.import_run_output(_summary(tmp_path), case_id="CASE 01", hash_files=False)
    second = database.import_run_output(_summary(tmp_path), case_id="CASE 01", hash_files=False)

    assert first["case_id"] == second["case_id"] == "CASE-01"
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        cases = connection.execute("SELECT case_id FROM case_record").fetchall()
        artifact_cases = connection.execute("SELECT DISTINCT case_id FROM artifact").fetchall()
    assert cases == artifact_cases == [("CASE-01",)]
