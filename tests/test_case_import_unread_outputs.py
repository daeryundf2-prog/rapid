"""A run import names the output it could not read and still takes in the others."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.core.case_db import CaseDatabase


def _summary(root: Path) -> dict[str, object]:
    event = {"timestamp": "2026-01-01T00:00:00Z", "event_type": "m", "source": "fs", "path": "a"}
    records = [json.dumps({"artifact_type": "t", "path": name}) for name in ("a", "b", "c")]
    contents = {
        "timeline.json": json.dumps({"events": [event, event]})[:-30],
        "bad.json": json.dumps({"artifacts": [], "records_file": "bad.jsonl"}),
        "bad.jsonl": "\n".join([records[0], records[1][:-4], records[2]]),
        "good.json": json.dumps({"artifacts": [{"artifact_type": "t", "path": "g"}]}),
    }
    for name, text in contents.items():
        (root / name).write_text(text, encoding="utf-8")
    outputs = {"timeline": "timeline.json", "artifacts_bad": "bad.json", "artifacts_good": "good.json", "artifacts_gone": "gone.json"}
    return {"command": "run", "root": str(root), "outputs": {name: str(root / file) for name, file in outputs.items()}}


@pytest.mark.parametrize("bulk_load", [False, True])
def test_damaged_and_missing_outputs_are_named_in_the_result_and_the_audit(tmp_path: Path, bulk_load: bool) -> None:
    database = CaseDatabase(tmp_path / "case.db", bulk_load=bulk_load)
    database.initialize()

    result = database.import_run_output(_summary(tmp_path), case_id="C-1", hash_files=False)

    assert result["unread_outputs"] == ["artifacts_bad", "artifacts_gone", "timeline"]
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        params, outcome = connection.execute("SELECT params_json, result FROM audit_event WHERE action = 'run.imported'").fetchone()
        artifacts = connection.execute("SELECT COUNT(*) FROM artifact").fetchone()[0]
    assert (json.loads(params)["unread_outputs"], outcome) == (result["unread_outputs"], "partial")
    assert artifacts == result["summary"]["artifact_count"] == 2


def test_a_whole_import_names_nothing(tmp_path: Path) -> None:
    summary = _summary(tmp_path)
    summary["outputs"] = {"artifacts_good": summary["outputs"]["artifacts_good"]}
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()

    assert "unread_outputs" not in database.import_run_output(summary, case_id="C-1", hash_files=False)
