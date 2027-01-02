"""Case records stay with the run that wrote them when a folder is reused."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from rapidtriage.api.app.case_moves import CaseMoves
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run_summary_file import RUN_SUMMARY_NAME


def test_a_case_does_not_send_a_later_runs_folder_under_an_earlier_id(tmp_path: Path) -> None:
    store = RunJobStore()
    request = RunRequest(str(tmp_path / "입력"), "fraud", str(tmp_path))
    summary = {"output_dir": str(tmp_path), "outputs": {}}
    (tmp_path / RUN_SUMMARY_NAME).write_text(json.dumps(summary), encoding="utf-8")
    store._jobs["old"] = RunJob("old", request, status="completed", summary=summary)
    rows = {"runs": [{"run_id": "old", "evidence_citation_id": "E"}], "evidence": []}
    moves = CaseMoves(store, SimpleNamespace(intake=SimpleNamespace(case_rows=lambda _: rows)))

    def plan():
        return moves.plan("case", extracted=False, images=False)

    assert [run.run_id for run in plan().runs] == ["old"]
    store._claim_outputs("new", tmp_path)
    (tmp_path / "다른 자료.txt").write_text("new", encoding="utf-8")
    replaced = plan()
    assert not replaced.runs and not replaced.members
    assert "old" in replaced.left_out[0]["name"] and "new" in replaced.left_out[0]["reason"]

    store._jobs["new"] = RunJob("new", request, status="completed", summary=summary)
    rows["runs"].append({"run_id": "new", "evidence_citation_id": "E"})
    assert [run.run_id for run in plan().runs] == ["new"]
    store.remove("new")
    assert not plan().runs
