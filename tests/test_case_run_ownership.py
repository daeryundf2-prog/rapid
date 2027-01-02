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


def test_a_queued_case_run_does_not_relabel_the_previous_report(tmp_path: Path) -> None:
    from threading import Event
    from unittest.mock import patch

    from rapidtriage.api.app.runops.submission import recorded_case
    from tests.test_rapidtriage_case_intake import client_for, fake_execute

    root, out = tmp_path / "자료", tmp_path / "결과"
    root.mkdir()
    (root / "메모.txt").write_text("invoice", encoding="utf-8")
    out.mkdir()
    original = out / "processing-snapshot.json"
    original.write_text('{"case":{"case_number":"A"},"evidence":{}}', encoding="utf-8")
    before = original.read_bytes()
    client, store = client_for(tmp_path, RunJobStore(max_workers=1))
    release = Event()
    blocked = store._executor.submit(release.wait, 30)
    try:
        case = client.post("/api/cases", json={"case_number": "B"}).json()["case"]["case_id"]
        evidence = client.post(f"/api/cases/{case}/evidence", json={
            "evidence_number": "1", "source_type": "folder", "path": str(root),
        }).json()["evidence"]
        body = {"evidence_citation_id": evidence["citation_id"], "mode": "fraud", "output_dir": str(out), "overwrite": True}
        url = f"/api/cases/{case}/runs"
        queued = client.post(url, json=body).json()
        assert store.cancel(queued["run"]["run_id"]).status == "cancelled"
        assert original.read_bytes() == before
        assert recorded_case(out).details["case_number"] == "A"
        assert recorded_case(Path(queued["snapshot_file"]).parent).details["case_number"] == "B"
        release.set()
        assert blocked.result(timeout=5)

        def write(request, *, on_output_claimed, **kwargs):
            on_output_claimed(out)
            return fake_execute(request, **kwargs)

        with patch("rapidtriage.core.jobs.store.execute_run_request", write):
            assert client.post(url, json={**body, "wait": True}).json()["run"]["status"] == "completed"
        assert recorded_case(out).details["case_number"] == "B"
    finally:
        release.set()
        store._executor.shutdown()
        client.close()
