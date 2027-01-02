"""Case records stay with the run that wrote them when a folder is reused."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from rapidtriage.api.app.case_moves import CaseMoves
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run_summary_file import RUN_SUMMARY_NAME


def test_case_keeps_one_result_after_removing_a_completed_resume(tmp_path: Path) -> None:
    from unittest.mock import patch

    from rapidtriage.core.run.stages import _run_timeline_stage
    from tests.test_rapidtriage_case_intake import client_for

    root, out = tmp_path / "자료", tmp_path / "결과"
    root.mkdir()
    (root / "invoice.txt").write_text("invoice", encoding="utf-8")
    state = tmp_path / "runs.json"
    client, store = client_for(tmp_path, RunJobStore(state_path=state))
    try:
        case = client.post("/api/cases", json={"case_number": "A"}).json()["case"]["case_id"]
        item = client.post(f"/api/cases/{case}/evidence", json={
            "evidence_number": "1", "source_type": "folder", "path": str(root),
        }).json()["evidence"]
        body = {"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(out), "wait": True}

        def stop_after_files(input_root, options, state, *args, **kwargs):
            store.cancel(state.progress.run_id)
            return _run_timeline_stage(input_root, options, state, *args, **kwargs)

        with patch("rapidtriage.core.run.stages._run_timeline_stage", stop_after_files):
            first = client.post(f"/api/cases/{case}/runs", json=body).json()["run"]["run_id"]
        assert store.get(first).status == "cancelled"
        url = f"/api/runs/{first}"
        second = client.post(f"{url}/retry", json={"resume": True}).json()["run_id"]
        store.completion_future(second).result(timeout=60)
        assert store.get(second).status == "completed"
        assert client.get(f"{url}/docs").status_code == 409
        assert client.delete(f"/api/runs/{second}").status_code == 204
        docs = client.get(f"{url}/docs")
        assert docs.status_code == 200 and "invoice.txt" in docs.text
        assert client.get(f"/api/cases/{case}/file").json()["runs"] == 1
        assert RunJobStore(state_path=state).get(first).superseded_by is None
        again = client.post(f"{url}/retry", json={"resume": True})
        assert again.status_code == 202, again.text
        store.completion_future(again.json()["run_id"]).result(timeout=60)
    finally:
        store._executor.shutdown()
        client.close()


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("newest_first", [False, True])
def test_case_keeps_its_result_after_removing_two_resumes_in_a_row(tmp_path: Path, newest_first: bool, restart: bool) -> None:
    from unittest.mock import patch

    from rapidtriage.core.run.stages import _run_timeline_stage
    from tests.test_rapidtriage_case_intake import client_for

    root, out, state = tmp_path / "자료", tmp_path / "결과", tmp_path / "runs.json"
    root.mkdir()
    (root / "invoice.txt").write_text("invoice", encoding="utf-8")
    client, store = client_for(tmp_path, RunJobStore(state_path=state))
    try:
        case = client.post("/api/cases", json={"case_number": "A"}).json()["case"]["case_id"]
        item = client.post(f"/api/cases/{case}/evidence", json={
            "evidence_number": "1", "source_type": "folder", "path": str(root),
        }).json()["evidence"]
        body = {"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(out), "wait": True}

        def stop_after_files(input_root, options, state, *args, **kwargs):
            store.cancel(state.progress.run_id)
            return _run_timeline_stage(input_root, options, state, *args, **kwargs)

        with patch("rapidtriage.core.run.stages._run_timeline_stage", stop_after_files):
            first = client.post(f"/api/cases/{case}/runs", json=body).json()["run"]["run_id"]
            second = client.post(f"/api/runs/{first}/retry", json={"resume": True}).json()["run_id"]
            store.completion_future(second).result(timeout=60)
        third = client.post(f"/api/runs/{second}/retry", json={"resume": True}).json()["run_id"]
        store.completion_future(third).result(timeout=60)
        assert [store.get(run).status for run in (first, second, third)] == ["cancelled", "cancelled", "completed"]
        url = f"/api/runs/{first}"
        for run in (third, second) if newest_first else (second, third):
            assert client.get(f"{url}/docs").status_code == 409
            assert client.delete(f"/api/runs/{run}").status_code == 204
            if restart:
                client.close()
                store._executor.shutdown()
                client, store = client_for(tmp_path, RunJobStore(state_path=state))
        docs = client.get(f"{url}/docs")
        assert docs.status_code == 200 and "invoice.txt" in docs.text
        assert store.get(first).superseded_by is None
        assert client.get(f"/api/cases/{case}/file").json()["runs"] == 1
        again = client.post(f"{url}/retry", json={"resume": True})
        assert again.status_code == 202, again.text
        store.completion_future(again.json()["run_id"]).result(timeout=60)
    finally:
        store._executor.shutdown()
        client.close()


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
    store._jobs["new"] = RunJob("new", request, status="completed", summary=summary)
    store._claim_outputs("new", tmp_path)
    (tmp_path / "다른 자료.txt").write_text("new", encoding="utf-8")
    replaced = plan()
    assert not replaced.runs and not replaced.members
    assert "old" in replaced.left_out[0]["name"] and "new" in replaced.left_out[0]["reason"]

    rows["runs"].append({"run_id": "new", "evidence_citation_id": "E"})
    assert [run.run_id for run in plan().runs] == ["new"]
    store.remove("new")
    removed = plan()
    assert not removed.runs and any("결과 폴더를 불러오거나" in row["reason"] for row in removed.left_out)


@pytest.mark.parametrize("resume", [False, True])
def test_a_queued_case_run_does_not_relabel_the_previous_report(tmp_path: Path, resume: bool) -> None:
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
    client, store = client_for(tmp_path, RunJobStore(max_workers=1, state_path=tmp_path / "runs.json"))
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
        if resume:
            first = queued["run"]["run_id"]
            assert RunJobStore(state_path=tmp_path / "runs.json").get(first).preparation_pending
            retry = client.post(f"/api/runs/{first}/retry", json={"resume": True}).json()["run_id"]
            assert original.read_bytes() == before
            release.set()
            store.completion_future(retry).result(timeout=60)
            assert recorded_case(out).details["case_number"] == "B"
            assert recorded_case(out).evidence["citation_id"] == evidence["citation_id"]
            assert not store.get(retry).preparation_pending
            return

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


def test_locked_snapshot_keeps_the_previous_run_readable(tmp_path: Path) -> None:
    from unittest.mock import patch

    state = tmp_path / "runs.json"
    out = tmp_path / "결과"
    out.mkdir()
    store = RunJobStore(state_path=state)
    request = RunRequest(str(tmp_path / "입력"), "fraud", str(out))
    store._jobs["old"] = RunJob("old", request, status="completed")

    def claim(request, *, on_output_claimed, **kwargs):
        on_output_claimed(out)

    def locked(folder):
        raise PermissionError("locked")

    with patch("rapidtriage.core.jobs.store.execute_run_request", claim):
        job = store.submit(request, prepare_output=locked)
        with pytest.raises(PermissionError, match="locked"):
            store.completion_future(job.run_id).result(timeout=10)
    assert store.get_for_outputs("old").status == "completed"
    assert RunJobStore(state_path=state).get_for_outputs("old").status == "completed"
