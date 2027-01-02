from unittest.mock import patch

import pytest

from rapidtriage.core.jobs.store import RunJobStore, RunRequest
from tests import crash_log_sandbox  # noqa: F401


@pytest.mark.parametrize("failure", ["append_jsonl", "write_text_atomic"])
def test_failed_removal_keeps_the_job_and_completion_future(tmp_path, failure):
    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value={"output_dir": str(tmp_path)}):
        job = store.submit(RunRequest(str(tmp_path), "fraud", str(tmp_path)))
        future = store.completion_future(job.run_id)
        future.result(timeout=5)
    with patch(f"rapidtriage.core.jobs.store.{failure}", side_effect=OSError("full")), pytest.raises(OSError):
        store.remove(job.run_id)
    assert store.get(job.run_id) is job
    assert store.completion_future(job.run_id) is future
    assert RunJobStore(state_path=state).get(job.run_id).status == job.status


def test_rejected_cancellation_has_no_success_transition(tmp_path):
    from rapidtriage.core.jobs.execution import RunControlConflict
    from rapidtriage.core.jobs.records import RunJob
    from rapidtriage.core.run.plan.control_file import control_path

    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    control_path(tmp_path).write_text("{", encoding="utf-8")
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path))
    job = store._jobs["running"] = RunJob(run_id="running", request=request, status="running")
    with pytest.raises(RunControlConflict):
        store.cancel(job.run_id)
    assert not job.cancellation_requested
    assert job.transition_log[-1]["event_type"] == "running-cancel-failed"
    assert control_path(tmp_path).read_text(encoding="utf-8") == "{"


def test_import_refuses_a_folder_while_a_run_rewrites_it(tmp_path):
    import json
    from threading import Event

    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app

    out = tmp_path / "결과"
    out.mkdir()
    summary = out / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps({"mode": "fraud", "outputs": {}}), encoding="utf-8")
    store = RunJobStore()
    client = TestClient(create_app(store, require_auth=False))
    started, release = Event(), Event()

    def rewrite(*args, **kwargs):
        started.set()
        assert release.wait(15)
        result = {"mode": "hacking", "outputs": {}, "output_dir": str(out)}
        summary.write_text(json.dumps(result), encoding="utf-8")
        return result

    with patch("rapidtriage.core.jobs.store.execute_run_request", rewrite):
        job = store.submit(RunRequest(str(tmp_path / "자료"), "hacking", str(out), overwrite=True))
        try:
            assert started.wait(15)
            response = client.post("/api/runs/import", json={"output_dir": str(out)})
            assert response.status_code == 409
            assert store.list() == [job]
        finally:
            release.set()
            store.completion_future(job.run_id).result(timeout=15)
    assert client.post("/api/runs/import", json={"output_dir": str(out)}).json()["summary"]["mode"] == "hacking"


@pytest.mark.parametrize("coarse_clock", [False, True])
def test_an_import_cannot_replace_a_newer_revision_with_a_stale_read(tmp_path, monkeypatch, coarse_clock):
    from rapidtriage.core.jobs import RunControlConflict
    from rapidtriage.core.run_summary_file import read_run_summary_bytes

    summary = tmp_path / "rapidtriage-run-summary.json"
    summary.write_bytes(b'{"mode":  "fraud","outputs":{}}' if coarse_clock else b'{"mode":"fraud","outputs":{}}')
    store = RunJobStore()
    first = store.import_completed_run(tmp_path)
    if coarse_clock:
        # Simulate a volume where two in-place writes share a timestamp.
        monkeypatch.setattr("rapidtriage.core.jobs.store.file_revision", lambda stat: (stat.st_dev, stat.st_ino, stat.st_size))

    def read_then_replace(path):
        data = read_run_summary_bytes(path)
        summary.write_bytes(b'{"mode":"hacking","outputs":{}}')
        with patch("rapidtriage.core.jobs.store.read_run_summary_bytes", read_run_summary_bytes):
            store.import_completed_run(tmp_path)
        return data

    with patch("rapidtriage.core.jobs.store.read_run_summary_bytes", read_then_replace), pytest.raises(RunControlConflict):
        store.import_completed_run(tmp_path)
    assert store.get(first.run_id).summary["mode"] == "hacking"
    assert len(store.import_revisions(first.run_id)) == 1


def test_sample_import_checks_the_queue_before_rebuilding_its_folder(tmp_path):
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
    from rapidtriage.core.jobs import RunJob

    sample = tmp_path / "sample"
    store = RunJobStore()
    request = RunRequest(str(sample / "evidence"), "fraud", str(sample / "run-output"))
    store._jobs["queued"] = RunJob("queued", request)
    client = TestClient(create_app(store, require_auth=False))
    response = client.post("/api/sample-case/run", json={"output_dir": str(sample), "overwrite": True})
    assert response.status_code == 409
    assert "queued" in response.json()["detail"]
    assert not sample.exists()


@pytest.mark.parametrize("broken", [None, {"seq": "torn"}, {"seq": 1, "action": "finish"}])
def test_damaged_control_history_is_kept_intact_when_cancelling(tmp_path, broken):
    import json

    from rapidtriage.core.jobs import RunControlConflict, RunJob
    from rapidtriage.core.run.plan import RunControlWatcher, control_path

    store = RunJobStore()
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path))
    job = store._jobs["running"] = RunJob(run_id="running", request=request, status="running")
    history = {"version": "run-control-v1", "requests": [{"seq": 1, "action": "skip"}, broken]}
    path = control_path(tmp_path)
    path.write_text(json.dumps(history), encoding="utf-8")
    before = path.read_bytes()
    with pytest.raises(RunControlConflict):
        store.cancel(job.run_id)
    assert not job.cancellation_requested
    assert path.read_bytes() == before
    seen = []
    RunControlWatcher(tmp_path, seen.append).poll()
    assert seen == []


def test_removing_the_writer_does_not_make_an_older_run_resumable(tmp_path):
    from rapidtriage.core.jobs import RunControlConflict, RunJob

    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    request = RunRequest(str(tmp_path / "자료"), "fraud", str(tmp_path))
    store._jobs["old"] = RunJob("old", request, status="cancelled")
    store._jobs["new"] = RunJob("new", request, status="completed")
    store._claim_outputs("new", tmp_path)
    store.remove("new")
    reopened = RunJobStore(state_path=state)
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value={}), pytest.raises(ValueError, match="new"):
        reopened.retry("old", resume=True)
    with pytest.raises(RunControlConflict):
        reopened.get_for_outputs("old")
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value={}):
        fresh = reopened.retry("old")
        reopened.completion_future(fresh.run_id).result(timeout=10)
    assert fresh.output_dir() != tmp_path
    assert reopened.get("old").superseded_by == "new"


def test_restart_releases_a_resume_only_before_it_claims_the_folder(tmp_path):
    from rapidtriage.core.jobs import RunControlConflict, RunJob

    state = tmp_path / "runs.json"
    out = tmp_path / "결과"
    out.mkdir()
    store = RunJobStore(state_path=state)
    request = RunRequest(str(tmp_path / "자료"), "fraud", str(out))
    store._jobs["old"] = RunJob("old", request, status="cancelled")
    before, after = tmp_path / "before.json", tmp_path / "after.json"

    def prepare(request, *, on_output_claimed, **kwargs):
        before.write_bytes(state.read_bytes())
        on_output_claimed(out)
        after.write_bytes(state.read_bytes())
        raise OSError("write failed")

    with patch("rapidtriage.core.jobs.store.execute_run_request", prepare):
        job = store.retry("old", resume=True)
        with pytest.raises(OSError, match="write failed"):
            store.completion_future(job.run_id).result(timeout=10)
    preparing = RunJobStore(state_path=before)
    assert preparing.get(job.run_id).status == "interrupted"
    assert preparing.get_for_outputs("old").retried_by == job.run_id
    for saved in (after, state):
        with pytest.raises(RunControlConflict, match=job.run_id):
            RunJobStore(state_path=saved).get_for_outputs("old")
