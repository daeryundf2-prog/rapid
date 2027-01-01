from unittest.mock import patch

import pytest

from rapidtriage.core.jobs.store import RunJobStore, RunRequest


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
