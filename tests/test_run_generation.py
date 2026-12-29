from unittest.mock import patch

import pytest

from rapidtriage.core.jobs.store import RunJobStore, RunOutputDirBusy, RunRequest


def test_repeated_submission_retires_old_generation_even_after_reload(tmp_path):
    state = tmp_path / "jobs.json"
    store = RunJobStore(state_path=state)
    doc = tmp_path / "docs.json"
    doc.write_text("{}", encoding="utf-8")
    data = {"output_dir": str(tmp_path), "outputs": {"docs": str(doc)}}
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value=data):
        jobs = []
        for mode in ("fraud", "seizure"):
            job = store.submit(RunRequest(str(tmp_path), mode, str(tmp_path)))
            store.completion_future(job.run_id).result(timeout=5)
            jobs.append(job.run_id)
    for current in (store, RunJobStore(state_path=state)):
        assert current.progress_view(jobs[0])["superseded_by"] == jobs[1]
        with pytest.raises(PermissionError):
            current.read_output(jobs[0], "docs")
        assert current.read_output(jobs[1], "docs") == {}


def test_reimport_uses_latest_plan_in_utc_even_when_outcome_repeats(tmp_path):
    import json

    store = RunJobStore()
    initial = "2026-01-02T00:00:00Z"
    summary = dict(root=str(tmp_path), mode="fraud", output_dir=str(tmp_path), plan=dict(started_at=initial, outcome="complete"))
    docs = tmp_path / "docs.json"
    docs.write_text("{}", encoding="utf-8")
    summary["outputs"] = {"docs": str(docs)}
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    progress = tmp_path / "rapidtriage-run-progress.json"
    for stamp, expected in [
        ("2026-01-02T01:00:00+09:00", initial),
        ("2026-01-03T00:00:00Z", "2026-01-03T00:00:00Z"),
        ("2026-01-04T00:00:00Z", "2026-01-04T00:00:00Z"),
    ]:
        progress.write_text(json.dumps(dict(status="failed", plan=dict(started_at=stamp, outcome="failed"))), encoding="utf-8")
        job = store.import_completed_run(tmp_path)
        assert job.summary["plan"]["started_at"] == expected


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


def _finished_then_failed(folder, state):
    doc = folder / "docs.json"
    doc.write_text("{}", encoding="utf-8")
    data = {"output_dir": str(folder), "outputs": {"docs": str(doc)}}
    store = RunJobStore(state_path=state)
    ids = []
    with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=[data, RuntimeError("disk full")]):
        for _ in range(2):
            job = store.submit(RunRequest(str(folder), "fraud", str(folder)))
            store.completion_future(job.run_id).exception(timeout=5)
            ids.append(job.run_id)
    return store, ids


def test_failed_rerun_gives_the_folder_back_to_the_finished_run(tmp_path):
    state = tmp_path / "jobs.json"
    store, (finished, failed) = _finished_then_failed(tmp_path, state)
    for current in (store, RunJobStore(state_path=state)):
        assert current.get(failed).status == "failed"
        assert current.get(finished).superseded_by is None
        assert current.read_output(finished, "docs") == {}


@pytest.mark.parametrize("claimed", [False, True], ids=["written-before-claims", "claimed-by-the-failed-run"])
def test_saved_list_with_a_failed_rerun_still_opens_the_finished_run(tmp_path, claimed):
    import json

    state = tmp_path / "jobs.json"
    _, (finished, failed) = _finished_then_failed(tmp_path, state)
    saved = json.loads(state.read_text(encoding="utf-8"))
    for run in saved["runs"]:
        run["superseded_by"] = failed if claimed and run["run_id"] == finished else None
    state.write_text(json.dumps(saved), encoding="utf-8")
    assert RunJobStore(state_path=state).read_output(finished, "docs") == {}


def test_failed_run_with_an_unresolvable_folder_does_not_stop_the_list_from_loading(tmp_path):
    import json

    state = tmp_path / "jobs.json"
    _, (finished, failed) = _finished_then_failed(tmp_path, state)
    saved = json.loads(state.read_text(encoding="utf-8"))
    for run in saved["runs"]:
        if run["run_id"] == failed:
            run["request"]["output_dir"] = "~no-such-user-here/out"
    state.write_text(json.dumps(saved), encoding="utf-8")
    assert RunJobStore(state_path=state).read_output(finished, "docs") == {}


def test_run_whose_successor_was_removed_says_to_import_the_folder_again(tmp_path):
    doc = tmp_path / "docs.json"
    doc.write_text("{}", encoding="utf-8")
    store = RunJobStore()
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value={"output_dir": str(tmp_path), "outputs": {"docs": str(doc)}}):
        ids = []
        for _ in range(2):
            job = store.submit(RunRequest(str(tmp_path), "fraud", str(tmp_path)))
            store.completion_future(job.run_id).result(timeout=5)
            ids.append(job.run_id)
    store.remove(ids[1])
    with pytest.raises(PermissionError, match="다시 가져오세요"):
        store.read_output(ids[0], "docs")


def test_folder_is_not_imported_while_a_run_writes_into_it(tmp_path):
    import json

    summary = {"output_dir": str(tmp_path), "outputs": {}}
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    store = RunJobStore()

    def running(*_args, **_kwargs):
        with pytest.raises(RunOutputDirBusy):
            store.import_completed_run(tmp_path)
        return summary

    with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=running):
        job = store.submit(RunRequest(str(tmp_path), "fraud", str(tmp_path)))
        assert store.completion_future(job.run_id).result(timeout=5) == summary
    assert store.import_completed_run(tmp_path).status == "completed"
