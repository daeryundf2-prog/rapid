import json
from pathlib import Path
from unittest.mock import patch

import pytest

from rapidtriage.core.jobs.steps import now_iso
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


def test_reimport_shows_each_stopped_rerun_and_keeps_the_plan_of_the_finished_run(tmp_path):
    store = RunJobStore()
    initial = "2026-01-02T00:00:00Z"
    summary = dict(root=str(tmp_path), mode="fraud", output_dir=str(tmp_path), plan=dict(started_at=initial, outcome="complete"))
    docs = tmp_path / "docs.json"
    docs.write_text("{}", encoding="utf-8")
    summary["outputs"] = {"docs": str(docs)}
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    progress = tmp_path / "rapidtriage-run-progress.json"
    for stamp in ("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z", initial):
        progress.write_text(json.dumps(dict(status="failed", plan=dict(started_at=stamp, outcome="failed"))), encoding="utf-8")
        job = store.import_completed_run(tmp_path)
        assert job.summary["plan"]["started_at"] == initial
        if stamp == initial:
            assert job.later_run is None
        else:
            assert job.later_run["plan"]["started_at"] == stamp
            assert job.plan_outcome == "rerun-stopped"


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
    state = tmp_path / "jobs.json"
    _, (finished, failed) = _finished_then_failed(tmp_path, state)
    saved = json.loads(state.read_text(encoding="utf-8"))
    for run in saved["runs"]:
        run["superseded_by"] = failed if claimed and run["run_id"] == finished else None
    state.write_text(json.dumps(saved), encoding="utf-8")
    assert RunJobStore(state_path=state).read_output(finished, "docs") == {}


def test_failed_run_with_an_unresolvable_folder_does_not_stop_the_list_from_loading(tmp_path):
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


def _finished_run(folder, state):
    """A finished run whose folder holds docs, files and a kind with a row file, in a saved list."""
    outputs = {name: str(folder / f"{name}.json") for name in ("docs", "files", "artifacts_x")}
    for path in outputs.values():
        Path(path).write_text('{"of": "first"}', encoding="utf-8")
    (folder / "artifacts_x.jsonl").write_text("{}\n", encoding="utf-8")
    summary = {"output_dir": str(folder), "outputs": outputs, "generated_at": now_iso()}
    store = RunJobStore(state_path=state)
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value=summary):
        job = store.submit(RunRequest(str(folder), "fraud", str(folder)))
        store.completion_future(job.run_id).result(timeout=5)
    return store, job.run_id


def _stopped_run(store, folder, *names, during=lambda: None):
    def stop(*_args, **_kwargs):
        for name in names:
            (folder / name).write_text('{"of": "later"}', encoding="utf-8")
        during()
        raise OSError("disk full")

    with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=stop):
        job = store.submit(RunRequest(str(folder), "fraud", str(folder), overwrite=True))
        store.completion_future(job.run_id).exception(timeout=5)
    return job.run_id


def _opened(store, run_id):
    found = set()
    for name in ("docs", "files", "artifacts_x"):
        try:
            assert store.read_output(run_id, name) == {"of": "first"}
        except FileNotFoundError as exc:
            assert "다시 시작한 처리가 이 결과 파일을 바꾸고" in str(exc)
        else:
            found.add(name)
    return found


def test_outputs_a_stopped_rerun_replaced_stay_closed_for_the_finished_run(tmp_path):
    state = tmp_path / "state" / "runs.json"
    store, finished = _finished_run(tmp_path, state)
    _stopped_run(store, tmp_path, "docs.json")
    assert _opened(store, finished) == {"files", "artifacts_x"}
    # WHY: provenance: the files of the finished run count, not those the second stopped run found.
    _stopped_run(store, tmp_path, "artifacts_x.jsonl")
    for current in (store, RunJobStore(state_path=state)):
        assert current.get(finished).superseded_by is None
        assert _opened(current, finished) == {"files"}


def test_run_list_of_an_earlier_version_closes_outputs_written_after_the_rerun_began(tmp_path):
    state = tmp_path / "state" / "runs.json"
    store, finished = _finished_run(tmp_path, state)
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(store.get(finished).summary), encoding="utf-8")
    _stopped_run(store, tmp_path, "docs.json")
    _stopped_run(store, tmp_path)
    imported = store.import_completed_run(tmp_path).run_id
    saved = json.loads(state.read_text(encoding="utf-8"))
    for run in saved["runs"]:
        run.pop("folder_claim", None)
    state.write_text(json.dumps(saved), encoding="utf-8")
    reopened = RunJobStore(state_path=state)
    for run_id in (finished, imported):
        assert _opened(reopened, run_id) == {"files", "artifacts_x"}


def test_folder_in_use_is_not_imported_and_its_stopped_run_stays_told_apart(tmp_path):
    store, finished = _finished_run(tmp_path, tmp_path / "state" / "runs.json")
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(store.get(finished).summary), encoding="utf-8")

    def refused():
        with pytest.raises(RunOutputDirBusy):
            store.import_completed_run(tmp_path)

    _stopped_run(store, tmp_path, "docs.json", during=refused)
    imported = store.import_completed_run(tmp_path).run_id
    assert _opened(store, imported) == {"files", "artifacts_x"}
    assert store.import_completed_run(tmp_path) is store.get(imported)


def test_tree_of_the_finished_run_names_the_replaced_outputs(tmp_path):
    from rapidtriage.api.app.tree import build_run_tree

    store, finished = _finished_run(tmp_path, tmp_path / "state" / "runs.json")
    _stopped_run(store, tmp_path, "files.json", "artifacts_x.json")
    tree = build_run_tree(store, finished)
    kinds = [kind for node in tree["nodes"] if node["id"] == "artifacts" for group in node["children"] for kind in group["children"]]
    assert [(kind["kind"], kind["state"]) for kind in kinds] == [("x", "failed")]
    assert "다시 시작했다가 멈춘 처리" in kinds[0]["reason"]


def test_a_failed_rerun_cannot_supply_file_times_to_earlier_artifacts(tmp_path):
    from rapidtriage.api.app.evidence_times import EvidenceFileTimes, file_time_change

    state = tmp_path / "state" / "runs.json"
    listing = tmp_path / "files.json"
    path = "history.txt"
    original = "2021-02-01T03:04:05Z"

    def write(timestamp):
        listing.write_text(json.dumps({"candidates": [{"path": path, "fs_modified_at": timestamp}]}))

    write(original)
    summary = dict(output_dir=str(tmp_path), outputs={"files": str(listing)}, disclosures={"time_origin": "acquisition-copy"})
    store = RunJobStore(state_path=state)
    with patch("rapidtriage.core.jobs.store.execute_run_request", return_value=summary):
        job = store.submit(RunRequest(str(tmp_path), "fraud", str(tmp_path)))
        store.completion_future(job.run_id).result(timeout=5)
    row = {"path": path, "details": {"timestamp": original, "timestamp_source": "history_file_modified_at"}}
    with file_time_change(EvidenceFileTimes.of_run(store, job.run_id)) as change:
        assert change(row)["details"]["timestamp_origin"] == "evidence"
    _stopped_run(store, tmp_path, during=lambda: write("2025-06-01T07:08:09Z"))
    for current in (store, RunJobStore(state_path=state)):
        with file_time_change(EvidenceFileTimes.of_run(current, job.run_id)) as change:
            assert change(row) is row
