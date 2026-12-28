from unittest.mock import patch

import pytest

from rapidtriage.core.jobs.store import RunJobStore, RunRequest


def test_repeated_submission_retires_old_generation_even_after_reload(tmp_path):
    state = tmp_path / "jobs.json"
    store = RunJobStore(state_path=state)
    doc = tmp_path / "docs.json"
    doc.write_text("{}")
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
    docs.write_text("{}")
    summary["outputs"] = {"docs": str(docs)}
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary))
    progress = tmp_path / "rapidtriage-run-progress.json"
    for stamp, expected in [
        ("2026-01-02T01:00:00+09:00", initial),
        ("2026-01-03T00:00:00Z", "2026-01-03T00:00:00Z"),
        ("2026-01-04T00:00:00Z", "2026-01-04T00:00:00Z"),
    ]:
        progress.write_text(json.dumps(dict(status="failed", plan=dict(started_at=stamp, outcome="failed"))))
        job = store.import_completed_run(tmp_path)
        assert job.summary["plan"]["started_at"] == expected
