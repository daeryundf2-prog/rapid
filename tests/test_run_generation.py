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
