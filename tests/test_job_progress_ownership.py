"""A queued or running job serves only the progress its own run wrote, not an earlier run's in the same folder."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pytest

from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run.plan import build_run_plan
from rapidtriage.core.run.progress import RUN_PROGRESS_FILE_NAME, RunProgress


class JobProgressOwnershipTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name).resolve() / "out"
        self.out.mkdir()
        earlier = RunProgress(self.out, heartbeat_interval=0)
        earlier.start(stage="files")
        earlier.set_plan(build_run_plan(mode="hacking"))
        earlier.task_finished("files", status="completed")
        earlier.finish(status="cancelled")
        self.store = RunJobStore(max_workers=1)
        self.request = RunRequest(root=temp.name, mode="hacking", output_dir=str(self.out), resume=True)

    def add_job(self, run_id: str, status: str, created_at: str) -> None:
        self.store._jobs[run_id] = RunJob(run_id=run_id, request=self.request, status=status, created_at=created_at)

    def test_a_job_submitted_after_the_progress_file_was_started_does_not_serve_it(self) -> None:
        for status in ("queued", "running"):
            with self.subTest(status):
                self.add_job(status, status, "2999-01-01T00:00:00+00:00")
                self.assertIsNone(self.store.progress_view(status))
                self.assertIsNone(self.store.plan_view(status))
                self.assertEqual(self.store.provisional_outputs(status), {})

    def test_a_job_whose_run_started_the_progress_file_serves_it(self) -> None:
        self.add_job("own", "running", "2000-01-01T00:00:00+00:00")
        self.assertIsNotNone(self.store.progress_view("own"))
        self.assertIn("files", self.store.provisional_outputs("own"))

    def test_a_finished_job_still_serves_the_folder_progress(self) -> None:
        self.add_job("done", "cancelled", "2999-01-01T00:00:00+00:00")
        self.assertIsNotNone(self.store.progress_view("done"))


def test_a_replaced_run_cannot_download_the_next_runs_results(tmp_path):
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
    from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
    from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
    from tests import crash_log_sandbox  # noqa: F401

    root, out = tmp_path / "증거", tmp_path / "결과"
    root.mkdir()
    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)

    def run(name):
        (root / name).write_text("invoice", encoding="utf-8")
        request = RunRequest(str(root), "fraud", str(out), case_db=False, overwrite=True)
        job = store.submit(request)
        store.completion_future(job.run_id).result(timeout=60)
        return job.run_id

    first = run("가.txt")
    imported = store.import_completed_run(out).run_id
    second = run("나.txt")
    store._executor.shutdown()
    (out / "rapidtriage-lazy-tree-stats.json").write_text('{"files_read":27}', encoding="utf-8")
    (out / CASE_DB_FILE_NAME).touch()
    (out / INDEX_FILE_NAME).touch()
    client = TestClient(create_app(RunJobStore(state_path=state), require_auth=False))
    path = "/api/runs/{}/outputs/docs/file"
    current = client.get(path.format(second))
    assert current.status_code == 200
    assert "나.txt" in str(current.json())
    again = client.post("/api/runs/import", json={"output_dir": str(out)})
    assert again.status_code == 409 and second in again.json()["detail"]
    rows = {row["run_id"]: row for row in client.get("/api/runs").json()["runs"]}
    assert rows[second]["direct_read"]["files_read"] == 27
    assert rows[second]["cross_case_eligible"] and rows[second]["search_index_available"]
    for earlier in (first, imported):
        assert client.get(path.format(earlier)).status_code == 409
        assert client.get(f"/api/runs/{earlier}/docs").status_code == 409
        assert client.get(f"/api/runs/{earlier}/plan").json()["superseded_by"] == second
        for row in (rows[earlier], client.get(f"/api/runs/{earlier}").json()):
            assert "direct_read" not in row
            assert not row["case_db_available"] and not row["cross_case_eligible"]
            assert not row["search_index_available"]


def test_removing_an_import_releases_only_ids_that_were_not_taken_over(tmp_path):
    from rapidtriage.core.jobs import RunControlConflict

    state = tmp_path / "runs.json"
    summary = tmp_path / "rapidtriage-run-summary.json"
    summary.write_text('{"mode":"fraud","outputs":{}}', encoding="utf-8")
    store = RunJobStore(state_path=state)
    run_id = store.import_completed_run(tmp_path).run_id
    store.remove(run_id)
    again = store.import_completed_run(tmp_path)
    assert again.run_id == run_id
    again.superseded_by = "replacement"
    store.remove(run_id)
    summary.write_text('{"mode":"fraud","outputs":{},"file_count":2}', encoding="utf-8")
    for reopened in (store, RunJobStore(state_path=state)):
        with pytest.raises(RunControlConflict, match="replacement"):
            reopened.import_completed_run(tmp_path)
        with pytest.raises(KeyError):
            reopened.get(run_id)


@pytest.mark.parametrize("writer_first", [True, False])
def test_reimport_after_both_removals_has_a_new_stable_id(tmp_path, writer_first):
    from rapidtriage.core.jobs import RunControlConflict

    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    summary = tmp_path / "rapidtriage-run-summary.json"
    summary.write_text('{"mode":"fraud","outputs":{}}', encoding="utf-8")
    original = store.import_completed_run(tmp_path)
    store._jobs["writer"] = RunJob("writer", original.request, status="completed")
    store._claim_outputs("writer", tmp_path)
    summary.write_text('{"mode":"fraud","outputs":{},"file_count":2}', encoding="utf-8")
    if writer_first:
        store.remove("writer")
        with pytest.raises(RunControlConflict):
            store.get_for_outputs(original.run_id)
        store.remove(original.run_id)
    else:
        store.remove(original.run_id)
        with pytest.raises(RunControlConflict):
            store.import_completed_run(tmp_path)
        store.remove("writer")
    again = store.import_completed_run(tmp_path)
    assert again.run_id != original.run_id
    assert again.summary["file_count"] == 2
    reopened = RunJobStore(state_path=state)
    assert reopened.import_completed_run(tmp_path).run_id == again.run_id
    with pytest.raises(KeyError):
        reopened.get_for_outputs(original.run_id)


@pytest.mark.parametrize("picked_up", [False, True])
def test_loading_a_legacy_cancelled_reservation_releases_the_previous_run(tmp_path, picked_up):
    state = tmp_path / "runs.json"
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path), resume=True)
    old = RunJob("old", request, status="cancelled", superseded_by="retry", retried_by="retry")
    retry = RunJob("retry", request, status="cancelled", retry_of_run_id="old", cancellation_requested=True)
    if picked_up:
        retry.started_at = retry.created_at
        retry.steps[0]["status"] = "cancelled"
    state.write_text(json.dumps({"runs": [old.to_record(), retry.to_record()]}), encoding="utf-8")
    assert RunJobStore(state_path=state).get_for_outputs("old").superseded_by is None
    assert RunJobStore(state_path=state).get("old").retried_by == "retry"


def test_loading_a_removed_resume_restores_only_the_matching_folder(tmp_path):
    from rapidtriage.core.jobs import RunControlConflict
    from rapidtriage.core.run_summary_file import RUN_SUMMARY_NAME

    state = tmp_path / "runs.json"
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path))
    summary = {"root": str(tmp_path), "evidence_state": {"digest": "same"}}
    old = RunJob("old", request, status="cancelled", superseded_by="retry", retried_by="retry", summary=summary)
    state.write_text(json.dumps({"runs": [old.to_record()]}), encoding="utf-8")
    progress = {"run_id": "retry", "status": "completed"}
    (tmp_path / RUN_PROGRESS_FILE_NAME).write_text(json.dumps(progress), encoding="utf-8")
    (tmp_path / RUN_SUMMARY_NAME).write_text(json.dumps(summary), encoding="utf-8")
    reopened = RunJobStore(state_path=state)
    assert reopened.get_for_outputs("old").superseded_by is None
    reopened._claim_outputs("different", tmp_path)
    with pytest.raises(RunControlConflict, match="목록에 없습니다"):
        RunJobStore(state_path=state).get_for_outputs("old")


def test_a_fresh_retry_elsewhere_does_not_hide_the_removed_resume_parent(tmp_path):
    store = RunJobStore()
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path), resume=True)
    store._jobs["old"] = RunJob("old", request, status="cancelled", superseded_by="retry", retried_by="fresh")
    store._jobs["retry"] = RunJob("retry", request, status="completed", retry_of_run_id="old")
    store.remove("retry")
    assert store.get_for_outputs("old").retried_by == "fresh"


@pytest.mark.parametrize("newest_first", [False, True])
@pytest.mark.parametrize("broken", ["", "link", "evidence", "writer", "stopped"])
def test_two_removed_resumes_open_the_first_run_only_over_an_unbroken_line(tmp_path, newest_first, broken):
    from rapidtriage.core.jobs import RunControlConflict

    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    fresh = RunRequest(str(tmp_path), "fraud", str(tmp_path), overwrite=True)
    resumed = RunRequest(str(tmp_path), "fraud", str(tmp_path), resume=True)
    summary = {"root": str(tmp_path), "evidence_state": {"digest": "same"}}
    store._jobs = {
        "a": RunJob("a", fresh, status="cancelled", superseded_by="b", retried_by="b", summary=summary),
        "b": RunJob("b", resumed, status="cancelled", superseded_by="c", retried_by="c", retry_of_run_id="a", summary=summary),
        "c": RunJob("c", fresh if broken == "link" else resumed, status="completed", retry_of_run_id="b", summary=summary),
    }
    progress = {"run_id": "another" if broken == "writer" else "c", "status": "running" if broken == "stopped" else "completed"}
    (tmp_path / RUN_PROGRESS_FILE_NAME).write_text(json.dumps(progress), encoding="utf-8")
    now = {**summary, "evidence_state": {"digest": "changed" if broken == "evidence" else "same"}}
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(now), encoding="utf-8")
    for run in ("c", "b") if newest_first else ("b", "c"):
        store.remove(run)
    for opened in (store, RunJobStore(state_path=state)):
        if not broken:
            assert opened.get_for_outputs("a").superseded_by is None
            continue
        with pytest.raises(RunControlConflict, match="결과 폴더를 불러오거나 새 폴더에 처리하세요"):
            opened.get_for_outputs("a")


def test_a_run_whose_killed_resume_left_the_list_says_what_to_do(tmp_path):
    from fastapi.testclient import TestClient

    from rapidtriage.api.app import create_app
    from tests import crash_log_sandbox  # noqa: F401

    root, out = tmp_path / "증거", tmp_path / "결과"
    root.mkdir()
    out.mkdir()
    store = RunJobStore(state_path=tmp_path / "runs.json")
    request = RunRequest(str(root), "fraud", str(out), resume=True)
    store._jobs["old"] = RunJob("old", request, status="cancelled", superseded_by="killed", retried_by="killed")
    store._jobs["killed"] = RunJob("killed", request, status="interrupted", retry_of_run_id="old")
    (out / RUN_PROGRESS_FILE_NAME).write_text(json.dumps({"run_id": "killed", "status": "running"}), encoding="utf-8")
    client = TestClient(create_app(store, require_auth=False))

    def messages():
        run = client.get("/api/runs/old").json()
        answers = [client.get("/api/runs/old/docs"), client.post("/api/runs/old/retry", json={"resume": True})]
        assert [answer.status_code for answer in answers] == [409, 409]
        return [
            *(answer.json()["detail"] for answer in answers), run["progress"]["message"], run["cross_case_ineligible_reason"],
            client.get("/api/runs/old/plan").json()["message"],
        ]

    assert all("killed" in message for message in messages())
    assert client.delete("/api/runs/killed").status_code == 204
    for message in messages():
        assert "killed" not in message and "결과 폴더를 불러오거나 새 폴더에 처리하세요" in message


def test_failed_removal_keeps_the_resume_in_charge(tmp_path, monkeypatch):
    from rapidtriage.core.jobs import RunControlConflict

    store = RunJobStore(state_path=tmp_path / "runs.json")
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path), resume=True)
    store._jobs["old"] = RunJob("old", request, status="cancelled", superseded_by="retry", retried_by="retry")
    store._jobs["retry"] = RunJob("retry", request, status="completed", retry_of_run_id="old")

    def full():
        raise OSError("full")

    monkeypatch.setattr(store, "_write_state_locked", full)
    with pytest.raises(OSError, match="full"):
        store.remove("retry")
    with pytest.raises(RunControlConflict, match="retry"):
        store.get_for_outputs("old")
    assert store.get_for_outputs("retry").status == "completed"


@pytest.mark.parametrize("writer,digest", [("another", "same"), ("retry", "changed")])
def test_a_removed_resume_cannot_expose_another_writers_files(tmp_path, writer, digest):
    from rapidtriage.core.jobs import RunControlConflict

    store = RunJobStore()
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path))
    store._jobs["old"] = RunJob(
        "old", request, status="cancelled", superseded_by="retry", retried_by="retry",
        summary={"evidence_state": {"digest": "same"}},
    )
    (tmp_path / RUN_PROGRESS_FILE_NAME).write_text(json.dumps({"run_id": writer, "status": "completed"}), encoding="utf-8")
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps({"evidence_state": {"digest": digest}}), encoding="utf-8")
    with pytest.raises(RunControlConflict):
        store.get_for_outputs("old")
    with pytest.raises(ValueError):
        store.retry("old", resume=True)


def test_claim_matches_folder_aliases_and_leaves_other_folders_alone(tmp_path):
    store = RunJobStore()
    out = tmp_path / "결과"
    out.mkdir()
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(out, target_is_directory=True)
    except OSError:
        pytest.skip("directory links are unavailable")
    for name, path in (("same", alias), ("other", tmp_path), ("missing", tmp_path / "gone")):
        request = RunRequest(str(tmp_path), "fraud", str(path))
        store._jobs[name] = RunJob(name, request, status="interrupted")
    store._claim_outputs("new", out)
    assert store.get("same").superseded_by == "new"
    assert store.get("other").superseded_by is None
    assert store.get("missing").superseded_by is None


def test_busy_folder_follows_the_filesystems_spelling_rules(tmp_path):
    import unicodedata

    from rapidtriage.core.jobs import RunOutputDirBusy

    out = tmp_path / "처리Report"
    out.mkdir()
    (out / "rapidtriage-run-summary.json").write_text('{"mode":"fraud","outputs":{}}', encoding="utf-8")
    store = RunJobStore()
    store._jobs["writer"] = RunJob("writer", RunRequest(str(tmp_path), "fraud", str(out)), status="running")
    for name in (out.name, out.name.lower(), unicodedata.normalize("NFD", out.name)):
        folder = tmp_path / name
        if folder.exists() and folder.samefile(out):
            assert store.busy_output_dir_job(folder) == "writer"
            with pytest.raises(RunOutputDirBusy):
                store.import_completed_run(folder)
        else:
            assert store.busy_output_dir_job(folder) is None
    other = tmp_path / "다른 곳" / out.name
    other.mkdir(parents=True)
    assert store.busy_output_dir_job(other) is None


def test_a_queued_folder_matches_before_and_after_it_is_created(tmp_path):
    store = RunJobStore()
    out = tmp_path / "결과"
    request = RunRequest(str(tmp_path), "fraud", str(tmp_path / "missing" / ".." / out.name))
    store._jobs["writer"] = RunJob("writer", request, status="queued")
    assert store.busy_output_dir_job(out) == "writer"
    out.mkdir()
    assert store.busy_output_dir_job(out) == "writer"
    assert store.busy_output_dir_job(tmp_path / "elsewhere") is None
    store.get("writer").status = "completed"
    store._claim_outputs("next", out)
    assert store.get("writer").superseded_by == "next"


def test_failed_preparation_does_not_transfer_the_previous_run(tmp_path):
    from rapidtriage.api.app.routes_runs.lifecycle import _folder_fields

    out = tmp_path / "결과"
    out.mkdir()
    (out / "rapidtriage-lazy-tree-stats.json").write_text('{"files_read":1}', encoding="utf-8")
    request = RunRequest(str(tmp_path), "fraud", str(out), rules=str(tmp_path / "missing.json"))
    state = tmp_path / "runs.json"
    store = RunJobStore(state_path=state)
    store._jobs["old"] = RunJob("old", request, status="cancelled", started_at="2026-01-01T00:00:00Z")
    progress = RunProgress(out, run_id="old", heartbeat_interval=0)
    progress.start(stage="files")
    progress.set_plan(build_run_plan(mode="fraud"))
    progress.task_finished("files", status="completed")
    progress.finish(status="cancelled")
    job = store.retry("old", resume=True)
    store._executor.shutdown()
    assert job.status == "failed"
    reopened = RunJobStore(state_path=state)
    assert reopened.get("old").superseded_by is None
    assert "files" in reopened.provisional_outputs("old")
    assert not reopened.provisional_outputs(job.run_id)
    assert reopened.progress_view(job.run_id) is None
    assert _folder_fields(reopened.get("old"), reopened)["direct_read"]["files_read"] == 1
    assert "direct_read" not in _folder_fields(reopened.get(job.run_id), reopened)


@pytest.mark.parametrize("stop", ["cancel", "shutdown", "restart"])
def test_a_resume_stopped_before_execution_keeps_the_earlier_results(tmp_path, stop):
    from threading import Event
    from unittest.mock import patch

    out, state = tmp_path / "결과", tmp_path / "runs.json"
    out.mkdir()
    docs = out / "rapidtriage-docs.json"
    docs.write_text('{"documents":[{"path":"기록.txt"}]}', encoding="utf-8")
    request = RunRequest(str(tmp_path / "자료"), "fraud", str(out))
    store = RunJobStore(state_path=state)
    store._jobs["old"] = RunJob(
        "old", request, status="cancelled", summary={"output_dir": str(out), "outputs": {"docs": str(docs)}}
    )
    progress = RunProgress(out, run_id="old", heartbeat_interval=0)
    progress.start(stage="files")
    progress.set_plan(build_run_plan(mode="fraud"))
    progress.task_finished("files", status="completed")
    progress.finish(status="cancelled")
    picked_up, release = Event(), Event()
    execute = store._execute

    def wait_for_cancel(run_id):
        picked_up.set()
        assert release.wait(15)
        return execute(run_id)

    with patch.object(store, "_execute", wait_for_cancel):
        job = store.retry("old", resume=True)
        try:
            assert picked_up.wait(15)
            if stop == "cancel":
                store.cancel(job.run_id)
            elif stop == "shutdown":
                store.interrupt_queued()
            before = state.read_bytes()
            if stop == "restart":
                store.interrupt_queued()
        finally:
            release.set()
            store._executor.shutdown()
    if stop == "restart":
        state.write_bytes(before)
    else:
        assert state.read_bytes() == before
    reopened = RunJobStore(state_path=state)
    assert reopened.read_output("old", "docs")["documents"][0]["path"] == "기록.txt"
    assert reopened.get("old").retried_by == job.run_id
    assert reopened.get(job.run_id).status == ("cancelled" if stop == "cancel" else "interrupted")
    assert reopened.get("old").superseded_by is None
    assert reopened.progress_view(job.run_id) is None


if __name__ == "__main__":
    unittest.main()
