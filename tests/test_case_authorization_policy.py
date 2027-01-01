"""Ordinary synthetic requests conform to a server-administered permissions matrix."""
import io
import json
import os
import threading
import zipfile
from concurrent.futures import wait

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import case_access, create_app
from rapidtriage.api.app.analyses import runner
from rapidtriage.api.app.case_workspace import build_processing_snapshot, path_keys
from rapidtriage.api.app.routes_cases.case_runs import case_link_of
from rapidtriage.core.artifact_export import ARTIFACT_EXPORT_MANIFEST_NAME
from rapidtriage.core.jobs import RunJob, RunJobStore, RunRequest
from rapidtriage.core.run import RunModeError
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

ENV = "RAPIDTRIAGE_CASE_ACCESS_FILE"
OWN = "case-synthetic-a"
OTHER = "case-synthetic-b"
TOKENS = {k: f"synthetic-only-token-{k}-0123456789" for k in ("reader", "exporter", "unassigned")}


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    local_token = "synthetic-local-administrator"
    store = RunJobStore()
    database = tmp_path / "workspace" / "cases.db"
    app = create_app(store, auth_token=local_token, cases_db_path=database)
    local = TestClient(app, headers={"X-RapidTriage-Token": local_token})
    runs = {}
    downloads = {}
    raw = {}
    for case_id in (OWN, OTHER):
        root, output = tmp_path / f"{case_id}-input", tmp_path / f"{case_id}-output"
        root.mkdir()
        output.mkdir()
        source = root / "fixture.txt"
        source.write_text(f"synthetic contents: {case_id}", encoding="utf-8")
        raw[case_id] = source
        summary = output / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({"mode": "fraud", "root": str(root), "output_dir": str(output),
                                       "outputs": {"summary": str(summary)}}), encoding="utf-8")
        (output / ARTIFACT_EXPORT_MANIFEST_NAME).write_bytes(b"synthetic\n")
        job = store.import_completed_run(output)
        runs[case_id] = job.run_id
        intake = app.state.case_workspace.intake
        case = intake.create_case(
            case_id=case_id, fields={"case_number": case_id}, case_root="", actor="fixture-admin",
        )
        evidence = intake.add_evidence(
            case_id, evidence_number="1", display_name="synthetic", source_type="folder",
            path=str(root), size_bytes=None, hash_verify=False, hash_expected="", hash_status="not-requested",
            hash_message="", actor="fixture-admin",
        )
        intake.save_snapshot(run_id=job.run_id, case_id=case_id, evidence_citation_id=evidence["citation_id"],
                             snapshot=build_processing_snapshot(run_request=job.request, case=case,
                                                                evidence=evidence, origin="linked-run"),
                             actor="fixture-admin")
        response = local.post(f"/api/runs/{job.run_id}/extract", json={"rows": [{"path": str(source)}]})
        assert response.status_code == 200, response.text
        downloads[case_id] = response.json()["download_url"]
        assert local.get(downloads[case_id]).status_code == 200

    tokens = tmp_path / "tokens.txt"
    tokens.write_text("".join(f"{name}={value}\n" for name, value in TOKENS.items()), encoding="utf-8")
    tokens.chmod(0o600)
    grants = tmp_path / "case-grants.json"
    grants.write_text(json.dumps({"cases": {OWN: {"reader": ["read"], "exporter": ["read", "export"]}}}),
                      encoding="utf-8")
    monkeypatch.setenv(ENV, str(grants))
    shared = create_app(store, tokens_file=tokens, cases_db_path=database)
    return runs, raw, downloads, local, shared, grants


def client_for(app, actor):
    return TestClient(app, headers={"X-RapidTriage-Token": TOKENS[actor]})


def test_case_and_run_lists_only_show_assigned_work(fixture):
    runs, _, _, local, app, _ = fixture
    reader = client_for(app, "reader")
    assert local.get(f"/api/cases/{OTHER}").status_code == 200
    assert reader.get(f"/api/cases/{OWN}").status_code == 200
    assert {row["case_id"] for row in reader.get("/api/cases").json()["cases"]} == {OWN}
    assert {row["run_id"] for row in reader.get("/api/runs").json()["runs"]} == {runs[OWN]}
    assert reader.get(f"/api/runs/{runs[OWN]}/summary").status_code == 200


def test_known_unassigned_and_unknown_objects_use_the_same_denial(fixture):
    runs, _, _, _, app, _ = fixture
    reader = client_for(app, "reader")
    denied = [
        reader.get(f"/api/cases/{OTHER}"),
        reader.get("/api/cases/case-synthetic-unregistered"),
        reader.get(f"/api/runs/{runs[OTHER]}/summary"),
        reader.get("/api/runs/synthetic-unregistered/summary"),
        client_for(app, "unassigned").get(f"/api/cases/{OWN}"),
    ]
    assert [reply.status_code for reply in denied] == [403] * 5
    assert all(reply.json() == denied[0].json() for reply in denied)


def test_preview_original_and_existing_download_follow_distinct_grants(fixture):
    runs, raw, downloads, _, app, _ = fixture
    reader, exporter = client_for(app, "reader"), client_for(app, "exporter")
    run_path = f"/api/runs/{runs[OWN]}"
    params = {"path": str(raw[OWN])}
    assert reader.get(f"{run_path}/source-preview", params=params).status_code == 200
    for response in (
        reader.get(f"{run_path}/source-file", params=params),
        reader.get(f"{run_path}/artifact-export/manifest"),
        reader.get(downloads[OWN]),
        exporter.get(downloads[OTHER]),
    ):
        assert response.status_code == 403
    original = exporter.get(f"{run_path}/source-file", params=params)
    assert original.status_code == 200 and original.content == raw[OWN].read_bytes()
    manifest = exporter.get(f"{run_path}/artifact-export/manifest")
    assert manifest.status_code == 200 and manifest.content == b"synthetic\n"
    download = exporter.get(downloads[OWN])
    assert download.status_code == 200
    assert download.headers.get("cache-control") == "private, no-store"


def test_removed_grant_and_unreadable_policy_denies_new_delivery(fixture):
    _, _, downloads, _, app, grants = fixture
    exporter = client_for(app, "exporter")
    assert exporter.get(downloads[OWN]).status_code == 200
    grants.write_text("{}", encoding="utf-8")
    assert exporter.get(downloads[OWN]).status_code == 403
    grants.unlink()
    assert exporter.get(downloads[OWN]).status_code == 403


def test_the_text_report_needs_the_export_grant(fixture):
    runs, _, _, _, app, _ = fixture
    job = app.state.case_workspace._store.get(runs[OWN])
    report = job.output_dir() / "report.txt"
    report.write_text("synthetic report", encoding="utf-8")
    job.summary = {**job.summary, "outputs": {**job.summary["outputs"], "report": str(report)}}
    url = f"/api/runs/{runs[OWN]}/outputs/report/file"
    assert client_for(app, "reader").get(url).status_code == 403
    answer = client_for(app, "exporter").get(url)
    assert (answer.status_code, answer.text) == (200, "synthetic report")


def _listed_for_reader(app, run_id):
    reader = client_for(app, "reader")
    listed = {row["run_id"] for row in reader.get(f"/api/cases/{OWN}/runs").json()["runs"]}
    return run_id in listed and reader.get(f"/api/runs/{run_id}/summary").status_code == 200


def test_a_run_in_the_default_folder_linked_to_a_case_stays_visible(fixture):
    _, raw, _, local, app, _ = fixture
    started = local.post("/api/runs", json={"root": str(raw[OWN].parent), "mode": "fraud", "wait": True})
    assert started.status_code == 202 and started.json()["status"] == "completed", started.text
    run_id = started.json()["run_id"]
    citation = app.state.case_workspace.intake.list_evidence(OWN)[0]["citation_id"]
    linked = local.post(f"/api/cases/{OWN}/runs/link", json={"run_id": run_id, "evidence_citation_id": citation})
    assert linked.status_code == 201, linked.text
    assert linked.json()["snapshot"]["snapshot"]["request"]["output_dir"]
    assert _listed_for_reader(app, run_id)


def _retry_case_run(app, local, request, *, body=None, forced_link=None):
    """Retry an interrupted run linked to ``OWN``; the new run id and the evidence item, once the retry ended."""
    store, intake = app.state.case_workspace._store, app.state.case_workspace.intake
    job = RunJob(run_id="interrupted", request=request, status="interrupted")
    store._jobs[job.run_id] = job
    evidence = intake.list_evidence(OWN)[0]
    snapshot = build_processing_snapshot(run_request=request, case=intake.get_case(OWN), evidence=evidence, origin="case-run")
    if forced_link is not None:
        snapshot["forced_link"] = forced_link
    intake.save_snapshot(run_id=job.run_id, case_id=OWN, evidence_citation_id=evidence["citation_id"],
                         snapshot=snapshot, actor="fixture-admin")
    retry = local.post(f"/api/runs/{job.run_id}/retry", json=body or {})
    assert retry.status_code == 202, retry.text
    run_id = retry.json()["run_id"]
    wait([store.completion_future(run_id)], timeout=120)
    return run_id, evidence


def _retry_audit(app, run_id):
    with app.state.case_workspace.intake.connect() as connection:
        row = connection.execute(
            "SELECT params_json FROM audit_event WHERE action = 'run.created' AND target_id = ?", (run_id,)).fetchone()
    return json.loads(row[0])


def test_a_retry_of_a_case_run_is_a_run_of_the_same_case(fixture):
    _, raw, _, local, app, _ = fixture
    run_id, evidence = _retry_case_run(app, local, RunRequest(root=str(raw[OWN].parent), mode="fraud"))
    snapshot = app.state.case_workspace.intake.get_snapshot(run_id)
    assert (snapshot["case_id"], snapshot["evidence_citation_id"]) == (OWN, evidence["citation_id"])
    assert "forced_link" not in snapshot["snapshot"] and "forced" not in _retry_audit(app, run_id)
    assert app.state.case_workspace._store.get(run_id).status == "completed" and _listed_for_reader(app, run_id)


def test_the_retry_after_one_whose_link_was_not_saved_is_in_the_case_too(fixture):
    _, raw, _, local, app, _ = fixture
    workspace = app.state.case_workspace
    first, evidence = _retry_case_run(app, local, RunRequest(root=str(raw[OWN].parent), mode="fraud"))
    unlinked = RunJob(run_id="unlinked", request=RunRequest(root=str(raw[OWN].parent), mode="fraud"), status="cancelled", retry_of_run_id=first)
    workspace._store._jobs[unlinked.run_id] = unlinked
    assert workspace.intake.get_snapshot(unlinked.run_id) is None
    assert case_link_of(workspace._store, workspace, unlinked.run_id)["evidence_citation_id"] == evidence["citation_id"]


def test_a_retry_of_a_force_linked_run_stays_force_linked(fixture):
    _, raw, _, local, app, _ = fixture
    forced = {"reason": "synthetic copy of the evidence", "run_root": str(raw[OWN].parent), "evidence_path": "elsewhere"}
    run_id, _ = _retry_case_run(app, local, RunRequest(root=str(raw[OWN].parent), mode="fraud"), forced_link=forced)
    assert app.state.case_workspace.intake.get_snapshot(run_id)["snapshot"]["forced_link"] == forced
    audit = _retry_audit(app, run_id)
    assert (audit["forced"], audit["force_reason"], audit["run_root"], audit["evidence_path"]) == (
        True, forced["reason"], forced["run_root"], "elsewhere")


def test_a_resumed_case_run_keeps_the_snapshot_file_of_the_run_it_resumes(fixture, tmp_path):
    _, raw, _, local, app, _ = fixture
    output = tmp_path / "resumed-output"
    output.mkdir()
    original = output / "processing-snapshot.json"
    original.write_text('{"synthetic": "snapshot of the resumed run"}', encoding="utf-8")
    request = RunRequest(root=str(raw[OWN].parent), mode="fraud", output_dir=str(output))
    run_id, _ = _retry_case_run(app, local, request, body={"resume": True})
    assert original.read_text(encoding="utf-8") == '{"synthetic": "snapshot of the resumed run"}'
    recorded = app.state.case_workspace.intake.get_snapshot(run_id)["snapshot"]["file"]
    assert recorded == str(app.state.case_workspace.linked_snapshot_dir(run_id) / "processing-snapshot.json")
    assert _retry_audit(app, run_id)["snapshot_file"] == recorded


def test_a_run_folder_outside_the_output_roots_is_named_only_to_a_granted_caller(fixture, tmp_path, monkeypatch):
    runs, raw, _, _, app, _ = fixture
    (tmp_path / "outputs").mkdir()
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS", str(tmp_path / "outputs"))
    exporter = client_for(app, "exporter")
    other = f"/api/runs/{runs[OTHER]}"
    denied = [
        exporter.post(f"{other}/extract", json={"rows": [{"path": str(raw[OTHER])}]}),
        exporter.get(f"{other}/case-report/file"),
        exporter.get("/api/runs/synthetic-unregistered/summary"),
    ]
    assert [reply.status_code for reply in denied] == [403] * 3
    assert all(reply.json() == denied[-1].json() for reply in denied)
    own = exporter.post(f"/api/runs/{runs[OWN]}/extract", json={"rows": [{"path": str(raw[OWN])}]})
    assert own.status_code == 403 and "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS" in own.json()["detail"]


def test_remote_per_user_server_requires_case_policy_before_start(tmp_path, monkeypatch):
    import sys
    import types

    from rapidtriage.cli.web import run_web_server

    tokens = tmp_path / "tokens.txt"
    tokens.write_text(f"reader={TOKENS['reader']}\n", encoding="utf-8")
    tokens.chmod(0o600)
    monkeypatch.setenv("RAPIDTRIAGE_TOKENS_FILE", str(tokens))
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_ROOTS", str(tmp_path / "inputs"))
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS", str(tmp_path / "outputs"))
    monkeypatch.setenv("RAPIDTRIAGE_NO_BROWSER", "1")
    for key in (ENV, "RAPIDTRIAGE_TOKEN", "RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_DISABLE_AUTH"):
        monkeypatch.delenv(key, raising=False)
    starts = []
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda *a, **k: starts.append(k)))
    with pytest.raises(RuntimeError, match=ENV):
        run_web_server("0.0.0.0", 8899, remote=True)
    grants = tmp_path / "case-grants.json"
    grants.write_text('{"cases":[]}', encoding="utf-8")
    monkeypatch.setenv(ENV, str(grants))
    with pytest.raises(RuntimeError, match=ENV):
        run_web_server("0.0.0.0", 8899, remote=True)
    assert starts == []
    grants.write_text('{"cases":{}}', encoding="utf-8")
    assert run_web_server("0.0.0.0", 8899, remote=True) == 0
    assert len(starts) == 1

def test_historic_link_without_source_binding_cannot_deliver_run_outputs(fixture):
    runs, raw, _, _, app, _ = fixture
    run_id = runs[OWN]
    with app.state.case_workspace.intake.connect() as connection:
        connection.execute("UPDATE processing_snapshot SET snapshot_json = ? WHERE run_id = ?", ("{}", run_id))
    reader = client_for(app, "reader")
    exporter = client_for(app, "exporter")
    assert reader.get(f"/api/cases/{OWN}").status_code == 200
    assert reader.get(f"/api/cases/{OWN}/runs").json()["runs"] == []
    assert reader.get(f"/api/cases/{OWN}/evidence").json()["evidence"][0]["runs"] == []
    assert reader.get("/api/runs").json()["runs"] == []
    assert reader.get(f"/api/runs/{run_id}/summary").status_code == 403
    assert exporter.get(f"/api/runs/{run_id}/source-file", params={"path": str(raw[OWN])}).status_code == 403


def test_a_run_summary_never_opens_the_evidence_of_another_case(fixture):
    """The case link vouches for the run's evidence and output folder, not for roots its summary names."""
    runs, raw, _, local, app, _ = fixture
    store = app.state.case_workspace._store
    job = store.get(runs[OWN])
    foreign = str(raw[OTHER].parent)
    reader = client_for(app, "reader")
    own, other = ({"path": str(raw[case])} for case in (OWN, OTHER))
    # WHY: a Windows drive path is looked up below the run's own evidence folder too, and that folder does not hold it.
    refused = 404 if os.name == "nt" else 403
    for name, change in {
        "scan scope": {"scan_scope_root": foreign},
        "root": {"root": foreign},
        "stage": {"source": {"analysis_root": foreign, "stage_dir": foreign}},
    }.items():
        summary = job.summary
        job.summary = {**summary, **change}
        try:
            exporter = client_for(app, "exporter")
            for client, route in ((reader, "source-text"), (exporter, "source-file")):
                answer = client.get(f"/api/runs/{runs[OWN]}/{route}", params=other)
                assert answer.status_code == refused and "synthetic contents" not in answer.text, (name, route)
            assert exporter.post(f"/api/runs/{runs[OWN]}/extract", json={"rows": [other]}).status_code == 403, name
            assert reader.get(f"/api/runs/{runs[OWN]}/summary").status_code == 200, name
            # WHY: without case grants the server keeps reading the evidence folders the run recorded.
            assert local.get(f"/api/runs/{runs[OWN]}/source-text", params=other).status_code == 200, name
        finally:
            job.summary = summary
    assert reader.get(f"/api/runs/{runs[OWN]}/source-text", params=own).status_code == 200


def test_an_export_of_rows_never_opens_the_evidence_of_another_case(fixture, monkeypatch):
    runs, raw, _, _, app, _ = fixture
    job = app.state.case_workspace._store.get(runs[OWN])
    output = raw[OWN].parent.with_name(f"{OWN}-output")
    files = output / "rapidtriage-files.json"
    files.write_text(json.dumps({"candidates": [{"path": str(raw[case]), "name": "fixture.txt", "size": 1} for case in (OWN, OTHER)]}), encoding="utf-8")
    foreign = str(raw[OTHER].parent)
    monkeypatch.setattr(job, "summary", {**job.summary, "scan_scope_root": foreign, "outputs": {**job.summary["outputs"], "files": str(files)}})
    ended = threading.Event()
    monkeypatch.setattr(runner, "TERMINAL_HOOKS", [lambda _context: ended.set()])
    url, body = f"/api/runs/{runs[OWN]}/selection-export", {"format": "json", "include_files": True}
    rows = [{"collection": "files", "locator": f"/candidates/{index}"} for index in range(2)]
    exporter = client_for(app, "exporter")
    assert client_for(app, "reader").post(url, json={**body, "rows": rows}).status_code == 403
    assert exporter.post(url.replace(runs[OWN], runs[OTHER]), json={**body, "rows": rows}).status_code == 403
    assert exporter.post(url, json={**body, "rows": [{"collection": "analysis", "kind": "a", "locator": "/rows/0"}]}).status_code == 403
    started = exporter.post(url, json={**body, "rows": rows})
    assert started.status_code == 202, started.text
    assert ended.wait(30)
    made = exporter.get(f"{url}/{started.json()['export_id']}").json()["summary"]
    assert (made["row_count"], made["file_count"]) == (2, 1)
    with zipfile.ZipFile(io.BytesIO(exporter.get(made["download_url"]).content)) as archive:
        contents = b"".join(archive.read(name) for name in archive.namelist())
    assert f"synthetic contents: {OWN}".encode() in contents
    assert f"synthetic contents: {OTHER}".encode() not in contents


def test_an_artifact_output_never_serves_the_rows_of_another_case(fixture):
    runs, raw, _, _, app, _ = fixture
    job = app.state.case_workspace._store.get(runs[OWN])
    rows = raw[OTHER].with_name("rows.jsonl")
    rows.write_text(json.dumps({"artifact_type": "browser-visit", "path": "other-case-row"}) + "\n", encoding="utf-8")
    output = job.output_dir() / "browser.json"
    output.write_text(json.dumps({"record_count": 1, "records_path": str(rows), "artifacts": []}), encoding="utf-8")
    summary = job.summary
    job.summary = {**summary, "outputs": {**summary["outputs"], "artifacts_browser": str(output)}}
    reader = client_for(app, "reader")
    for query in ("kind=browser", "kind=browser&q=other", "kind=browser&sort=timestamp"):
        response = reader.get(f"/api/runs/{runs[OWN]}/artifacts?{query}")
        assert response.status_code == 403 and "other-case-row" not in response.text, query
    job.summary = {**summary, "outputs": {**job.summary["outputs"], "artifacts_email": str(output)}}
    response = TestClient(app, headers=reader.headers, raise_server_exceptions=False).get(
        f"/api/runs/{runs[OWN]}/artifacts?kind=browser&kind=email&sort=timestamp"
    )
    assert response.status_code == 403 and "other-case-row" not in response.text
    job.summary = {**summary, "outputs": {**summary["outputs"], "artifacts_browser": str(output)}}
    for query in ("path_contains=other", "q=other"):
        response = reader.get(f"/api/runs/{runs[OWN]}/artifacts?{query}")
        assert response.status_code == 200 and "other-case-row" not in response.text, query
        found = response.json()["cross_kind"]
        assert (found["matched"], found["unreadable_rows"], found["truncated"]) == (None, 1, True), query
    for view in ("tree", "dashboard", "briefing", "capabilities"):
        response = TestClient(app, headers=reader.headers, raise_server_exceptions=False).get(f"/api/runs/{runs[OWN]}/{view}")
        assert response.status_code < 500 and "other-case-row" not in response.text, view
    problems = reader.get(f"/api/runs/{runs[OWN]}/problems").json()
    assert "output-unreadable" in [group["reason_id"] for group in problems["groups"]]


def _same_folder_job(store, run_id, *, root, output, **state):
    job = RunJob(run_id=run_id, request=RunRequest(root=str(root), mode="fraud", output_dir=str(output)), **state)
    store._jobs[run_id] = job
    return job


def test_a_run_that_never_wrote_does_not_close_the_folder_of_a_case(fixture):
    runs, raw, _, _, app, _ = fixture
    store = app.state.case_workspace._store
    own = store.get(runs[OWN])
    reader = client_for(app, "reader")

    def visible():
        listed = {row["run_id"] for row in reader.get("/api/runs").json()["runs"]}
        return reader.get(f"/api/runs/{runs[OWN]}/summary").status_code == 200 and runs[OWN] in listed

    where = {"root": raw[OTHER].parent, "output": own.output_dir()}
    _same_folder_job(store, "queued", **where, status="queued")
    store.cancel("queued")
    assert store.get("queued").status == "cancelled"
    assert visible()
    _same_folder_job(store, "waiting", **where, status="queued")
    assert visible()
    # WHY: a cancel that arrives after a worker took the run still ends it before any evidence is read.
    _same_folder_job(store, "taken", **where, status="queued", cancellation_requested=True)
    store._execute("taken")
    assert store.get("taken").started_at and visible()

    # WHY: the pipeline itself refuses the folder, so nothing of the second evidence is in it.
    (own.output_dir() / "rapidtriage-run-fingerprint.json").write_text(
        json.dumps({"evidence_identity": {"source_path": str(raw[OWN].parent)}}), encoding="utf-8")
    _same_folder_job(store, "refused", **where, status="queued")
    before = sorted(path.name for path in own.output_dir().iterdir())
    with pytest.raises(RunModeError):
        store._execute("refused")
    assert sorted(path.name for path in own.output_dir().iterdir()) == before
    assert store.get("refused").status == "failed" and visible()


@pytest.mark.parametrize("state", [
    {"status": "running", "started_at": "2026-01-01T00:00:00+00:00"},
    {"status": "failed", "started_at": "2026-01-01T00:00:00+00:00", "error_type": "RunModeError"},
    {"status": "interrupted", "started_at": "2026-01-01T00:00:00+00:00"},
    {"status": "cancelled", "started_at": "2026-01-01T00:00:00+00:00"},
    {"status": "completed"},
])
def test_a_run_that_may_have_written_closes_the_folder_of_a_case(fixture, state):
    runs, raw, _, _, app, _ = fixture
    store = app.state.case_workspace._store
    _same_folder_job(store, "other", root=raw[OTHER].parent, output=store.get(runs[OWN]).output_dir(), **state)
    reader = client_for(app, "reader")
    assert reader.get(f"/api/runs/{runs[OWN]}/summary").status_code == 403
    assert reader.get("/api/runs").json()["runs"] == []


def test_a_server_without_case_grants_lets_a_run_into_the_folder_of_another_case(fixture, tmp_path, monkeypatch):
    # WHY: which image tools a computer has decides whether damaged evidence is refused before its run; here the run must fail.
    monkeypatch.setattr("rapidtriage.api.app.routes_cases.case_runs.validate_run_evidence_source", lambda *_args: None)
    _, raw, _, local, app, _ = fixture
    monkeypatch.delenv(ENV)
    intake = app.state.case_workspace.intake
    damaged = tmp_path / "damaged.E01"
    damaged.write_bytes(b"EVF\x09\x0d\x0a\xff\x00 cut off")
    added = intake.add_evidence(
        OWN, evidence_number="n-damaged", display_name="damaged.E01", source_type="folder", path=str(damaged), size_bytes=None,
        hash_verify=False, hash_expected="", hash_status="not-requested", hash_message="", actor="fixture-admin")
    folder = str(tmp_path / "used-output")
    first = local.post(f"/api/cases/{OWN}/runs", json={
        "evidence_citation_id": added["citation_id"], "mode": "fraud", "output_dir": folder, "wait": True})
    assert first.status_code == 202 and first.json()["run"]["status"] == "failed", first.text
    second = local.post("/api/runs", json={"root": str(raw[OTHER].parent), "mode": "fraud", "output_dir": folder, "wait": True})
    assert second.status_code == 202 and second.json()["status"] == "completed", second.text


def test_evidence_of_one_case_shares_a_folder_and_another_case_is_refused_at_the_start(fixture, tmp_path, monkeypatch):
    """A run that is let into a folder can be opened afterwards; one that could not is refused before it reads evidence."""
    # WHY: which image tools a computer has decides whether damaged evidence is refused before its run; here the run must fail.
    monkeypatch.setattr("rapidtriage.api.app.routes_cases.case_runs.validate_run_evidence_source", lambda *_args: None)
    runs, raw, _, local, app, grants = fixture
    store = app.state.case_workspace._store
    intake = app.state.case_workspace.intake
    folder = tmp_path / "shared-output"
    damaged = tmp_path / "damaged.E01"
    damaged.write_bytes(b"EVF\x09\x0d\x0a\xff\x00 cut off")
    good = raw[OWN].parent

    def evidence_of(case_id, path):
        found = intake.find_evidence_by_path(case_id, str(path))
        return found or intake.add_evidence(
            case_id, evidence_number=f"n-{path.name}", display_name=path.name, source_type="folder", path=str(path), size_bytes=None,
            hash_verify=False, hash_expected="", hash_status="not-requested", hash_message="", actor="fixture-admin")

    def start(case_id, path, output=folder):
        return local.post(f"/api/cases/{case_id}/runs", json={
            "evidence_citation_id": evidence_of(case_id, path)["citation_id"], "mode": "fraud", "output_dir": str(output), "wait": True})

    first = start(OWN, damaged)
    assert first.status_code == 202 and first.json()["run"]["status"] == "failed", first.text
    assert store.get(first.json()["run"]["run_id"]).error_type != "OutputFolderRefused"
    count = len(store.list())
    for refused in (start(OTHER, raw[OTHER].parent),
                    local.post("/api/runs", json={"root": str(raw[OTHER].parent), "mode": "fraud", "output_dir": str(folder), "wait": True})):
        assert refused.status_code == 409 and "다른 출력 폴더" in refused.json()["detail"], refused.text
    assert len(store.list()) == count

    second = start(OWN, good)
    assert second.status_code == 202 and second.json()["run"]["status"] == "completed", second.text
    run_id = second.json()["run"]["run_id"]
    reader = client_for(app, "reader")
    assert reader.get(f"/api/runs/{run_id}/summary").status_code == 200
    assert run_id in {row["run_id"] for row in reader.get("/api/runs").json()["runs"]}
    # WHY: a link that names other evidence than the run read does not vouch for what is in the folder.
    with intake.connect() as connection:
        connection.execute("UPDATE processing_snapshot SET snapshot_json = replace(snapshot_json, 'damaged.E01', 'forced.E01')")
    assert reader.get(f"/api/runs/{run_id}/summary").status_code == 403


def test_the_run_list_resolves_each_folder_once(fixture, monkeypatch, tmp_path):
    runs, raw, _, _, app, _ = fixture
    store = app.state.case_workspace._store
    for number in range(40):
        _same_folder_job(store, f"extra-{number}", root=raw[OTHER].parent, output=tmp_path / f"extra-{number}", status="completed")
    resolved = []
    monkeypatch.setattr(case_access, "path_keys", lambda value: resolved.append(value) or path_keys(value))
    assert client_for(app, "reader").get("/api/runs").status_code == 200
    assert len(resolved) == len(set(resolved)) <= 2 * (40 + len(runs))


def test_an_analysis_row_never_opens_the_evidence_of_another_case(fixture, monkeypatch):
    runs, raw, _, _, app, _ = fixture
    store = app.state.case_workspace._store
    foreign = raw[OTHER]
    folder = store.get(runs[OWN]).output_dir() / "analyses" / "planted"
    folder.mkdir(parents=True)
    (folder / "analysis.json").write_text(json.dumps({
        "analysis_id": "planted", "kind": "vsc-compare", "status": "completed", "row_count": 1,
        "options": {"snapshot_root": str(foreign.parent)},
    }), encoding="utf-8")
    (folder / "rows.jsonl").write_text(json.dumps({"path": str(foreign)}) + "\n", encoding="utf-8")
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_ROOTS", str(foreign.parent.parent))
    response = client_for(app, "reader").get(
        f"/api/runs/{runs[OWN]}/source-text",
        params={"path": str(foreign), "analysis_id": "planted", "locator": "/rows/0"},
    )
    assert response.status_code == 403


def test_official_csv_permission_is_checked_again_for_each_request(fixture):
    runs, _, _, local, app, grants = fixture
    path = f"/api/runs/{runs[OWN]}/export-permission"
    assert local.get(path).status_code == 204
    assert client_for(app, "reader").get(path).status_code == 403
    exporter = client_for(app, "exporter")
    assert exporter.get(path).status_code == 204
    grants.write_text('{"cases":{}}', encoding="utf-8")
    assert exporter.get(path).status_code == 403
