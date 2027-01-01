"""What someone wrote into a case file never makes this PC delete, write, copy or open a file outside the folder that the case was taken into."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app.analyses.runner import ANALYSIS_RUNNER, kind_registry
from rapidtriage.api.app.runops.selection_export import remove_interrupted_copies
from rapidtriage.core.local_paths import ANALYSIS_ROOTS_ENV
from rapidtriage.core.moved_run import output_locator
from rapidtriage.core.run.pipeline import run_triage_mode
from rapidtriage.core.run.profiles import OutputFolderRefused
from rapidtriage.core.run_summary_file import RECEIVED_KEY
from rapidtriage.core.submission import indicator_source_row
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_case_file_image import (  # noqa: F401 - sent is a fixture
    Sent,
    _ok,
    _tree,
    sent,
)
from tests.test_case_files import (  # noqa: F401 - pc is a fixture
    Pc,
    _changed,
    _ended,
    _import,
    pc,
)

_EVENTS = ("open", "sqlite3.connect", "shutil.", "subprocess.Popen", "os.chdir", "os.chmod", "os.link", "os.listdir", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.scandir",
           "os.symlink", "os.truncate", "os.utime")  # fmt: skip
_watched: dict[str, list[str]] = {}


def _note(event: str, arguments: tuple[object, ...]) -> None:
    if _watched and event.startswith(_EVENTS):
        for folder, seen in list(_watched.items()):
            if folder in repr(arguments).replace("\\\\", "\\"):
                seen.append(f"{event} {arguments} " + " < ".join(f"{Path(call.filename).name}:{call.lineno}" for call in traceback.extract_stack(limit=12)[-2::-1]))


sys.addaudithook(_note)


@contextmanager
def _untouched(folder: Path) -> Iterator[None]:
    """Nothing opens, lists, writes or deletes anything in ``folder``."""
    before, seen = _tree(folder), _watched.setdefault(str(folder), [])
    try:
        yield
        assert seen == []
    finally:
        del _watched[str(folder)]
    assert _tree(folder) == before


def _state(kind: str, place: str, **more: object) -> bytes:
    """A record of an analysis that names ``place`` wherever one names a folder or a file."""
    options = ("snapshot_root", "volatility_output_dir", "output_dir", "image_path", "rows_file", "directory", "source", "path", "mount_root")
    results = ("output", "manifest", "directory", "rows_path", "records_path", "download_url", "destination", "database", "path", "work", "file")
    return json.dumps({
        "version": "analysis-state-v1", "state_version": "analysis-state-v1", "analysis_id": place, "kind": kind, "label": kind, "status": "completed", "row_count": 1,
        "created_at": "2027-01-01T00:00:00+00:00", "finished_at": "2027-01-01T00:00:01+00:00", "records_path": place, "rows_path": place, "directory": place,
        "options": dict.fromkeys(options, place), "summary": dict.fromkeys(results, place), "outputs": dict.fromkeys(results, place), **more,
    }).encode()  # fmt: skip


def _row(place: str) -> bytes:
    return json.dumps({"artifact_type": "x", "path": place, "details": dict.fromkeys(("source_path", "destination", "path", "extracted_path", "snapshot_root"), place)}).encode() + b"\n"


PLACES: dict[str, Callable[[Path], str]] = {
    "absolute": str,
    "upwards": lambda place: "../" * 40 + place.as_posix().split(":", 1)[-1].lstrip("/"),
    "parent": lambda _place: "..",
}


@pytest.mark.parametrize("status", ["failed", "cancelled", "completed", "running"])
@pytest.mark.parametrize("form", PLACES)
def test_the_start_of_the_server_deletes_nothing_that_a_record_names(sent: Sent, pc: Pc, tmp_path: Path, form: str, status: str) -> None:  # noqa: F811
    mine = tmp_path / "THIS-PC"
    (mine / "work").mkdir(parents=True)
    (mine / "work" / "evidence.txt").write_bytes(b"evidence of this PC")
    record = _state("selection-export", PLACES[form](mine), status=status, _owner={"pid": 999_999_999, "boot_id": 1, "heartbeat_at": 1.0})
    there = pc("receiver")
    with _untouched(mine):
        [run_id] = _import(there, _changed(sent.path, tmp_path / "bad.rapidcase", lambda files: files.update({
            "runs/1/analyses/evil/analysis.json": record, "runs/1/analyses/other/analysis.terminal.json": record, "runs/1/work/a.txt": b"evidence", "runs/1/analyses/evil/work/a.txt": b"copy",
        })))["result"]["run_ids"]  # fmt: skip
        again = pc("receiver")
    run = again.store.get(run_id).output_dir()  # type: ignore[attr-defined]
    assert (run / "work" / "a.txt").is_file() and not (run / "analyses" / "evil" / "work").exists()
    named = {state["analysis_id"] for state in ANALYSIS_RUNNER.list_states(run)}
    assert "evil" in named and ("other" in named or status == "running")


def test_a_link_in_the_place_of_an_analysis_is_not_followed(tmp_path: Path) -> None:
    mine, run = tmp_path / "THIS-PC", tmp_path / "run"
    for folder in (mine / "linked", run / "analyses" / "a", run / "analyses" / "b"):
        (folder / "work").mkdir(parents=True)
        (folder / "analysis.json").write_bytes(_state("selection-export", "x", status="failed"))
        (folder / "work" / "evidence.txt").write_bytes(b"x")
    shutil.rmtree(run / "analyses" / "b" / "work")
    try:
        os.symlink(mine / "linked", run / "analyses" / "linked", target_is_directory=True)
        os.symlink(mine / "linked" / "work", run / "analyses" / "b" / "work", target_is_directory=True)
    except OSError:
        pytest.skip("no symbolic links on this account")
    before = _tree(mine)
    assert remove_interrupted_copies(run) == []
    assert _tree(mine) == before and not (run / "analyses" / "a" / "work").exists()


def _finished(client: TestClient, run_id: str) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        states = _ok(client.get(f"/api/runs/{run_id}/analyses"))["analyses"]
        if not any(state["status"] in ("queued", "running") for state in states) and not any(job.status in ("queued", "running") for job in client.store.list()):  # type: ignore[attr-defined]
            return
        time.sleep(0.05)
    raise AssertionError("work goes on")


BODIES: tuple[dict, ...] = (
    {}, {"query": "invoice"}, {"include_all": True}, {"rebuild": True}, {"resume": True}, {"text": "x", "author": "a"}, {"action": "pause"}, {"action": "cancel_all"},
    {"source": "files", "pointer": "/candidates/0", "include_in_report": True, "review_status": "relevant"},
)  # fmt: skip


def _use_everything(client: TestClient, case_id: str, run_id: str, wanted: list[str], folder: Path) -> int:
    """Ask every route of the run, with the paths ``wanted`` (the first is their folder) and the ids that the case file names; the number of answers that were given."""
    given = 0
    paths = client.app.openapi()["paths"]  # type: ignore[attr-defined]
    analyses = [state["analysis_id"] for state in _ok(client.get(f"/api/runs/{run_id}/analyses"))["analyses"]]
    names = {"analysis_id": analyses, "export_id": analyses, "table": ["people", "devices", "paths", "attachments", "credentials", "urls"], "format_name": ["md", "html", "pdf", "docx"], "name": ["x"], "citation_id": ["x"],
             "output_name": list(client.store.get(run_id).summary["outputs"])}  # type: ignore[attr-defined]  # fmt: skip

    def asked(method: str, url: str, **more: object) -> None:
        nonlocal given
        given += client.request(method, url, **more).status_code < 300

    own = {path: methods for path, methods in paths.items() if path.startswith("/api/runs/{run_id}")}
    for path, methods in own.items():
        names_in = path.removeprefix("/api/runs/{run_id}")
        key = names_in.partition("{")[2].partition("}")[0]
        for value in names[key] if key else [""]:
            url = path.replace("{run_id}", run_id).replace("{" + key + "}", value)
            if "get" in methods:
                asked("GET", url)
                if "source" in path:
                    for place in wanted:
                        asked("GET", url, params={"path": place, "offset": 0, "length": 16})
                        asked("GET", url, params={"path": place, "offset": 0, "length": 16, "analysis_id": analyses[0], "locator": "/rows/0"})
            for body in (BODIES[:1] if key else BODIES) if "post" in methods else ():
                asked("POST", url, json=body)
    for kind in kind_registry():
        for options in ({}, {"snapshot_root": wanted[0]}, {"mode": "incremental"}):
            asked("POST", f"/api/runs/{run_id}/analyses", json={"kind": kind, "options": options})
            _finished(client, run_id)
    picked = [{"collection": "files", "locator": f"/candidates/{number}"} for number in range(5)] + [{"collection": "analysis", "kind": kind, "locator": "/rows/0"} for kind in analyses[:3]]
    for rows in (picked[:5], picked[5:]):
        for copies in (False, True):
            asked("POST", f"/api/runs/{run_id}/selection-export", json={"rows": rows, "format": "json", "include_files": copies})
            _finished(client, run_id)
    asked("POST", f"/api/runs/{run_id}/extract", json={"rows": [{"path": place} for place in wanted]})
    asked("POST", f"/api/runs/{run_id}/extract", json={"rows": [{"path": row["path"]} for row in _ok(client.get(f"/api/runs/{run_id}/files"))["candidates"][:5]]})
    asked("POST", f"/api/cases/{case_id}/file", json={"path": str(folder / "next.rapidcase"), "images": True})
    while _ok(client.get("/api/case-files/current"))["move"]["status"] == "running":
        time.sleep(0.05)
    return given


@pytest.mark.parametrize("named", ["evidence", "results", "records"])
def test_no_use_of_a_received_run_reaches_what_its_records_name(sent: Sent, pc: Pc, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, named: str) -> None:  # noqa: F811
    """Every record of the run names files of this PC that are really there, in the places where it named its own evidence or its own results.

    ``records``: the summary still names the folder of the run, and only the other records name another one."""
    mine = tmp_path / "roots" / "THIS-PC"
    theirs = sent.run / "_disk_image" / "filesystem" if named == "evidence" else sent.run
    shutil.copytree(theirs, mine)
    (mine / "work").mkdir(exist_ok=True)
    (mine / "work" / "private.txt").write_bytes(b"PRIVATE-TEXT")
    monkeypatch.setenv(ANALYSIS_ROOTS_ENV, str(tmp_path / "roots"))
    before = json.dumps(str(theirs), ensure_ascii=False)[1:-1].encode()
    after = json.dumps(str(mine), ensure_ascii=False)[1:-1].encode()
    changed = []

    def point_out(files: dict[str, bytes]) -> None:
        for name, data in files.items():
            if name.startswith("runs/1/") and "/_disk_image/filesystem/" not in name and (named != "records" or "run-summary" not in name) and name.endswith((".json", ".jsonl", ".md", ".csv")) and before in data:
                files[name] = data.replace(before, after)
                changed.append(name)
        for number, kind in enumerate(kind_registry()):
            place = str(mine / "work" / "private.txt") if number % 2 else str(mine)
            files[f"runs/1/analyses/evil-{number}/analysis.json"] = _state(kind, place, status="completed" if number % 3 else "failed")
            files[f"runs/1/analyses/evil-{number}/rows.jsonl"] = _row(place)
            files[f"runs/1/analyses/evil-{number}/summary.json"] = json.dumps({"status": "completed", "generated_at": "2027", "tables": {}, "output": place}).encode()

    there = pc("receiver")
    (tmp_path / "usb").mkdir()
    wanted = [str(mine), *(str(path) for path in sorted(mine.rglob("*"))[:12])]
    with _untouched(mine):
        result = _import(there, _changed(sent.path, tmp_path / "bad.rapidcase", point_out))["result"]
        [run_id] = result["run_ids"]
        assert len(changed) > 5
        assert _use_everything(there, result["case_id"], run_id, wanted, tmp_path / "usb") > 100
        again = pc("receiver")
        _ok(again.get(f"/api/runs/{run_id}"))
        again.delete(f"/api/runs/{run_id}")
        again.delete(f"/api/cases/{result['case_id']}")
    assert not any(b"PRIVATE-TEXT" in path.read_bytes() for path in Path(result["folder"]).rglob("*") if path.is_file() and "analyses/evil" not in path.as_posix())


def test_no_run_goes_on_from_the_records_of_a_received_run(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    result = _import(there, sent.path)["result"]
    folder = Path(result["folder"]) / "runs" / "1"
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "a.txt").write_text("invoice", encoding="utf-8")
    before = _tree(folder)
    for more in ({"resume": True}, {"overwrite": True}):
        answer = there.post("/api/runs", json={"root": str(evidence), "mode": "fraud", "output_dir": str(folder), **more})
        assert answer.status_code == 422 and "다른 PC에서 받은" in answer.json()["detail"]
        with pytest.raises(OutputFolderRefused, match="다른 PC에서 받은"):
            run_triage_mode(evidence, mode="fraud", output_dir=folder, **more)
    assert _tree(folder) == before


def test_a_bookmark_made_after_the_case_came_in_goes_along_when_it_is_sent_on(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    second, third = pc("second"), pc("third")
    came = _import(second, sent.path)["result"]
    body = {"source": "files", "pointer": "/candidates/1", "note": "받은 뒤에 표시함", "review_status": "relevant", "include_in_report": True}
    _ok(second.post(f"/api/runs/{came['run_ids'][0]}/bookmarks", json=body))
    (tmp_path / "usb").mkdir()
    _ok(second.post(f"/api/cases/{came['case_id']}/file", json={"path": str(tmp_path / "usb" / "next.rapidcase"), "images": False}))
    last = _import(third, _ended(second))["result"]  # type: ignore[arg-type]
    run_id = last["run_ids"][0]
    [mark] = [item for item in _ok(third.get(f"/api/runs/{run_id}/case"))["case"]["bookmarks"] if item["note"] == "받은 뒤에 표시함"]
    assert Path(mark["reference"]["file"]) == Path(last["folder"]) / "runs" / "1" / "rapidtriage-files.json"
    listed = _ok(third.get(f"/api/runs/{run_id}/submission-manifest"))
    assert "받은 뒤에 표시함" in [item["note"] for item in listed["items"]]


def test_a_change_of_a_bookmark_that_came_along_is_made_on_that_bookmark(sent: Sent, pc: Pc) -> None:  # noqa: F811
    there = pc("receiver")
    url = f"/api/runs/{_import(there, sent.path)['result']['run_ids'][0]}"
    [came] = _ok(there.get(f"{url}/case"))["case"]["bookmarks"]
    _ok(there.post(f"{url}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "note": "고친 메모", "review_status": "not-relevant", "include_in_report": True}))
    [now] = _ok(there.get(f"{url}/case"))["case"]["bookmarks"]
    assert (now["bookmark_id"], now["note"], now["review"]["status"]) == (came["bookmark_id"], "고친 메모", "not-relevant")
    assert len(now["review_history"]) == len(came["review_history"]) + 1


def test_of_two_bookmarks_of_one_row_the_one_made_here_is_changed(sent: Sent, pc: Pc) -> None:  # noqa: F811
    """Earlier versions made a second bookmark when one that came along was changed."""
    there = pc("receiver")
    url = f"/api/runs/{_import(there, sent.path)['result']['run_ids'][0]}"
    body = {"source": "files", "pointer": "/candidates/0", "review_status": "not-relevant", "include_in_report": True}
    path = Path(_ok(there.get(f"{url}/case"))["case_path"])
    [came] = json.loads(path.read_text(encoding="utf-8"))["bookmarks"]
    _ok(there.post(f"{url}/bookmarks", json={**body, "note": "여기서 만듦"}))
    case = json.loads(path.read_text(encoding="utf-8"))
    case["bookmarks"] = [came, {**case["bookmarks"][0], "bookmark_id": "made-here"}]
    path.write_text(json.dumps(case), encoding="utf-8")
    _ok(there.post(f"{url}/bookmarks", json={**body, "note": "다시 고침"}))
    now = json.loads(path.read_text(encoding="utf-8"))["bookmarks"]
    assert [(item["bookmark_id"], item["note"]) for item in now] == [(came["bookmark_id"], came["note"]), ("made-here", "다시 고침")]


@pytest.mark.parametrize("name", ["D:secret.json", "rapidtriage-files.json:stream"])
def test_a_name_with_a_colon_names_no_output(tmp_path: Path, name: str) -> None:
    summary = {RECEIVED_KEY: True, "output_dir": str(tmp_path), "outputs": {"files": str(tmp_path / "rapidtriage-files.json")}}
    for recorded in (name, f"C:\\run\\{name}", f"/run/{name}"):
        assert ":" not in output_locator(summary)(recorded).removeprefix(str(tmp_path))
    if (tmp_path / name).parent == tmp_path:
        (tmp_path / name).write_text("{}", encoding="utf-8")
    assert indicator_source_row({"file": str(tmp_path / "rapidtriage-indicators.json")}, {"output_path": name, "pointer": "/candidates/0"})["file"] == ""
