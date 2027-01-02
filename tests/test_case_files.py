"""A case goes to another PC as one file and is the same case there; a file that someone made to do harm is not taken in."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import struct
import threading
import zipfile
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.analyses.scope import RunScope
from rapidtriage.api.app.helpers import allowed_source_roots, run_source_filter
from rapidtriage.core.case_package import (
    PackageError,
    PackageStopped,
    contents,
    image_notes,
    inspect_package,
    plan_export,
    recorded_parts,
    unpack_package,
    write_package,
)
from rapidtriage.core.case_package.contents import name_problem
from rapidtriage.core.case_package.databases import database_problem
from rapidtriage.core.case_package.send import (
    FAT32_LIMIT,
    RunToSend,
)
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.jobs.records import RunJob, RunRequest
from rapidtriage.core.moved_run import (
    E01_STAGE_STATUS_NAME,
    evidence_locator,
    opened_place,
)
from rapidtriage.core.report_evidence import evidence_facts, source_parts
from rapidtriage.core.run_summary_file import (
    PATHS_THERE_KEY,
    RECEIVED_KEY,
    confine_imported_output_dir,
    confine_received_run,
    confined_place,
)
from rapidtriage.core.search_fts import resolve_run_case_db
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "rapidtriage-test-token"
Pc = Callable[[str], TestClient]


@contextmanager
def pcs(base: Path, environment: pytest.MonkeyPatch) -> Iterator[Pc]:
    """A client of the console on the PC with the given name; each has its own cases, runs and documents."""
    opened: list[tuple[TestClient, RunJobStore]] = []

    def start(name: str) -> TestClient:
        home = base / name
        (home / "results").mkdir(parents=True, exist_ok=True)
        environment.setenv("RAPIDTRIAGE_CASES_DB", str(home / "cases.db"))
        store = RunJobStore(state_path=home / "runs.json")
        client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        client.__enter__()
        client.home, client.store = home, store  # type: ignore[attr-defined]
        opened.append((client, store))
        return client

    yield start
    for client, store in opened:
        client.__exit__(None, None, None)
        store._executor.shutdown()


@pytest.fixture
def pc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Pc]:
    with pcs(tmp_path, monkeypatch) as start:
        yield start


@pytest.fixture
def sent(pc: Pc, tmp_path: Path) -> tuple[TestClient, str, str, Path]:
    return _sending(pc, tmp_path)


@pytest.fixture(scope="module")
def given(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Path]:
    """The case file of :func:`sent`, made once for the tests that only receive it."""
    base = tmp_path_factory.mktemp("sending")
    with pytest.MonkeyPatch.context() as environment, pcs(base, environment) as start:
        yield _sending(start, base)[3]


def _sending(pc: Pc, tmp_path: Path) -> tuple[TestClient, str, str, Path]:
    """``(the sending PC, case id, run id, the case file)``."""
    here = pc("sender")
    evidence = tmp_path / "evidence" / "Users" / "kim"
    evidence.mkdir(parents=True)
    (evidence / "비자금 내역.txt").write_text("비자금 invoice 010-0000-0000", encoding="utf-8")
    case = here.post("/api/cases", json={"case_number": "2026-형제-1", "name": "첫 사건", "examiner": "김검사"}).json()["case"]
    item = here.post(f"/api/cases/{case['case_id']}/evidence", json={"path": str(tmp_path / "evidence"), "source_type": "folder", "evidence_number": "1"}).json()["evidence"]
    made = here.post(f"/api/cases/{case['case_id']}/runs", json={"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(tmp_path / "run"), "wait": True})
    assert made.json()["run"]["status"] == "completed", made.text
    run_id = made.json()["run"]["run_id"]
    here.post(f"/api/cases/{case['case_id']}/notes", json={"text": "확인할 것", "author": "김검사"})
    opened = here.get(f"/api/runs/{run_id}/review-counts").json()
    verdict = {"database": opened["database"], "case_id": opened["case_id"], "run_id": run_id, "status": "relevant", "note": "판정 이유"}
    judged = here.post("/api/case-db/review-batch", json={**verdict, "targets": [{"collection": "files", "locator": "/candidates/0"}]})
    assert judged.status_code == 200, judged.text
    marked = here.post(f"/api/runs/{run_id}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "note": "중요한 파일", "review_status": "relevant", "include_in_report": True})
    assert marked.status_code == 200, marked.text
    here.post("/api/cases", json={"case_number": "다른 사건", "name": "남의 이름"})
    target = tmp_path / "usb"
    target.mkdir()
    started = here.post(f"/api/cases/{case['case_id']}/file", json={"path": str(target / "사건"), "actor": "김검사"})
    assert started.status_code == 202, started.text
    return here, case["case_id"], run_id, _ended(here)


def _ended(client: TestClient, status: str = "completed") -> object:
    for thread in threading.enumerate():
        if thread.name == "rapidtriage-case-file":
            thread.join(60)
    move = client.get("/api/case-files/current").json()["move"]
    assert move["status"] == status, move
    return Path(move["result"]["path"]) if move.get("result", {}).get("path") else move


def _import(client: TestClient, path: Path, status: str = "completed", **more: str) -> dict:
    answer = client.post("/api/case-files/import", json={"path": str(path), "folder": str(client.home / "results"), **more})  # type: ignore[attr-defined]
    assert answer.status_code == 202, answer.text
    return _ended(client, status)  # type: ignore[return-value]


def _changed(source: Path, target: Path, change: Callable[[dict[str, bytes]], None], *, manifest: Callable[[dict], None] = lambda _m: None) -> Path:
    """The case file after someone changed its content and wrote fitting hashes."""
    with zipfile.ZipFile(source) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    head = json.loads(files.pop("rapidcase.json"))
    change(files)
    head["files"] = [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in files.items()]
    manifest(head)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("rapidcase.json", json.dumps(head))
        for name, data in files.items():
            archive.writestr(name, data)
    return target


def _nothing_left(client: TestClient) -> bool:
    return client.get("/api/cases").json()["cases"] == [] and list((client.home / "results").iterdir()) == []  # type: ignore[attr-defined]


def test_a_case_file_of_format_1_is_still_received(sent: tuple[TestClient, str, str, Path], pc: Pc, tmp_path: Path) -> None:
    path = _changed(sent[3], tmp_path / "earlier.rapidcase", lambda _files: None, manifest=lambda head: head.update(format=1))
    assert _import(pc("receiver"), path)["result"]["runs"] == 1


def test_the_case_is_the_same_on_the_other_pc(sent: tuple[TestClient, str, str, Path], pc: Pc, tmp_path: Path) -> None:
    here, case_id, run_id, path = sent
    assert path.name == "사건.rapidcase"
    assert [entry.name for entry in path.parent.iterdir()] == [path.name]
    result = here.get("/api/case-files/current").json()["move"]["result"]
    assert result["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    with zipfile.ZipFile(path) as archive:
        names, text = archive.namelist(), archive.read("case.json").decode("utf-8")
        assert archive.testzip() is None
        manifest = json.loads(archive.read(names[0]))
    assert (names[0], manifest["format"], len(manifest["files"])) == ("rapidcase.json", 2, len(names) - 1)
    assert "남의 이름" not in text and TOKEN not in text
    assert not any(name.endswith((".lock", "-wal", "-shm", ".tmp")) for name in names)

    there = pc("receiver")
    seen = there.post("/api/case-files/inspect", json={"path": str(path)}).json()
    assert (seen["case_number"], seen["actor"], seen["runs"], seen["evidence"], seen["same_number"]) == ("2026-형제-1", "김검사", 1, 1, False)
    move = _import(there, path, expected_sha256=result["sha256"].upper())["result"]
    case = there.get(f"/api/cases/{move['case_id']}").json()["case"]
    assert (case["case_number"], case["name"], case["examiner"]) == ("2026-형제-1", "첫 사건", "김검사")
    assert [note["text"] for note in there.get(f"/api/cases/{move['case_id']}/notes").json()["notes"]] == ["확인할 것"]
    evidence = there.get(f"/api/cases/{move['case_id']}/evidence").json()["evidence"][0]
    assert (evidence["evidence_number"], evidence["path"]) == ("1", "")
    received = there.get(f"/api/cases/{move['case_id']}/runs").json()["runs"][0]["run_id"]
    for part in ("files", "docs", "timeline", "artifacts"):
        ours, theirs = (client.get(f"/api/runs/{run}/{part}").json() for client, run in ((here, run_id), (there, received)))
        assert {key: value for key, value in theirs.items() if isinstance(value, int)} == {key: value for key, value in ours.items() if isinstance(value, int)}, part
    ours, theirs = (client.get(f"/api/runs/{run}/docs").json() for client, run in ((here, run_id), (there, received)))
    assert "비자금 내역.txt" in json.dumps(theirs, ensure_ascii=False) and len(json.dumps(ours)) > 100

    ours, theirs = (client.get(f"/api/runs/{run}/review-counts").json() for client, run in ((here, run_id), (there, received)))
    for name in ("by_status", "case_json", "report_candidates"):
        assert ours[name] == theirs[name], name
    assert sum(ours["by_status"].values()) == ours["case_json"]["bookmarks"] == 1 and "판정 이유" in there.get(f"/api/runs/{received}/review-map").text

    again = _import(there, path)["result"]
    assert again["case_number"] == "2026-형제-1 (가져옴)"
    # WHY: evidence: the folder that was processed is on this PC too, but only the examiner names it as the evidence.
    original = str(tmp_path / "evidence" / "Users" / "kim" / "비자금 내역.txt")
    assert there.get(f"/api/runs/{received}/source-preview", params={"path": original}).status_code in (403, 404)
    place = there.post(f"/api/cases/{move['case_id']}/evidence/{evidence['citation_id']}/place", json={"path": str(tmp_path / "evidence")})
    assert place.json()["evidence"]["path"] == str(tmp_path / "evidence")


@pytest.mark.parametrize("as_moved", [False, True])
def test_a_received_run_reaches_no_file_of_this_pc(given: Path, pc: Pc, tmp_path: Path, as_moved: bool) -> None:
    secret = tmp_path / "this-pc"
    secret.mkdir()
    (secret / "private.txt").write_text("이 PC의 파일", encoding="utf-8")

    def point_out(files: dict[str, bytes]) -> None:
        name = "runs/1/rapidtriage-run-summary.json"
        summary = json.loads(files[name])
        for key in ("root", "scan_scope_root"):
            summary[key] = str(secret)
        summary["source"] = {**(summary.get("source") or {}), "analysis_root": str(secret), "stage_dir": str(secret), "source_path": str(secret / "private.txt")}
        if as_moved:
            summary["output_dir"] = str(tmp_path)
            files[f"runs/1/{E01_STAGE_STATUS_NAME}"] = json.dumps({"extract_dir": str(secret / "other")}).encode()
        else:
            summary["outputs"] = {**summary["outputs"], "docs": str(secret / "private.txt")}
        files[name] = json.dumps(summary).encode("utf-8")
        files["runs/1/rapidtriage-received.json"] = b"{}"

    there = pc("receiver")
    case_id = _import(there, _changed(given, tmp_path / "bad.rapidcase", point_out))["result"]["case_id"]
    run_id = there.get(f"/api/cases/{case_id}/runs").json()["runs"][0]["run_id"]

    def reaches() -> list[str]:
        found = []
        for route in ("source-preview", "source-file", "source-text", "source-hex-range", "source-metadata", "source-document-look"):
            answer = there.get(f"/api/runs/{run_id}/{route}", params={"path": str(secret / "private.txt"), "offset": 0, "length": 16})
            if answer.status_code == 200:
                found.append(route)
        if there.get(f"/api/runs/{run_id}/outputs/docs/file").status_code == 200:
            found.append("outputs")
        return found

    assert reaches() == []
    if as_moved:
        return
    # WHY: provenance: the pairs of paths are only words for the report; no reader of the summary takes a place from them.
    shown = there.get(f"/api/runs/{run_id}/summary").json()
    assert str(secret) not in json.dumps({**shown, PATHS_THERE_KEY: None}, ensure_ascii=False).replace("\\\\", "\\")
    # WHY: evidence: the same after the console was started again, and when someone opens the folder as a finished run.
    folder = there.store.get(run_id).output_dir()  # type: ignore[attr-defined]
    again = RunJobStore(state_path=there.home / "runs.json")  # type: ignore[attr-defined]
    try:
        for job in (again.get(run_id), RunJobStore().import_completed_run(folder)):
            assert job.received_sha256
            assert str(secret) not in json.dumps([{**job.summary, PATHS_THERE_KEY: None}, job.request.to_dict()], ensure_ascii=False).replace("\\\\", "\\")
    finally:
        again._executor.shutdown()


@pytest.mark.parametrize("name", ["../out.txt", "/abs.txt", "C:/x.txt", "runs/1/a:b", "runs/1/NUL.txt", "runs/1/end. ", "runs/1/end.", "runs\\1\\x", "a//b", "./a", "runs/1/" + "x" * 256, "runs/1/a\x07", "other/x", "runs/x", "runs/0/x", "images/1/a/b", "case.json/x"])
def test_a_name_that_leads_elsewhere_is_not_unpacked(given: Path, pc: Pc, tmp_path: Path, name: str) -> None:
    assert name_problem(name)
    there = pc("receiver")
    bad = _changed(given, tmp_path / "bad.rapidcase", lambda files: files.update({name: b"x"}))
    assert there.post("/api/case-files/inspect", json={"path": str(bad)}).status_code == 422
    _import(there, bad, "failed")
    assert _nothing_left(there)


def test_what_does_not_fit_its_manifest_is_not_taken_in(given: Path, pc: Pc, tmp_path: Path) -> None:
    there, path = pc("receiver"), given
    data = bytearray(path.read_bytes())
    flipped = tmp_path / "flipped.rapidcase"
    data[len(data) // 2] ^= 0xFF
    flipped.write_bytes(data)
    cut = tmp_path / "cut.rapidcase"
    cut.write_bytes(path.read_bytes()[:-5_000])

    def wrong_hash(head: dict) -> None:
        head["files"][3]["sha256"] = "0" * 64

    def unlisted(head: dict) -> None:
        head["files"].pop()

    bad = [
        flipped, cut,
        _changed(path, tmp_path / "hash.rapidcase", lambda _files: None, manifest=wrong_hash),
        _changed(path, tmp_path / "unlisted.rapidcase", lambda _files: None, manifest=unlisted),
        _changed(path, tmp_path / "case.rapidcase", lambda files: files.update({"runs/1/A.txt": b"1", "runs/1/a.TXT": b"2"})),
        _changed(path, tmp_path / "folder.rapidcase", lambda files: files.update({"runs/1/x": b"1", "runs/1/x/y": b"2"})),
        _changed(path, tmp_path / "newer.rapidcase", lambda _files: None, manifest=lambda head: head.update(format=3)),
    ]  # fmt: skip
    for each in bad:
        _import(there, each, "failed")
        assert _nothing_left(there), each.name
    assert "업데이트" in there.get("/api/case-files/current").json()["move"]["error"]
    assert "SHA-256" in _import(there, path, "failed", expected_sha256="0" * 64)["error"]
    assert _nothing_left(there)


def test_a_database_with_a_program_of_someone_else_is_not_opened(given: Path, pc: Pc, tmp_path: Path) -> None:
    name = "runs/1/rapidtriage-case.db"
    with zipfile.ZipFile(given) as archive:
        archive.extract(name, tmp_path / "db")
    path = tmp_path / "db" / name
    assert database_problem(path) == ""
    original = path.read_bytes()
    for sql in (
        "CREATE TRIGGER x AFTER INSERT ON review_mark BEGIN DELETE FROM review_mark; END",
        "CREATE VIEW extra AS SELECT 1",
        "CREATE TRIGGER audit_event_no_change BEFORE UPDATE ON audit_event BEGIN SELECT RAISE(ABORT, 'x'); DELETE FROM artifact; END",
    ):
        path.write_bytes(original)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute(sql)
            connection.commit()
        assert database_problem(path)
    there = pc("receiver")
    changed = path.read_bytes()
    _import(there, _changed(given, tmp_path / "bad.rapidcase", lambda files: files.update({name: changed})), "failed")
    assert _nothing_left(there)


def test_a_file_that_grows_beyond_its_place_is_refused(given: Path, pc: Pc, tmp_path: Path) -> None:
    bomb = _changed(given, tmp_path / "bomb.rapidcase", lambda files: files.update({"runs/1/zeros": b"\0" * 5_000_000}))
    data = bytearray(bomb.read_bytes())
    at = data.rfind(b"PK\x01\x02", 0, data.rfind(b"runs/1/zeros"))
    struct.pack_into("<I", data, at + 24, 100)
    lying = tmp_path / "lying.rapidcase"
    lying.write_bytes(data)
    there = pc("receiver")
    _import(there, lying, "failed")
    assert _nothing_left(there)


def test_the_file_is_not_written_beside_the_evidence_or_into_results(sent: tuple[TestClient, str, str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here, case_id, _run_id, path = sent
    for folder in (tmp_path / "evidence", tmp_path / "evidence" / "Users", tmp_path / "run"):
        answer = here.post(f"/api/cases/{case_id}/file", json={"path": str(folder / "x.rapidcase")})
        assert answer.status_code == 422, folder
    assert here.post(f"/api/cases/{case_id}/file", json={"path": str(path)}).status_code == 409
    monkeypatch.setattr("rapidtriage.api.app.case_moves.drive_file_system", lambda _path: "FAT32")
    monkeypatch.setattr("rapidtriage.core.case_package.send.ExportPlan.size", property(lambda _plan: FAT32_LIMIT + 1))
    assert "FAT32" in here.post(f"/api/cases/{case_id}/file", json={"path": str(path.with_name("b.rapidcase"))}).json()["detail"]


def test_the_audit_of_both_pcs_names_the_file(sent: tuple[TestClient, str, str, Path], pc: Pc) -> None:
    here, case_id, _run_id, path = sent
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    there = pc("receiver")
    received = _import(there, path)["result"]["case_id"]
    for client, case, action, key in ((here, case_id, "case.exported", "sha256"), (there, received, "case.received", "case_file_sha256")):
        with closing(sqlite3.connect(client.home / "cases.db")) as connection:  # type: ignore[attr-defined]
            params = json.loads(connection.execute("SELECT params_json FROM audit_event WHERE case_id = ? AND action = ?", (case, action)).fetchone()[0])
        assert params[key] == digest


def test_image_list_must_account_for_each_part_once(given: Path, tmp_path: Path) -> None:
    def add_parts(files: dict[str, bytes]) -> None:
        files.update({"images/1/disk.001": b"one", "images/1/disk.002": b"two"})

    def checked(change: Callable[[dict], None]) -> dict:
        def amend(head: dict) -> None:
            head["images"] = [{"path": "images/1/disk.001", "parts": ["disk.001", "disk.002"], "evidence": head["runs"][0]["evidence"]}]
            change(head)

        return inspect_package(_changed(given, tmp_path / "split.rapidcase", add_parts, manifest=amend))

    assert checked(lambda head: head["images"][0].pop("parts"))["images"] == 1
    assert checked(lambda head: head.update(evidence=9999))["evidence"] == 1
    for change in (
        lambda head: head["images"].clear(),
        lambda head: head["images"].append(head["images"][0]),
        lambda head: head["images"][0]["parts"].pop(),
        lambda head: head["images"][0].update(path="images/1/disk.002"),
        lambda head: head["images"][0].update(path="images/1/disk.002", parts=["disk.002", "disk.001"]),
        lambda head: head["images"][0].update(evidence="unknown"),
    ):
        with pytest.raises(PackageError):
            checked(change)


@pytest.mark.parametrize("extra", [None, {}, {"citation_id": ""}])
def test_inspection_does_not_count_an_unnamed_or_repeated_evidence_row(given: Path, tmp_path: Path, extra: dict | None) -> None:
    def change(files: dict[str, bytes]) -> None:
        rows = json.loads(files["case.json"])
        rows["evidence"].append(rows["evidence"][0] if extra is None else extra)
        files["case.json"] = json.dumps(rows).encode()

    with pytest.raises(PackageError):
        inspect_package(_changed(given, tmp_path / "bad.rapidcase", change))


def test_the_original_image_goes_along_when_asked(pc: Pc, tmp_path: Path) -> None:
    here, image = pc("sender"), tmp_path / "evidence" / "disk.dd"
    image.parent.mkdir()
    image.write_bytes(bytes(range(256)) * 16)
    (tmp_path / "usb").mkdir()
    case = here.post("/api/cases", json={"case_number": "이미지"}).json()["case"]["case_id"]
    added = here.post(f"/api/cases/{case}/evidence", json={"path": str(image), "source_type": "raw", "evidence_number": "1"})
    assert added.status_code == 201, added.text
    path = tmp_path / "usb" / "a.rapidcase"
    assert here.post(f"/api/cases/{case}/file", json={"path": str(path), "images": True}).status_code == 202
    _ended(here)
    there = pc("receiver")
    received = _import(there, path)["result"]["case_id"]
    placed = Path(there.get(f"/api/cases/{received}/evidence").json()["evidence"][0]["path"])
    assert placed.is_relative_to(there.home / "results")  # type: ignore[attr-defined]
    assert placed.read_bytes() == image.read_bytes()


def test_an_image_file_that_changed_since_the_processing_is_named() -> None:
    now, then = (hashlib.sha256(data).hexdigest() for data in (b"now", b"then"))
    parts = {"disk.dd": (3, now), "disk.002": (3, now)}

    def notes(*recorded: dict[str, object]) -> list[str]:
        rows = [{"path": rf"D:\evidence\{name}", **row} for name, row in zip(("DISK.dd", "disk.002"), recorded, strict=False)]
        return image_notes(parts, recorded_parts({"source": {"source_integrity": rows}}))

    assert notes({"sha256": now}, {"sha256": now}) == []
    assert notes({"sha256": now}, {"sha256": then}) == ["disk.002: 처리할 때와 SHA-256이 다름"]
    assert notes({"size": 4}, {"sha256": now}) == ["disk.dd: 처리할 때와 크기가 다름"]
    [unknown] = notes()
    assert unknown.startswith("disk.dd 외 1개") and "확인하지 못함" in unknown


def test_a_stopped_export_and_import_leave_nothing(given: Path, pc: Pc, tmp_path: Path) -> None:
    stopped = threading.Event()
    stopped.set()
    folder = tmp_path / "empty"
    folder.mkdir()
    plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [], [], extracted=True)
    with pytest.raises(PackageStopped):
        write_package(plan, folder / "a.rapidcase", actor="", created_at="", progress=lambda *_a: None, cancelled=stopped)
    with pytest.raises(PackageStopped):
        unpack_package(given, folder / "case", expected_sha256="", progress=lambda *_a: None, cancelled=stopped)
    assert list(folder.iterdir()) == []


def test_an_export_that_is_cancelled_halfway_leaves_nothing(tmp_path: Path) -> None:
    run, target = tmp_path / "run", tmp_path / "usb"
    run.mkdir()
    target.mkdir()
    (run / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
    for number in range(200):
        (run / f"{number:03}.txt").write_text(f"{number}" * 100, encoding="utf-8")
    plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [RunToSend("r", run, "E-1")], [], extracted=True)
    cancelled, seen = threading.Event(), []

    def progress(phase: str, done: int, total: int) -> None:
        seen.append((phase, done, total))
        if len(seen) == 100:
            cancelled.set()

    with pytest.raises(PackageStopped):
        write_package(plan, target / "a.rapidcase", actor="", created_at="", progress=progress, cancelled=cancelled)
    assert len(seen) == 100 and list(target.iterdir()) == []
    shutil.rmtree(run)
    assert [done for _phase, done, _total in seen] == sorted(done for _phase, done, _total in seen) and seen[-1][1] <= seen[-1][2]


IMAGES = {"four parts": [r"D:\a\image.E01"], "one name twice": [r"D:\a\image.E01", r"E:\b\image.E01"]}


@pytest.mark.parametrize("images", IMAGES.values(), ids=IMAGES)
def test_the_report_counts_the_image_files_as_it_did_there(sent: tuple[TestClient, str, str, Path], pc: Pc, tmp_path: Path, images: list[str]) -> None:
    crafted: dict[str, dict] = {}

    def with_images(files: dict[str, bytes]) -> None:
        summary, audit = (json.loads(files[f"runs/1/{name}"]) for name in ("rapidtriage-run-summary.json", "rapidtriage-run-audit.json"))
        parts = [{"path": path, "size": 5_000_000_000 + at, "sha256": hashlib.sha256(path.encode()).hexdigest()} for at, path in enumerate(images)]
        summary["source"] = {"type": "e01", "source_path": images[0], "source_integrity": parts if len(parts) > 1 else parts[0]}
        audit.setdefault("provenance", {})["input_files"] = [{"label": "image-source", **part} for part in parts]
        if len(images) == 1:
            segments = [{"path": images[0][:-1] + str(at), "size": 5_000_000_000} for at in range(1, 5)]
            e01 = json.dumps({"segment_set_profile": {"segments": segments}})
            files["runs/1/rapidtriage-e01.json"] = e01.encode()
            (tmp_path / "run" / "rapidtriage-e01.json").write_text(e01, encoding="utf-8")
            summary["outputs"]["e01"] = str(tmp_path / "run" / "rapidtriage-e01.json")
        crafted.update(summary=summary, audit=audit)
        files["runs/1/rapidtriage-run-summary.json"] = json.dumps(summary).encode()
        files["runs/1/rapidtriage-run-audit.json"] = json.dumps(audit).encode()

    def told(client: TestClient, case_id: str) -> tuple[dict[str, str], str]:
        run_id = client.get(f"/api/cases/{case_id}/runs").json()["runs"][0]["run_id"]
        made = client.post(f"/api/runs/{run_id}/case-report", json={})
        assert made.status_code == 200, made.text
        lines = client.get(f"/api/runs/{run_id}/case-report/file/md").text.splitlines()
        rows = dict(line.strip("| ").split(" | ", 1) for line in lines if line.startswith("| ") and " | " in line.strip("| "))
        summary = client.store.get(run_id).summary  # type: ignore[attr-defined]
        assert source_parts(summary, crafted["audit"]) == source_parts(crafted["summary"], crafted["audit"])
        return {name: rows[name] for name in wanted}, rows["증거 원본"]

    here, sent_case, run_id, _path = sent
    # WHY: evidence: the file that the case has marked for the report lies in the evidence folder, which does not go along.
    unmarked = {"source": "files", "pointer": "/candidates/0", "review_status": "relevant", "include_in_report": False}
    assert here.post(f"/api/runs/{run_id}/bookmarks", json=unmarked).status_code == 200
    assert here.post(f"/api/cases/{sent_case}/file", json={"path": str(tmp_path / "usb" / "plain.rapidcase")}).status_code == 202
    package = _changed(_ended(here), tmp_path / "images.rapidcase", with_images)  # type: ignore[arg-type]
    wanted = {name: text for name, text in evidence_facts(crafted["summary"], crafted["audit"]) if name in ("종류", "크기") or name.startswith("SHA-256")}
    assert f"파일 {4 if len(images) == 1 else 2}개" in wanted["종류"]
    there = pc("receiver")
    case_id = _import(there, package)["result"]["case_id"]
    facts, place = told(there, case_id)
    assert facts == wanted
    assert all(path in place for path in images) and "이 PC에 없음" in place and "원본 없음" not in place

    again = tmp_path / "usb" / "again.rapidcase"
    assert there.post(f"/api/cases/{case_id}/file", json={"path": str(again)}).status_code == 202
    _ended(there)
    third = pc("third")
    assert told(third, _import(third, again)["result"]["case_id"]) == (facts, place)

    found = tmp_path / "evidence"
    citation = there.get(f"/api/cases/{case_id}/evidence").json()["evidence"][0]["citation_id"]
    placed = there.post(f"/api/cases/{case_id}/evidence/{citation}/place", json={"path": str(found)})
    assert placed.status_code == 200, placed.text
    facts, place = told(there, case_id)
    assert facts == wanted
    assert str(found) in place and "이 PC에 없음" not in place and all(path in place for path in images)


PLACE_FORMS: dict[str, Callable[[Path], object]] = {
    "home": lambda _here: "~",
    "parent": lambda _here: "..",
    "here": lambda _here: ".",
    "blank before": lambda here: f"  {here}",
    "tab before": lambda here: f"\t{here}",
    "variable": lambda _here: "%USERPROFILE%",
    "share": lambda here: f"\\\\127.0.0.1\\{str(here)[0]}$\\{str(here)[3:]}",
    "long": lambda here: f"\\\\?\\{here}",
    "drive only": lambda here: f"{str(here)[0]}:.",
    "url": lambda here: Path(here).as_uri(),
    "plain": str,
    "list": lambda here: [str(here)],
    "stream": lambda here: f"{here}\\private.txt:more",
    "dots inside": lambda here: f"{here.parent}\\x\\..\\{here.name}",
}
PLACES = ("root", "scan_scope_root", "analysis_root", "stage_dir", "source_path", "integrity")


def _name_everywhere(summary: dict, place: object, named: tuple[str, ...] = PLACES) -> dict:
    source = dict(summary.get("source") or {})
    for key in named:
        if key in ("root", "scan_scope_root"):
            summary[key] = place
        elif key == "integrity":
            source["source_integrity"] = [{"path": place, "size": 7}]
        else:
            source[key] = place
    return {**summary, "source": source}


@pytest.fixture
def private(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A folder of this PC that is the home, the working folder and the folder above it for one or the other form of a path."""
    folder = tmp_path / "private"
    (folder / "work").mkdir(parents=True)
    for place in (folder, folder / "work"):
        (place / "private.txt").write_text("PRIVATE-TEXT", encoding="utf-8")
    monkeypatch.setenv("USERPROFILE", str(folder))
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.chdir(folder / "work")
    return folder


@pytest.mark.parametrize("named", [*[(place,) for place in PLACES], PLACES], ids=[*PLACES, "all"])
def test_no_form_of_a_path_lets_a_received_run_out_of_its_folder(private: Path, tmp_path: Path, named: tuple[str, ...]) -> None:
    folder = tmp_path / "received"
    folder.mkdir()
    for form, made in PLACE_FORMS.items():
        for recorded_dir in (r"D:\\there\\run", str(private.parent), "", "~", ".."):
            summary = _name_everywhere({"output_dir": recorded_dir, "outputs": {}}, made(private), named)
            confine_imported_output_dir(summary, folder)
            confine_received_run(summary)
            again = json.loads(json.dumps(summary))
            confine_received_run(again)
            assert again == summary
            scope = RunScope(None, "r", RunJob("r", RunRequest(root="", mode="", output_dir=str(folder)), "completed", summary=summary), summary, folder)  # type: ignore[arg-type]
            opened = [*allowed_source_roots(summary, job=None), *scope.input_roots(), scope.source_path(), scope.scan_root(), opened_place(summary, str(summary["root"]))]
            assert all(place is None or place.resolve().is_relative_to(folder) for place in opened), (form, recorded_dir, opened)
            # WHY: evidence: a reader of rows asks for the place first; a path below the folder that the summary claims is then one of this run.
            row = str(private / "private.txt")
            assert not run_source_filter(summary)(row) or Path(evidence_locator(summary)(row)).is_relative_to(folder), form  # type: ignore[misc]


@pytest.mark.parametrize("form", PLACE_FORMS)
def test_no_route_gives_a_file_of_this_pc_for_a_received_run(given: Path, pc: Pc, tmp_path: Path, private: Path, form: str) -> None:
    place = PLACE_FORMS[form](private)

    def name_places(files: dict[str, bytes]) -> None:
        name = "runs/1/rapidtriage-run-summary.json"
        files[name] = json.dumps(_name_everywhere(json.loads(files[name]), place)).encode()

    there = pc("receiver")
    case_id = _import(there, _changed(given, tmp_path / "bad.rapidcase", name_places))["result"]["case_id"]
    run_id = there.get(f"/api/cases/{case_id}/runs").json()["runs"][0]["run_id"]
    wanted = [str(private / "private.txt"), str(private / "work" / "private.txt"), f"{place}/private.txt", f"{place}\\private.txt", "private.txt", "work/private.txt", "~/private.txt"]

    def refused(client: TestClient) -> None:
        for route in ("source-preview", "source-file", "source-text", "source-hex-range", "source-metadata", "source-document-look", "source-thumbnail"):
            for path in wanted:
                answer = client.get(f"/api/runs/{run_id}/{route}", params={"path": path, "offset": 0, "length": 16})
                assert answer.status_code != 200 and "PRIVATE-TEXT" not in answer.text, (route, path)
        job = client.store.get(run_id)  # type: ignore[attr-defined]
        assert Path(job.request.root).resolve().is_relative_to(job.output_dir().resolve())

    refused(there)
    refused(pc("receiver"))


def test_every_database_that_the_program_opens_as_its_own_is_looked_at(given: Path, pc: Pc, tmp_path: Path) -> None:
    database = tmp_path / "made.db"
    with closing(sqlite3.connect(database)) as connection:
        connection.executescript("CREATE TABLE a(x); CREATE TRIGGER t AFTER INSERT ON a BEGIN DELETE FROM a; END;")
    there = pc("receiver")
    for number, inside in enumerate(("rapidtriage-search.db", "RapidTriage-Other.DB", "Search/History.sqlite")):
        bad = _changed(given, tmp_path / f"{number}.rapidcase", lambda files, inside=inside: files.update({f"runs/1/{inside}": database.read_bytes()}))
        assert "만들지 않은" in _import(there, bad, "failed")["error"]
    for number, beside in enumerate(("rapidtriage-case.db-wal", "rapidtriage-none.db-journal")):
        wal = _changed(given, tmp_path / f"wal{number}.rapidcase", lambda files, beside=beside: files.update({f"runs/1/{beside}": b"x"}))
        assert "변경 기록" in _import(there, wal, "failed")["error"]
    assert _nothing_left(there)

    def copy_of_evidence(files: dict[str, bytes]) -> None:
        name = "runs/1/rapidtriage-run-summary.json"
        summary = json.loads(files[name])
        # WHY: evidence: the PC that was examined may have had Rapid on it, and its files are evidence under any name.
        files["runs/1/files-extract/rapidtriage-case.db"] = database.read_bytes()
        files["runs/1/files-extract/rapidtriage-case.db-wal"] = b"x"
        summary["outputs"]["case_db"] = str(Path(summary["output_dir"]) / "files-extract" / "rapidtriage-case.db")
        files[name] = json.dumps(summary).encode()

    result = _import(there, _changed(given, tmp_path / "evidence.rapidcase", copy_of_evidence))["result"]
    summary = there.store.get(result["run_ids"][0]).summary  # type: ignore[attr-defined]
    assert "case_db" not in summary["outputs"] and resolve_run_case_db(summary).parent.name == "1"


def test_copies_of_evidence_go_along_byte_for_byte_and_nothing_is_dropped_in_silence(tmp_path: Path) -> None:
    run = tmp_path / "run"
    (run / "files-extract").mkdir(parents=True)
    (run / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
    evidence = {"files-extract/a.tmp": b"1", "files-extract/b.part": b"2", "files-extract/c.lock": b"3", "unknown/d.tmp": b"4"}
    own = [".rapidtriage-run.lock", "rapidtriage-files.json.tmp", f".rapidtriage-docs.json.{'a' * 32}.tmp", f".{'b' * 12}.part",
           "rapidtriage-timeline-events.tmp.sqlite3", "rapidtriage-timeline-events.tmp.sqlite3-journal",
           "rapidtriage-search.db.building", "rapidtriage-search.db.building-journal"]  # fmt: skip
    (run / "unknown").mkdir()
    for name, data in [*evidence.items(), *((name, b"x") for name in own)]:
        (run / name).write_bytes(data)
    database = run / "files-extract" / "History"
    writer = sqlite3.connect(database)
    writer.executescript("PRAGMA journal_mode=WAL; CREATE TABLE a(x); INSERT INTO a VALUES (1);")
    for suffix in ("", "-wal"):
        evidence[f"files-extract/History{suffix}"] = Path(f"{database}{suffix}").read_bytes()
    try:
        plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [RunToSend("r", run, "E-1")], [], extracted=True)
        write_package(plan, tmp_path / "a.rapidcase", actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())
    finally:
        writer.close()
    with zipfile.ZipFile(tmp_path / "a.rapidcase") as archive:
        names = set(archive.namelist())
        assert {name: archive.read(f"runs/1/{name}") for name in evidence} == evidence
    assert not any(f"runs/1/{name}" in names for name in own)


def test_a_folder_that_cannot_be_removed_is_named(given: Path, pc: Pc, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    there = pc("receiver")
    monkeypatch.setattr(contents.shutil, "rmtree", lambda *_a, **_k: None)
    bad = _changed(given, tmp_path / "x.rapidcase", lambda files: files.update({"runs/1/rapidtriage-case.db-wal": b"x"}))
    error = _import(there, bad, "failed")["error"]
    assert "직접 지우세요" in error and str(there.home / "results") in error  # type: ignore[attr-defined]


def test_deep_files_are_removed_again_after_a_failure(tmp_path: Path) -> None:
    folder = tmp_path / "made"
    deep = folder.joinpath(*["d" * 60] * 6)
    os.makedirs(contents.long_path(deep))
    with open(contents.long_path(deep / "evidence.bin"), "wb") as stream:
        stream.write(b"x")
    contents.remove_folder(folder)
    assert not folder.exists()


def test_the_place_of_an_image_can_be_corrected_and_its_recorded_size_stays(sent: tuple[TestClient, str, str, Path], pc: Pc, tmp_path: Path) -> None:
    def an_image(files: dict[str, bytes]) -> None:
        case = json.loads(files["case.json"])
        case["evidence"][0].update(source_type="raw", size_bytes=2_048)
        files["case.json"] = json.dumps(case).encode()

    there = pc("receiver")
    package = _changed(sent[3], tmp_path / "i.rapidcase", an_image)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    spaced = " ".join(digest[at : at + 8] for at in range(0, 64, 8))
    case_id = _import(there, package, expected_sha256=spaced)["result"]["case_id"]
    item = there.get(f"/api/cases/{case_id}/evidence").json()["evidence"][0]
    wrong, right = tmp_path / "wrong.dd", tmp_path / "right.dd"
    wrong.write_bytes(b"\0" * 4_096)
    right.write_bytes(b"\0" * 2_048)
    url = f"/api/cases/{case_id}/evidence/{item['citation_id']}/place"
    answer = there.post(url, json={"path": str(wrong)})
    assert answer.status_code == 409 and "2,048" in answer.json()["detail"] and "4,096" in answer.json()["detail"]
    assert there.get(f"/api/cases/{case_id}/evidence").json()["evidence"][0]["path"] == ""
    for path, confirmed in ((wrong, True), (right, False)):
        placed = there.post(url, json={"path": str(path), "confirmed": confirmed})
        assert placed.status_code == 200 and (placed.json()["evidence"]["path"], placed.json()["evidence"]["size_bytes"]) == (str(path), 2_048), placed.text
    here, own_case = sent[0], sent[1]
    own = here.get(f"/api/cases/{own_case}/evidence").json()["evidence"][0]["citation_id"]
    assert here.post(f"/api/cases/{own_case}/evidence/{own}/place", json={"path": str(right)}).status_code == 422
    with closing(sqlite3.connect(there.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        kept = [json.loads(row[0]) for row in connection.execute("SELECT params_json FROM audit_event WHERE action = 'evidence.located' ORDER BY rowid")]
    assert [(row["path"], row["path_before"], row["size_recorded"]) for row in kept] == [(str(wrong), "", 2_048), (str(right), str(wrong), 2_048)]


def test_marked_files_of_folder_evidence_are_named_on_both_pcs(sent: tuple[TestClient, str, str, Path], pc: Pc) -> None:
    here, case_id, _run_id, path = sent
    assert here.get(f"/api/cases/{case_id}/file").json()["folder_report_items"] >= 1
    there = pc("receiver")
    received = _import(there, path)["result"]["run_ids"][0]
    answer = there.post(f"/api/runs/{received}/case-report", json={})
    assert answer.status_code == 409 and "보낸 PC에서 만드세요" in answer.json()["detail"]


def test_a_complete_case_file_is_no_failure_when_a_folder_stays(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(contents.shutil, "rmtree", lambda *_a, **_k: None)
    plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [], [], extracted=True)
    target = tmp_path / "a.rapidcase"
    result = write_package(plan, target, actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())
    left = next(entry for entry in tmp_path.iterdir() if entry.is_dir())
    assert result["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert len(result["notes"]) == 1 and str(left) in result["notes"][0]  # type: ignore[arg-type, index]


def test_a_received_run_without_a_folder_opens_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    summary = {RECEIVED_KEY: True, "output_dir": ""}
    assert confined_place(summary, tmp_path / "x") != tmp_path / "x"
    assert allowed_source_roots(summary, job=None) == []
