"""What is not taken in or written out of a case file, what a stop in the middle leaves, and what a received case says of itself."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import sqlite3
import threading
import zipfile
from collections.abc import Callable, Iterator
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.core.case_db.schema import apply_schema
from rapidtriage.core.case_package import (
    PackageError,
    plan_export,
    receive,
    send,
    write_package,
)
from rapidtriage.core.case_package.contents import NamesInUse, left_out
from rapidtriage.core.case_package.databases import database_problem
from rapidtriage.core.case_package.send import RunToSend
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_case_files import (  # noqa: F401 - pc is a fixture
    Pc,
    _changed,
    _ended,
    _import,
    _nothing_left,
    pc,
    pcs,
)

Sent = tuple[TestClient, str, str, Path]


@pytest.fixture(scope="module")
def sent(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Sent]:
    """``(the sending PC, case id, run id, the case file)``, made once."""
    base = tmp_path_factory.mktemp("sending")
    with pytest.MonkeyPatch.context() as environment, pcs(base, environment) as start:
        here, evidence = start("sender"), base / "evidence"
        evidence.mkdir()
        (evidence / "invoice.txt").write_text("invoice", encoding="utf-8")
        case = here.post("/api/cases", json={"case_number": "1", "name": "사건"}).json()["case"]["case_id"]
        item = here.post(f"/api/cases/{case}/evidence", json={"path": str(evidence), "source_type": "folder", "evidence_number": "1"}).json()["evidence"]
        made = here.post(f"/api/cases/{case}/runs", json={"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(base / "run"), "wait": True}).json()["run"]
        assert made["status"] == "completed", made
        (base / "usb").mkdir()
        assert here.post(f"/api/cases/{case}/file", json={"path": str(base / "usb" / "a.rapidcase")}).status_code == 202
        yield here, case, made["run_id"], _ended(here)  # type: ignore[misc]


def _case(change: Callable[[dict], None]) -> Callable[[dict[str, bytes]], None]:
    """Change the rows of the case in a case file."""

    def changed(files: dict[str, bytes]) -> None:
        rows = json.loads(files["case.json"])
        change(rows)
        files["case.json"] = json.dumps(rows).encode()

    return changed


def _refused(there: TestClient, path: Path) -> str:
    """The reason; neither a case, a run nor a file of it stays."""
    error = _import(there, path, "failed")["error"]
    assert _nothing_left(there) and there.store.list() == []  # type: ignore[attr-defined]
    return error


def _usb(tmp_path: Path) -> Path:
    folder = tmp_path / "usb"
    folder.mkdir()
    return folder


def _plan(tmp_path: Path, files: dict[str, bytes] | None = None) -> send.ExportPlan:
    run = tmp_path / "run"
    run.mkdir()
    (run / "rapidtriage-run-summary.json").write_text("{}", encoding="utf-8")
    for name, data in (files or {}).items():
        (run / name).write_bytes(data)
    return plan_export({"case": {"case_number": "1"}, "evidence": []}, [RunToSend("r", run, "E-1")], [], extracted=True)


def _write(plan: send.ExportPlan, target: Path) -> dict[str, object]:
    return write_package(plan, target, actor="", created_at="", progress=lambda *_a: None, cancelled=threading.Event())


@pytest.mark.parametrize("extracted", [True, False])
def test_progress_counts_the_snapshot_with_committed_wal_pages(tmp_path: Path, extracted: bool) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "rapidtriage-run-summary.json").write_bytes(b"{}")
    db = run / "rapidtriage-case.db"
    target = _usb(tmp_path) / "a.rapidcase"
    seen = []
    with closing(sqlite3.connect(db)) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        apply_schema(connection)
        connection.commit()
        plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [RunToSend("r", run, "E-1")], [], extracted=extracted)
        write_package(plan, target, actor="", created_at="", progress=lambda _, done, total: seen.append((done, total)), cancelled=threading.Event())
        with zipfile.ZipFile(target) as archive:
            assert archive.getinfo("runs/1/rapidtriage-case.db").file_size > db.stat().st_size
    assert all(done <= total for done, total in seen)
    assert seen[-1][0] == seen[-1][1]


def test_export_preserves_files_on_both_sides_of_the_read_limit(tmp_path: Path) -> None:
    files = {f"a-{n}.bin": b"x" * n for n in (0, 1, send.CHUNK - 1, send.CHUNK, send.CHUNK + 1)}
    target = _usb(tmp_path) / "a.rapidcase"
    _write(_plan(tmp_path, files), target)
    with zipfile.ZipFile(target) as archive:
        for name, data in files.items():
            assert archive.read(f"runs/1/{name}") == data


def test_a_small_file_growing_after_its_first_read_is_refused(tmp_path: Path) -> None:
    plan = _plan(tmp_path, {"a.bin": b"a"})
    usb = _usb(tmp_path)

    def grow(_phase: str, done: int, _total: int) -> None:
        if done == 1:
            (tmp_path / "run" / "a.bin").write_bytes(b"ab")

    with pytest.raises(PackageError, match="a.bin"):
        write_package(plan, usb / "a.rapidcase", actor="", created_at="", progress=grow, cancelled=threading.Event())
    assert list(usb.iterdir()) == []


@pytest.mark.parametrize("extracted", [True, False])
def test_a_same_size_change_after_planning_cannot_keep_the_old_file_time(tmp_path: Path, extracted: bool) -> None:
    source = tmp_path / "run" / "preview.json"
    plan = _plan(tmp_path, {"preview.json": b'{"bounded_preview_hex":"aa"}'})
    plan.extracted = extracted
    source.write_bytes(b'{"bounded_preview_hex":"bb"}')
    os.utime(source, (1_700_000_000,) * 2)
    usb = _usb(tmp_path)
    with pytest.raises(PackageError, match="preview.json"):
        _write(plan, usb / "changed.rapidcase")
    assert list(usb.iterdir()) == []


def test_an_export_cannot_publish_after_its_run_loses_the_folder(sent: Sent, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here, case_id, run_id, _path = sent
    usb = _usb(tmp_path)
    job = here.store.get(run_id)  # type: ignore[attr-defined]
    original = send._Package.finish

    def takeover(package, manifest):
        monkeypatch.setattr(job, "superseded_by", "replacement")
        original(package, manifest)

    monkeypatch.setattr(send._Package, "finish", takeover)
    assert here.post(f"/api/cases/{case_id}/file", json={"path": str(usb / "changed.rapidcase")}).status_code == 202
    assert run_id in _ended(here, "failed")["error"]  # type: ignore[index]
    assert list(usb.iterdir()) == []


def test_a_same_size_rewrite_during_export_does_not_mix_versions(tmp_path: Path) -> None:
    source, usb = tmp_path / "run" / "a.bin", _usb(tmp_path)
    plan = _plan(tmp_path, {"a.bin": b"A" * (2 * send.CHUNK)})

    def rewrite(_phase: str, done: int, _total: int) -> None:
        if done == send.CHUNK:
            source.write_bytes(b"B" * (2 * send.CHUNK))
            os.utime(source, (1_700_000_000,) * 2)

    with pytest.raises(PackageError, match="a.bin"):
        write_package(plan, usb / "a.rapidcase", actor="", created_at="", progress=rewrite, cancelled=threading.Event())
    assert source.read_bytes() == b"B" * (2 * send.CHUNK)
    assert list(usb.iterdir()) == []


def test_entries_that_share_their_bytes_are_refused(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    data = os.urandom(300_000)
    path = _changed(sent[3], tmp_path / "plain.rapidcase", lambda files: files.update({f"runs/1/{number}": data for number in range(9)}))
    with zipfile.ZipFile(path) as source, zipfile.ZipFile(tmp_path / "shared.rapidcase", "w") as target:
        for info in source.infolist():
            if not info.filename.startswith("runs/1/") or not info.filename[7:].isdecimal() or info.filename == "runs/1/0":
                target.writestr(info.filename, source.read(info))
        first = target.getinfo("runs/1/0")
        for number in range(1, 9):
            again = zipfile.ZipInfo(f"runs/1/{number}")
            for key in ("header_offset", "compress_size", "file_size", "CRC", "compress_type"):
                setattr(again, key, getattr(first, key))
            target.filelist.append(again)
            target.NameToInfo[again.filename] = again
    assert _refused(pc("receiver"), tmp_path / "shared.rapidcase")


def test_a_list_that_would_fill_the_memory_is_not_read(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    big = _changed(sent[3], tmp_path / "big.rapidcase", lambda _files: None, manifest=lambda head: head.update(actor="x" * 9 * 1024**2))
    assert big.stat().st_size < 2 * 1024**2
    assert "너무 큽니다" in _refused(pc("receiver"), big)


@pytest.mark.parametrize("version", [0, -1, True, "1", None, 1.0])
def test_a_format_that_no_rapid_wrote_is_refused(sent: Sent, pc: Pc, tmp_path: Path, version: object) -> None:  # noqa: F811
    path = _changed(sent[3], tmp_path / "x.rapidcase", lambda _files: None, manifest=lambda head: head.update(format=version))
    assert "만든 사건 파일이 아닙니다" in _refused(pc("receiver"), path)


def test_names_that_are_one_name_on_windows_do_not_stand_side_by_side() -> None:
    names = NamesInUse()
    assert [names.take(name) for name in ("runs/1/Ä/b", "runs/1/Ä/c")] == ["", ""]
    assert all(names.take(name) for name in ("runs/1/ä/d", "runs/1/Ä/B", "runs/1/Ä", "runs/1/Ä/b/c", "RUNS/1/x"))


def _unlisted_run(head: dict) -> None:
    head["runs"] = []


def _run_twice(head: dict) -> None:
    head["runs"] *= 2


def _run_elsewhere(head: dict) -> None:
    head["runs"][0]["folder"] = "runs/1/../1"


def _image_that_is_not_there(head: dict) -> None:
    head["images"] = [{"evidence": head["runs"][0]["evidence"], "path": "images/1/a.dd"}]


def _run_of_no_evidence(head: dict) -> None:
    head["runs"][0]["evidence"] = "E-none"


@pytest.mark.parametrize("change", [_unlisted_run, _run_twice, _run_elsewhere, _image_that_is_not_there, _run_of_no_evidence])
def test_a_list_that_does_not_fit_the_files_adds_nothing(sent: Sent, pc: Pc, tmp_path: Path, change: Callable[[dict], None]) -> None:  # noqa: F811
    assert _refused(pc("receiver"), _changed(sent[3], tmp_path / "x.rapidcase", lambda _files: None, manifest=change))


def test_rows_of_the_case_are_taken_whole_or_not_at_all(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    for number, change in enumerate((
        lambda rows: rows["evidence"].append(rows["evidence"][0]), lambda rows: rows["evidence"][0].pop("citation_id"),
        lambda rows: rows["notes"].append("x"), lambda rows: rows["notes"].append({"id": 1, "text": "x" * 1_000_001}),
    )):  # fmt: skip
        assert _refused(there, _changed(sent[3], tmp_path / f"{number}.rapidcase", _case(change)))

    text = "긴 메모 " * 50_000

    def long_note(rows: dict) -> None:
        rows["notes"] = [{"id": 7, "author": "가", "text": text, "created_at": "2026-01-01T00:00:00+00:00"}, {"id": 8, "text": "깨진 \ud800 글자"}]
        rows["note_history"] = [{"id": 1, "note_id": 7, "action": "created", "actor": "가", "at": "2026-01-01T00:00:00+00:00", "text": text}]

    case = _import(there, _changed(sent[3], tmp_path / "long.rapidcase", _case(long_note)))["result"]["case_id"]
    notes = there.get(f"/api/cases/{case}/notes").json()
    assert sorted(note["text"] for note in notes["notes"]) == ["긴 메모 " * 50_000, "깨진 %ud800 글자"]
    [event] = notes["history"]
    assert event["note_id"] == next(note["id"] for note in notes["notes"] if note["author"] == "가")


def test_a_full_drive_leaves_nothing_on_either_pc(sent: Sent, pc: Pc, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    here, case_id, _run_id, path = sent
    usb, there, opened = _usb(tmp_path), pc("receiver"), []

    def full(*arguments: object, **more: object) -> object:
        opened.append(arguments[0])
        if len(opened) > 20:
            raise OSError(errno.ENOSPC, "No space left on device")
        return open(*arguments, **more)  # type: ignore[call-overload]

    monkeypatch.setattr(receive, "open", full, raising=False)
    assert "가득 찼습니다" in _refused(there, path) and len(opened) == 21

    def fails(*_arguments: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(send._Package, "finish", fails)
    assert here.post(f"/api/cases/{case_id}/file", json={"path": str(usb / "b.rapidcase")}).status_code == 202
    assert "가득 찼습니다" in _ended(here, "failed")["error"] and list(usb.iterdir()) == []  # type: ignore[index]


def test_no_case_file_stays_without_an_entry_in_the_audit(sent: Sent, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    here, case_id, _run_id, _path = sent
    usb = _usb(tmp_path)

    def locked(*_arguments: object, **_more: object) -> None:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(type(here.app.state.case_workspace.intake), "record", locked)  # type: ignore[attr-defined]
    assert here.post(f"/api/cases/{case_id}/file", json={"path": str(usb / "b.rapidcase")}).status_code == 202
    _ended(here, "failed")
    assert list(usb.iterdir()) == []


@pytest.mark.parametrize("recorded", [False, True])
def test_a_file_that_was_named_just_before_a_stop_gets_its_entry_in_the_audit(pc: Pc, tmp_path: Path, recorded: bool) -> None:  # noqa: F811
    here, usb = pc("sender"), _usb(tmp_path)
    case = here.post("/api/cases", json={"case_number": "1"}).json()["case"]["case_id"]
    journal = here.home / "rapidtriage-case-file.json"  # type: ignore[attr-defined]
    moves, kept = type(here.app.state.case_moves), []  # type: ignore[attr-defined]
    with pytest.MonkeyPatch.context() as patched:
        # WHY: provenance: the PC stops between the name of the complete file and its entry, or right after the entry.
        patched.setattr(moves, "_forget_folder", lambda _self: kept.append(journal.read_bytes()))
        assert here.post(f"/api/cases/{case}/file", json={"path": str(usb / "a.rapidcase")}).status_code == 202
        made = _ended(here)
    with closing(sqlite3.connect(here.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        if not recorded:
            connection.execute("DROP TRIGGER audit_event_no_delete")
            connection.execute("DELETE FROM audit_event WHERE action = 'case.exported'")
            connection.commit()
    journal.write_bytes(kept[0])
    again = pc("sender")
    error = _ended(again, "failed")["error"]  # type: ignore[index]
    digest = hashlib.sha256(made.read_bytes()).hexdigest()  # type: ignore[attr-defined]
    assert digest in error and list(usb.iterdir()) == [made] and not journal.exists()
    with closing(sqlite3.connect(again.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        [row] = connection.execute("SELECT params_json FROM audit_event WHERE action = 'case.exported'").fetchall()
    assert json.loads(row[0])["sha256"] == digest


def test_a_different_file_of_the_same_size_is_not_recorded_as_exported(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here = pc("sender")
    case = here.post("/api/cases", json={"case_number": "1"}).json()["case"]["case_id"]
    target = _usb(tmp_path) / "a.rapidcase"
    target.write_bytes(b"other")
    digest = hashlib.sha256(b"first").hexdigest()
    leaving = {"case_id": case, "actor": "", "params": {"path": str(target), "size_bytes": 5, "sha256": digest}}
    moves = here.app.state.case_moves  # type: ignore[attr-defined]
    moves._note_folder("export", target.parent / ".rapidcase-0123456789ab", leaving)
    again = pc("sender")
    assert digest not in _ended(again, "failed")["error"]  # type: ignore[index]
    assert not moves._workspace.intake.export_recorded(case, digest)
    assert target.read_bytes() == b"other"


@pytest.mark.parametrize("with_a_run", [False, True])
def test_what_a_stop_left_behind_is_removed_at_the_next_start(sent: Sent, pc: Pc, tmp_path: Path, with_a_run: bool) -> None:  # noqa: F811
    there = pc("receiver")
    home = there.home  # type: ignore[attr-defined]
    folder = home / "results" / f"rapidtriage-received-{'a' * 12}"
    with zipfile.ZipFile(sent[3]) as archive:
        archive.extractall(folder)
    if with_a_run:
        there.store.import_completed_run(folder / "runs" / "1")  # type: ignore[attr-defined]
    journal = home / "rapidtriage-case-file.json"
    journal.write_text(json.dumps({"kind": "import", "folder": str(folder)}), encoding="utf-8")
    again = pc("receiver")
    assert "끝나지 않았습니다" in _ended(again, "failed")["error"]  # type: ignore[index]
    assert _nothing_left(again) and again.store.list() == [] and not journal.exists()  # type: ignore[attr-defined]


def test_a_finished_case_or_another_folder_is_not_taken_for_a_leftover(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    home = there.home  # type: ignore[attr-defined]
    folder = Path(_import(there, sent[3])["result"]["folder"])
    other = tmp_path / "documents"
    other.mkdir()
    for named in (folder, other):
        (home / "rapidtriage-case-file.json").write_text(json.dumps({"kind": "import", "folder": str(named)}), encoding="utf-8")
        again = pc("receiver")
        assert again.get("/api/case-files/current").json()["move"]["status"] == "idle"
        assert named.is_dir() and len(again.get("/api/cases").json()["cases"]) == 1
        assert not (home / "rapidtriage-case-file.json").exists()


def test_a_case_is_not_taken_in_among_evidence_or_results(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    evidence = tmp_path / "other evidence"
    (evidence / "deep").mkdir(parents=True)
    case = there.post("/api/cases", json={"case_number": "9"}).json()["case"]["case_id"]
    there.post(f"/api/cases/{case}/evidence", json={"path": str(evidence), "source_type": "folder", "evidence_number": "1"})
    answer = there.post("/api/case-files/import", json={"path": str(sent[3]), "folder": str(evidence / "deep")})
    assert answer.status_code == 422 and "증거" in answer.json()["detail"]
    results = _import(there, sent[3])["result"]["folder"]
    answer = there.post("/api/case-files/import", json={"path": str(sent[3]), "folder": str(Path(results) / "runs" / "1")})
    assert answer.status_code == 422 and "결과" in answer.json()["detail"]


def _case_database(path: Path, sent_file: Path, *statements: str) -> None:
    with zipfile.ZipFile(sent_file) as archive:
        path.write_bytes(archive.read("runs/1/rapidtriage-case.db"))
    with closing(sqlite3.connect(path)) as connection:
        for statement in statements:
            connection.execute(statement)
        connection.commit()


def test_a_database_that_the_other_pc_would_refuse_is_named_before_it_leaves(sent: Sent, tmp_path: Path) -> None:
    usb, database = _usb(tmp_path), tmp_path / "rapidtriage-case.db"
    _case_database(database, sent[3], "UPDATE schema_info SET value = '99' WHERE key = 'schema_version'")
    assert "더 새로운 Rapid" in database_problem(database)
    _case_database(database, sent[3], "CREATE TRIGGER x AFTER INSERT ON review_mark BEGIN DELETE FROM review_mark; END")
    for number, data in enumerate((database.read_bytes(), b"no database")):
        folder = tmp_path / str(number)
        folder.mkdir()
        plan = _plan(folder, {"rapidtriage-case.db": data})
        with pytest.raises(PackageError, match="rapidtriage-case.db"):
            _write(plan, usb / "a.rapidcase")
        assert list(usb.iterdir()) == []


def test_what_stays_behind_is_told_on_both_pcs(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    def stayed(head: dict) -> None:
        head.update(left_out=[left_out("runs/1/\udc80.txt", "글자가 깨진 이름")], left_out_count=1_234)

    path = _changed(sent[3], tmp_path / "x.rapidcase", lambda _files: None, manifest=stayed)
    there = pc("receiver")
    seen = there.post("/api/case-files/inspect", json={"path": str(path)}).json()
    assert seen["left_out"] == [{"name": "runs/1/%udc80.txt", "reason": "글자가 깨진 이름"}] and seen["left_out_count"] == 1_234
    assert seen["file_bytes"] == path.stat().st_size
    case = _import(there, path)["result"]["case_id"]
    with closing(sqlite3.connect(there.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        [row] = connection.execute("SELECT params_json FROM audit_event WHERE case_id = ? AND action = 'case.received'", (case,))
    assert json.loads(row[0])["left_out"] == 1_234


def test_a_name_without_valid_text_stays_behind_and_the_rest_goes(tmp_path: Path) -> None:
    usb, plan = _usb(tmp_path), None
    run = tmp_path / "run"
    try:
        plan = _plan(tmp_path)
        (run / "bad\udc80.txt").write_bytes(b"x")
    except (OSError, UnicodeError):
        pytest.skip("this file system takes no such name")
    plan = plan_export({"case": {"case_number": "1"}, "evidence": []}, [RunToSend("r", run, "E-1")], [], extracted=True)
    assert _write(plan, usb / "a.rapidcase")["left_out"] == [{"name": "runs/1/bad%udc80.txt", "reason": "글자가 깨진 이름"}]


@pytest.mark.skipif(os.name == "nt", reason="Windows renames, and never over another file")
def test_a_stick_without_links_gets_its_file_and_keeps_one_that_was_there(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no_links(*_arguments: object) -> None:
        raise OSError(errno.EPERM, "Operation not permitted")

    monkeypatch.setattr(send.os, "link", no_links)
    usb, plan = _usb(tmp_path), _plan(tmp_path)
    target = usb / "a.rapidcase"
    result = _write(plan, target)
    assert result["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest() and list(usb.iterdir()) == [target]
    finish = send._Package.finish

    def meanwhile(package: send._Package, manifest: bytes) -> None:
        finish(package, manifest)
        (usb / "b.rapidcase").write_bytes(b"of someone else")

    monkeypatch.setattr(send._Package, "finish", meanwhile)
    with pytest.raises(PackageError, match="같은 이름"):
        _write(plan, usb / "b.rapidcase")
    assert (usb / "b.rapidcase").read_bytes() == b"of someone else" and len(list(usb.iterdir())) == 2


def test_a_hash_of_the_other_pc_is_not_taken_for_one_of_the_file_that_is_named_here(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    digest = hashlib.sha256(b"\0" * 512).hexdigest()

    def hashed(rows: dict) -> None:
        [item] = rows["evidence"]
        item.update(source_type="raw", size_bytes=512, hash_status="matched", hash_sha256=digest, hash_expected=digest, hash_algorithm="sha256", hash_checked_at="2026-05-01T00:00:00+00:00")
        rows["evidence"].append({**item, "citation_id": "E-2", "evidence_number": "2", "hash_status": "hashing"})

    there = pc("receiver")
    case = _import(there, _changed(sent[3], tmp_path / "x.rapidcase", _case(hashed)))["result"]["case_id"]
    first, second = there.get(f"/api/cases/{case}/evidence").json()["evidence"]
    assert (first["hash_status"], first["hash_from_other_pc"], first["hash_checked_at"]) == ("matched", True, "2026-05-01T00:00:00+00:00")
    assert second["hash_status"] == "interrupted"
    image = tmp_path / "other.dd"
    image.write_bytes(b"\1" * 512)
    url = f"/api/cases/{case}/evidence/{first['citation_id']}"
    placed = there.post(f"{url}/place", json={"path": str(image)}).json()["evidence"]
    assert placed["hash_status"] == "not-requested" and "아직 해시하지 않았습니다" in placed["hash_message"] and placed["hashes"] == {"sha256": digest}
    assert there.post(f"{url}/hash").status_code < 300
    for thread in list(there.app.state.case_workspace._hash_threads.values()):  # type: ignore[attr-defined]
        thread.join(60)
    checked = there.get(f"/api/cases/{case}/evidence").json()["evidence"][0]
    assert (checked["hash_status"], checked["hash_from_other_pc"]) == ("mismatched", False)
    with closing(sqlite3.connect(there.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        [row] = connection.execute("SELECT params_json FROM audit_event WHERE action = 'evidence.located'")
    assert json.loads(row[0])["hash_before"]["hash_status"] == "matched"


def test_a_run_that_was_linked_by_force_says_so_on_the_other_pc(sent: Sent, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    def forced(rows: dict) -> None:
        [run] = rows["runs"]
        run["snapshot_json"] = json.dumps({**json.loads(run["snapshot_json"]), "forced_link": {"reason": "사유", "run_root": "D:/a", "evidence_path": "D:/b"}})

    there = pc("receiver")
    [run_id] = _import(there, _changed(sent[3], tmp_path / "x.rapidcase", _case(forced)))["result"]["run_ids"]
    snapshot = there.get(f"/api/runs/{run_id}/processing-snapshot").json()["snapshot"]
    assert snapshot["forced_link"] == {"reason": "사유", "run_root": "D:/a", "evidence_path": "D:/b"} and snapshot["origin"] == "case-file"
