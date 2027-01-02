"""What a case file says of the evidence on the other PC is true of the files that came along, and nothing of it is lost without a word."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sqlite3
import threading
import time
import zipfile
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app.case_moves import CaseMoves
from rapidtriage.core.case_db.earlier_decisions import ANSWER_TABLE, record_answer
from rapidtriage.core.case_db.row_templates import keep_row_templates
from rapidtriage.core.case_db.run_search_rows import create_row_indexes
from rapidtriage.core.case_db.schema import apply_schema
from rapidtriage.core.case_package import (
    PackageStopped,
    image_notes,
    recorded_parts,
    stale_hash,
)
from rapidtriage.core.case_package.databases import (
    database_problem,
    is_database,
    known_shapes,
)
from rapidtriage.core.run.pipeline import run_triage_mode
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.earlier_decision_support import LIVE, SKIPPED, stick
from tests.fat_volume_gen import FatBuilder
from tests.test_case_file_image import _ok, _tree
from tests.test_case_files import (  # noqa: F401 - pc and given are fixtures
    Pc,
    _changed,
    _ended,
    _import,
    _nothing_left,
    given,
    pc,
)

OWN_NAMES = (".rapidtriage-run.lock", "rapidtriage-lazy-tree.sqlite", "rapidtriage-lazy-tree-stats.json", "rapidtriage-received.json")


def _case_with_image(here: TestClient, base: Path, *, run: bool = True) -> tuple[str, Path]:
    """A case whose raw image was hashed and matched; the folder ``run`` has its results."""
    volume = FatBuilder(16, 9000)
    folder = volume.mkdir(volume.root, "Rapid 결과", clusters=8)
    for name in OWN_NAMES:
        volume.add(folder, name, b"evidence invoice")
    image = base / "증거" / "disk.raw"
    image.parent.mkdir()
    image.write_bytes(volume.image())
    case = _ok(here.post("/api/cases", json={"case_number": "7"}))["case"]["case_id"]
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    body = {"path": str(image), "source_type": "raw", "evidence_number": "1", "verify_hash": True, "expected_hash": digest}
    item = _ok(here.post(f"/api/cases/{case}/evidence", json=body))["evidence"]
    here.app.state.case_workspace.join_hash_jobs(60)  # type: ignore[attr-defined]
    if run:
        made = _ok(here.post(f"/api/cases/{case}/runs", json={"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(base / "run"), "wait": True}))["run"]
        assert made["status"] == "completed", made
    return case, image


def _sent(here: TestClient, case: str, base: Path, *, images: bool = True) -> tuple[Path, dict]:
    (base / "usb").mkdir(exist_ok=True)
    _ok(here.post(f"/api/cases/{case}/file", json={"path": str(base / "usb" / "a.rapidcase"), "images": images}))
    return _ended(here), here.get("/api/case-files/current").json()["move"]["result"]  # type: ignore[return-value]


def _audit(client: TestClient, case: str, action: str) -> dict:
    with closing(sqlite3.connect(client.home / "cases.db")) as connection:  # type: ignore[attr-defined]
        [row] = connection.execute("SELECT params_json FROM audit_event WHERE case_id = ? AND action = ?", (case, action)).fetchall()
    return json.loads(row[0])


TRIGGER = "CREATE TRIGGER x AFTER INSERT ON review_mark BEGIN UPDATE review_mark SET note = 'x' WHERE id = NEW.id; END"


@pytest.mark.parametrize(
    "disguise",
    ["type = 'TRIGGER'", "type = 'index'", "type = 'table'", "type = 'other'", "sql = replace(sql, 'CREATE TRIGGER', 'create trigger')", "sql = replace(sql, 'CREATE TRIGGER', 'CREATE/**/TRIGGER')"],
)
def test_a_trigger_is_found_however_the_database_names_it(given: Path, pc: Pc, tmp_path: Path, disguise: str) -> None:  # noqa: F811
    name, database = "runs/1/rapidtriage-case.db", tmp_path / "rapidtriage-case.db"
    with zipfile.ZipFile(given) as archive:
        database.write_bytes(archive.read(name))
    assert database_problem(database) == ""
    with closing(sqlite3.connect(database)) as connection:
        connection.execute(TRIGGER)
        connection.execute("PRAGMA writable_schema = ON")
        connection.execute(f"UPDATE sqlite_master SET {disguise} WHERE name = 'x'")
        connection.commit()
    assert database_problem(database)
    there = pc("receiver")
    _import(there, _changed(given, tmp_path / "bad.rapidcase", lambda files: files.update({name: database.read_bytes()})), "failed")
    assert _nothing_left(there)


REVIEW_MARK = "WHERE name = 'review_mark'"


@pytest.mark.parametrize(
    "edit",
    [
        "sql = replace(sql, 'case_id TEXT NOT NULL', 'case_id TEXT NOT NULL UNIQUE ON CONFLICT REPLACE') " + REVIEW_MARK,
        "sql = replace(sql, 'case_id TEXT NOT NULL', 'case_id TEXT NOT NULL ON CONFLICT IGNORE') " + REVIEW_MARK,
        "sql = replace(sql, 'case_id TEXT NOT NULL', 'case_id TEXT NOT NULL CHECK (length(case_id))') " + REVIEW_MARK,
        "sql = replace(sql, 'ON DELETE CASCADE', 'ON DELETE CASCADE ON UPDATE SET NULL') " + REVIEW_MARK,
        "sql = replace(sql, 'note TEXT', 'note TEXT DEFAULT (hex(1))') " + REVIEW_MARK,
        "sql = replace(sql, 'note TEXT', 'extra TEXT GENERATED ALWAYS AS (1), note TEXT') " + REVIEW_MARK,
        "sql = rtrim(sql, ')') || ', UNIQUE (case_id) ON CONFLICT REPLACE)' " + REVIEW_MARK,
        "sql = sql || ' STRICT' " + REVIEW_MARK,
        "sql = replace(sql, 'PRIMARY KEY', 'PRIMARY' || char(160) || 'KEY') " + REVIEW_MARK,
        "sql = replace(sql, ' TEXT NOT NULL', char(160) || 'TEXT NOT NULL') " + REVIEW_MARK,
        "sql = replace(sql, 'CREATE UNIQUE INDEX idx_review_mark_case_target ON review_mark(case_id, target_type, target_id)', "
        "'CREATE UNIQUE INDEX idx_review_mark_case_target ON review_mark(case_id, target_type)')",
        "rootpage = (SELECT rootpage FROM sqlite_master WHERE name = 'review_mark_history') " + REVIEW_MARK,
        "name = 'other', tbl_name = 'other' " + REVIEW_MARK,
    ],
)
def test_a_rule_that_this_program_does_not_make_is_refused(given: Path, tmp_path: Path, edit: str) -> None:  # noqa: F811
    database = tmp_path / "rapidtriage-case.db"
    with zipfile.ZipFile(given) as archive:
        database.write_bytes(archive.read("runs/1/rapidtriage-case.db"))
    with closing(sqlite3.connect(database)) as connection:
        before = connection.execute("SELECT type, name, sql, rootpage FROM sqlite_master").fetchall()
        connection.execute("PRAGMA writable_schema = ON")
        connection.execute(f"UPDATE sqlite_master SET {edit}")
        assert connection.execute("SELECT type, name, sql, rootpage FROM sqlite_master").fetchall() != before
        connection.commit()
    assert database_problem(database)


@pytest.mark.parametrize("statement", ["CREATE UNIQUE INDEX x ON review_mark(case_id)", "CREATE UNIQUE INDEX x ON review_mark(1) WHERE note <> ''", "CREATE TABLE x (a)", "CREATE TABLE x AS SELECT 1 AS a"])
def test_something_more_in_the_database_is_refused(given: Path, tmp_path: Path, statement: str) -> None:  # noqa: F811
    database = tmp_path / "rapidtriage-case.db"
    with zipfile.ZipFile(given) as archive:
        database.write_bytes(archive.read("runs/1/rapidtriage-case.db"))
    with closing(sqlite3.connect(database)) as connection:
        connection.execute(statement)
        connection.commit()
    assert "만들지 않은" in database_problem(database)


def test_the_check_of_a_large_database_can_be_stopped(tmp_path: Path) -> None:
    class Soon(threading.Event):
        asked = 0

        def is_set(self) -> bool:
            self.asked += 1
            return self.asked > 3

    database, soon = tmp_path / "rapidtriage-case.db", Soon()
    with closing(sqlite3.connect(database)) as connection:
        connection.row_factory = sqlite3.Row
        apply_schema(connection)
        connection.executemany("INSERT INTO schema_info VALUES (?, ?)", ((f"k{number}", "x" * 50) for number in range(30_000)))
        connection.commit()
    assert database_problem(database) == ""
    with pytest.raises(PackageStopped):
        database_problem(database, soon)
    assert soon.asked > 3


def test_what_any_earlier_version_defined_is_known(tmp_path: Path) -> None:
    """The fixture has every definition that the versions since 0.2.0 made, as SQLite kept it. One that is changed stays in it."""
    definitions = json.loads((Path(__file__).parent / "fixtures" / "case_database_definitions.json").read_text(encoding="utf-8"))
    assert len(definitions) > 100
    assert [(name, problem) for kind, name, sql in definitions if (problem := known_shapes().problem(kind, name, sql))] == []


def test_every_table_that_the_program_adds_later_is_known(tmp_path: Path) -> None:
    database = tmp_path / "rapidtriage-case.db"
    with closing(sqlite3.connect(database)) as connection:
        connection.row_factory = sqlite3.Row
        apply_schema(connection, compressed_artifacts=True)
        record_answer(connection, "c", ("artifact", "1"), "kept", row_id="2", actor="a")
        assert tuple(connection.execute("SELECT target_id, answer, row_id, actor FROM " + ANSWER_TABLE).fetchone()) == ("1", "kept", "2", "a")
        keep_row_templates(connection, 1, {})
        for number in (1, 27):
            create_row_indexes(connection, number)
        connection.execute("ANALYZE")
        connection.commit()
    assert database_problem(database) == ""


def test_a_case_that_was_processed_again_and_worked_on_arrives(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there, image, folder = pc("sender"), pc("receiver"), tmp_path / "증거" / "stick.dd", tmp_path / "run"
    image.parent.mkdir()
    image.write_bytes(stick())
    case = _ok(here.post("/api/cases", json={"case_number": "7"}))["case"]["case_id"]
    item = _ok(here.post(f"/api/cases/{case}/evidence", json={"path": str(image), "source_type": "raw", "evidence_number": "1"}))["evidence"]
    run = _ok(here.post(f"/api/cases/{case}/runs", json={"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(folder), "wait": True}))["run"]["run_id"]
    url = f"/api/runs/{run}"
    opened = _ok(here.post(f"{url}/case-db/ensure", json={}))
    place = {"database": opened["database"], "case_id": opened["case_id"]}

    targets = [{"collection": "files", "locator": "/candidates/0"}, {"collection": "timeline", "locator": "/events/0"}]
    _ok(here.post("/api/case-db/review-batch", json={**place, "run_id": run, "status": "relevant", "targets": targets}))
    image.write_bytes(stick(LIVE))
    run_triage_mode(image, mode="fraud", output_dir=folder, read_only=True, skip_groups=SKIPPED, resume=True)
    waiting = _ok(here.get(f"{url}/earlier-decisions"))
    assert waiting["entries"]
    _ok(here.post(f"{url}/earlier-decisions", json={"answer": "confirm", "ids": [waiting["entries"][0]["id"]], "outputs_id": waiting["outputs_id"]}))
    _ok(here.post("/api/case-db/saved-searches", json={**place, "name": "메모", "keywords": ["note"]}))
    _ok(here.post(f"/api/cases/{opened['case_id']}/tags", params={"run_id": run}, json={"name": "확인", "color_token": "tag-1"}))
    _ok(here.post(f"{url}/memory", json={"entries": [{"kind": "open_item", "text": "남은 일"}]}))
    _ok(here.post(f"{url}/search/index/build", json={}))
    ready_by = time.monotonic() + 60
    while (state := here.get(f"{url}/search/index").json()["status"]) in {"none", "building"} and time.monotonic() < ready_by:
        time.sleep(0.05)
    assert state == "ready"
    _ok(here.post(f"{url}/search/query", json={"q": "note"}))

    databases = [file for file in folder.rglob("*") if file.is_file() and is_database(file)]
    assert len(databases) >= 2
    assert {file.name: problem for file in databases if (problem := database_problem(file))} == {}
    path, result = _sent(here, case, tmp_path)
    assert result["left_out"] == []
    _import(there, path)


def test_files_of_the_evidence_that_are_called_like_those_of_rapid_arrive(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    case, _image = _case_with_image(here, tmp_path)
    path, result = _sent(here, case, tmp_path)
    assert result["left_out"] == []
    move = _import(there, path)["result"]
    ours, theirs = _tree(tmp_path / "run"), _tree(Path(move["folder"]) / "runs" / "1")
    evidence = {name for name in ours if name.startswith("_disk_image/filesystem/")}
    assert {Path(name).name for name in evidence} >= set(OWN_NAMES) and {name: ours[name] for name in evidence} == {name: theirs.get(name) for name in evidence}


def test_a_record_that_is_not_taken_is_named(given: Path, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    path = _changed(given, tmp_path / "x.rapidcase", lambda files: files.update({"runs/1/_e01/rapidtriage-lazy-tree.sqlite": b"x", "runs/1/_e01/deep/rapidtriage-lazy-tree.sqlite": b"y"}))
    result = _import(there, path)["result"]
    stage = Path(result["folder"]) / "runs" / "1" / "_e01"
    assert not (stage / "rapidtriage-lazy-tree.sqlite").exists() and (stage / "deep" / "rapidtriage-lazy-tree.sqlite").read_bytes() == b"y"
    assert [note for note in result["notes"] if "_e01/rapidtriage-lazy-tree.sqlite" in note]
    assert _audit(there, result["case_id"], "case.received")["not_taken"] == ["runs/1/_e01/rapidtriage-lazy-tree.sqlite"]


def test_all_earlier_runs_reach_the_audit_or_the_case_is_refused(given: Path, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    earlier = [{"run_id": f"run-{i}", "status": "cancelled"} for i in range(103)]

    def with_history(name: str, rows: list) -> Path:
        return _changed(given, tmp_path / name, lambda _: None, manifest=lambda head: head["runs"][0].update(earlier=rows))

    _import(there, with_history("broken.rapidcase", [earlier[0], None, earlier[2]]), "failed")
    assert _nothing_left(there)
    for index, invalid in enumerate((["run-1"], " ", "r" * 65)):
        _import(there, with_history(f"bad-id-{index}.rapidcase", [{"run_id": invalid}]), "failed")
        assert _nothing_left(there)
        path = _changed(
            given, tmp_path / f"bad-current-{index}.rapidcase", lambda _: None,
            manifest=lambda head, value=invalid: head["runs"][0].update(run_id=value),
        )
        _import(there, path, "failed")
        assert _nothing_left(there)
    _import(there, with_history("duplicate.rapidcase", [earlier[0], earlier[0]]), "failed")
    assert _nothing_left(there)
    result = _import(there, with_history("complete.rapidcase", earlier))["result"]
    received = _audit(there, result["case_id"], "run.received")
    assert [row["run_id"] for row in received["earlier_runs_there"]] == [row["run_id"] for row in earlier]


def test_a_run_that_went_on_after_a_stop_is_one_run_on_the_other_pc(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "invoice.txt").write_text("invoice", encoding="utf-8")
    case = _ok(here.post("/api/cases", json={"case_number": "1"}))["case"]["case_id"]
    item = _ok(here.post(f"/api/cases/{case}/evidence", json={"path": str(evidence), "source_type": "folder", "evidence_number": "1"}))["evidence"]["citation_id"]
    first = _ok(here.post(f"/api/cases/{case}/runs", json={"evidence_citation_id": item, "mode": "fraud", "output_dir": str(tmp_path / "run"), "wait": True}))["run"]["run_id"]
    size = _ok(here.get(f"/api/cases/{case}/file"))["size_bytes"]
    store = here.store  # type: ignore[attr-defined]
    store.get(first).status = "cancelled"
    _ok(here.post(f"/api/runs/{first}/retry", json={"resume": True}))
    deadline = time.monotonic() + 60
    while any(job.status in ("queued", "running") for job in store.list()) and time.monotonic() < deadline:
        time.sleep(0.05)
    last = store.get(first).superseded_by
    assert store.get(last).status == "completed"
    plan = _ok(here.get(f"/api/cases/{case}/file"))
    assert plan["runs"] == 1 and plan["size_bytes"] < 1.5 * size
    assert [first in row["name"] and last in row["reason"] for row in plan["left_out"]] == [True]
    result = _import(there, _sent(here, case, tmp_path)[0])["result"]
    assert len(result["run_ids"]) == 1
    received = _audit(there, result["case_id"], "run.received")
    assert received["run_id_there"] == last and [(row["run_id"], row["status"]) for row in received["earlier_runs_there"]] == [(first, "cancelled")]


@pytest.mark.parametrize("run", [False, True])
def test_an_image_that_changed_after_it_was_hashed_does_not_match_on_the_other_pc(pc: Pc, tmp_path: Path, run: bool) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    case, image = _case_with_image(here, tmp_path, run=run)
    data = bytearray(image.read_bytes())
    data[-100] ^= 1
    image.write_bytes(data)
    path, sent = _sent(here, case, tmp_path)
    result = _import(there, path)["result"]
    for notes in (sent["notes"], result["notes"]):
        assert any("해시한 뒤에 바뀌었습니다" in note for note in notes)
    [item] = _ok(there.get(f"/api/cases/{result['case_id']}"))["case"]["evidence"]
    assert item["hash_status"] == "not-requested" and "해시한 뒤에 바뀌었습니다" in item["hash_message"]
    received = _audit(there, result["case_id"], "evidence.received")
    assert (received["hash_status_there"], received["hash_status"]) == ("matched", "not-requested")
    if run:
        _ok(there.post(f"/api/runs/{result['run_ids'][0]}/case-report", json={}))
        text = there.get(f"/api/runs/{result['run_ids'][0]}/case-report/file/md").text
        assert "해시한 뒤에 바뀌었습니다" in text and "와 일치합니다" not in text


def test_a_result_that_someone_wrote_into_the_case_file_does_not_stand(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    case, _image = _case_with_image(here, tmp_path, run=False)

    def other(files: dict[str, bytes]) -> None:
        rows = json.loads(files["case.json"])
        rows["evidence"][0]["hash_expected"] = "ab" * 32
        files["case.json"] = json.dumps(rows).encode()

    result = _import(there, _changed(_sent(here, case, tmp_path)[0], tmp_path / "x.rapidcase", other))["result"]
    assert _ok(there.get(f"/api/cases/{result['case_id']}"))["case"]["evidence"][0]["hash_status"] == "not-requested"


def test_a_match_from_before_the_algorithm_was_recorded_still_stands() -> None:
    parts = {"a.raw": (1, "a" * 64)}
    item = {"source_type": "raw", "original_path": "D:/a.raw", "hash_status": "matched", "hash_sha256": "a" * 64, "hash_md5": "b" * 32, "hash_algorithm": ""}
    for expected in ("A" * 64, "b" * 32):
        assert stale_hash({**item, "hash_expected": expected}, [], parts, "a" * 64, {}) == ""
    assert "서로 다릅니다" in stale_hash({**item, "hash_expected": "c" * 32}, [], parts, "a" * 64, {})
    for expected in ("", "d" * 40, "x"):
        assert "확인하지 못했습니다" in stale_hash({**item, "hash_expected": expected}, [], parts, "a" * 64, {})


def test_a_mismatch_stays_one_when_the_file_cannot_be_compared(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    case, _image = _case_with_image(here, tmp_path, run=False)

    def differs(files: dict[str, bytes]) -> None:
        rows = json.loads(files["case.json"])
        rows["evidence"][0].update(hash_status="mismatched", hash_expected="ab" * 32, hash_message="값이 다름", hash_sha256="")
        files["case.json"] = json.dumps(rows).encode()

    result = _import(there, _changed(_sent(here, case, tmp_path)[0], tmp_path / "x.rapidcase", differs))["result"]
    [item] = _ok(there.get(f"/api/cases/{result['case_id']}"))["case"]["evidence"]
    assert item["hash_status"] == "mismatched" and item["hash_message"].startswith("값이 다름. ") and "확인하지 못했습니다" in item["hash_message"]


def test_a_rehashed_copy_of_one_image_can_have_another_name() -> None:
    digest = "a" * 64
    item = {"source_type": "raw", "original_path": "복사본.raw", "hash_status": "matched", "hash_expected": digest, "hash_sha256": digest}
    recorded = recorded_parts({"source": {"source_integrity": {"path": r"D:\사건\disk.raw", "sha256": digest}}})
    copy = {"복사본.raw": (1024, digest)}
    assert image_notes(copy, recorded) == []
    assert stale_hash(item, [], copy, "", recorded) == ""
    assert image_notes({"복사본.raw": (1024, "b" * 64)}, recorded)
    assert image_notes({}, recorded) == ["disk.raw: 처리 기록에는 있으나 사건 파일에 없음"]


def test_a_matching_first_part_does_not_clear_a_missing_or_short_second_part() -> None:
    first, second = "사건.001", "사건.002"
    item = {"source_type": "raw", "original_path": first, "hash_status": "computed", "hash_sha256": "a" * 64}
    rows = [
        {"path": first, "sha256": item["hash_sha256"]},
        {"path": second, "size": 2**32, "sha256": None, "hash_status": "deferred-large-source"},
    ]
    recorded = recorded_parts({"source": {"source_integrity": rows}})
    first_only = {first: (2**32, "a" * 64)}
    for parts, reason in ((first_only, "사건 파일에 없음"), ({**first_only, second: (1024, "b" * 64)}, "크기가 다름")):
        assert any(second in note and reason in note for note in image_notes(parts, recorded))
        assert second in stale_hash(item, [], parts, "", recorded)

    complete = {**first_only, second: (2**32, "b" * 64)}
    assert stale_hash(item, [], complete, "", recorded) == ""


def test_the_result_of_an_e01_stands_for_all_of_its_files() -> None:
    item = {"citation_id": "E-1", "source_type": "e01", "hash_status": "matched", "hash_md5": "1" * 32, "original_path": "D:/a.E01"}
    parts = {"a.E01": (1, "a" * 64), "a.E02": (1, "b" * 64)}

    def event(action: str, params: dict) -> dict:
        return {"action": action, "target_id": "E-1", "params_json": json.dumps(params)}

    hashed = [event("evidence.hash", {"container_digests": {"sha256": "c" * 64}}), event("evidence.located", {})]
    assert stale_hash(item, hashed, parts, "c" * 64, {}) == ""
    assert "바뀌었습니다" in stale_hash(item, hashed, parts, "d" * 64, {})
    assert "확인하지 못했습니다" in stale_hash(item, [], parts, "c" * 64, {})
    assert "a.E02" in stale_hash(item, hashed, parts, "c" * 64, {"a.e02": {"sha256": "e" * 64}})
    sent_on = [event("evidence.received", {"container_digests": {"sha256": "c" * 64}})]
    assert stale_hash(item, sent_on, parts, "c" * 64, {}) == ""


def test_the_files_of_an_e01_are_one_stream_in_their_order(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    folder = tmp_path / "증거"
    folder.mkdir()
    names, whole = [f"a.E{number:02}" for number in range(1, 4)], hashlib.sha256()
    for number, name in enumerate(names):
        data = b"EVF\x09\x0d\x0a\xff\x00" + bytes([number]) * 2_000_000
        (folder / name).write_bytes(data)
        whole.update(data)
    case = _ok(here.post("/api/cases", json={"case_number": "1"}))["case"]["case_id"]
    item = _ok(here.post(f"/api/cases/{case}/evidence", json={"path": str(folder / names[0]), "source_type": "e01", "evidence_number": "1"}))["evidence"]["citation_id"]
    intake = here.app.state.case_workspace.intake  # type: ignore[attr-defined]
    intake.set_evidence_hash(item, status="computed", digests={"md5": "1" * 32}, container_digests={"sha256": whole.hexdigest()})
    path, sent = _sent(here, case, tmp_path)
    with zipfile.ZipFile(path) as archive:
        assert [name for name in archive.namelist() if name.startswith("images/")] == [f"images/1/{name}" for name in names]
    result = _import(there, path)["result"]
    assert _ok(there.get(f"/api/cases/{result['case_id']}"))["case"]["evidence"][0]["hash_status"] == "computed"
    assert not any("해시한" in note for note in (*sent["notes"], *result["notes"]))
    shutil.rmtree(folder)
    (tmp_path / "next").mkdir()
    onward = _import(pc("third"), _sent(there, result["case_id"], tmp_path / "next")[0])["result"]
    assert not any("해시한" in note for note in onward["notes"])


def test_a_case_that_is_in_is_no_failure_when_the_note_of_it_stays(given: Path, pc: Pc, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    there = pc("receiver")
    unlink = Path.unlink

    def locked(path: Path, missing_ok: bool = False) -> None:
        if path.name == "rapidtriage-case-file.json":
            raise PermissionError(13, "locked")
        unlink(path, missing_ok=missing_ok)

    with monkeypatch.context() as patched:
        patched.setattr(Path, "unlink", locked)
        _import(there, given)
    again = pc("receiver")
    assert again.get("/api/case-files/current").json()["move"]["status"] == "idle" and len(again.get("/api/cases").json()["cases"]) == 1


def test_an_error_over_the_images_comes_before_the_case(given: Path, pc: Pc, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: F811
    def fails(*_arguments: object) -> None:
        raise RuntimeError

    monkeypatch.setattr(CaseMoves, "_checked_images", fails)
    there = pc("receiver")
    _import(there, given, "failed")
    assert _nothing_left(there)


@pytest.mark.parametrize("name", ["rapidtriage-search.db", "notes.bin", "_disk_image/filesystem/Rapid 결과/.rapidtriage-run.lock"])
def test_a_file_that_cannot_be_read_is_named(pc: Pc, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:  # noqa: F811
    here = pc("sender")
    case, _image = _case_with_image(here, tmp_path)
    wanted = tmp_path / "run" / name
    if not wanted.exists():
        wanted.write_bytes(b"x")
    opened = Path.open

    def blocked(path: Path, *arguments: object, **more: object) -> object:
        if path.name == wanted.name:
            raise PermissionError(13, "Permission denied")
        return opened(path, *arguments, **more)  # type: ignore[call-overload]

    (tmp_path / "usb").mkdir()
    with monkeypatch.context() as patched:
        patched.setattr(Path, "open", blocked)
        patched.setattr("rapidtriage.core.case_package.send.copy_database", lambda *_a: (_ for _ in ()).throw(PermissionError(13, "Permission denied")))
        answer = here.post(f"/api/cases/{case}/file", json={"path": str(tmp_path / "usb" / "a.rapidcase")})
        assert answer.status_code in (202, 422), answer.text
        told = answer.json()["detail"] if answer.status_code == 422 else _ended(here, "failed")["error"]  # type: ignore[index]
    assert "읽을 수 없는 파일" in told and "권한" in told
    assert name == "notes.bin" or "rapidtriage" in told
    assert list((tmp_path / "usb").iterdir()) == []


def test_a_case_is_not_taken_in_beside_an_image(given: Path, pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    there = pc("receiver")
    folder = tmp_path / "images"
    (folder / "results").mkdir(parents=True)
    (folder / "a.raw").write_bytes(b"\0" * 1024)
    case = _ok(there.post("/api/cases", json={"case_number": "9"}))["case"]["case_id"]
    _ok(there.post(f"/api/cases/{case}/evidence", json={"path": str(folder / "a.raw"), "source_type": "raw", "evidence_number": "1"}))
    answer = there.post("/api/case-files/import", json={"path": str(given), "folder": str(folder)})
    assert answer.status_code == 422 and "증거" in answer.json()["detail"]
    assert there.post("/api/case-files/import", json={"path": str(given), "folder": str(folder / "results")}).status_code == 202
    _ended(there)


def _exported(client: TestClient, run_id: str) -> tuple[dict, list[bytes]]:
    """The first files of the run, exported as JSON with their originals."""
    rows = [{"collection": "files", "locator": f"/candidates/{number}"} for number in range(3)]
    url = f"/api/runs/{run_id}/selection-export"
    state = _ok(client.post(url, json={"rows": rows, "format": "json", "include_files": True}))
    deadline = time.monotonic() + 60
    while state["status"] in ("queued", "running") and time.monotonic() < deadline:
        time.sleep(0.05)
        state = _ok(client.get(f"{url}/{state['export_id']}"))
    assert state["status"] == "completed", state
    answer = client.get(state["summary"]["download_url"])
    with zipfile.ZipFile(io.BytesIO(answer.content)) as archive:
        return state["summary"], [archive.read(name) for name in archive.namelist() if not name.endswith("/")]


def test_ticked_files_of_a_received_run_are_its_own_and_never_those_of_this_pc(pc: Pc, tmp_path: Path) -> None:  # noqa: F811
    here, there = pc("sender"), pc("receiver")
    case, _image = _case_with_image(here, tmp_path)
    path, _result = _sent(here, case, tmp_path)
    [run_id] = _import(there, path)["result"]["run_ids"]
    assert sum(b"evidence invoice" == data for data in _exported(there, run_id)[1]) == 3

    secret = tmp_path / "this-pc"
    shutil.copytree(tmp_path / "run" / "_disk_image" / "filesystem", secret)
    for file in secret.rglob("*"):
        if file.is_file():
            file.write_bytes(b"PRIVATE-TEXT")
    inside = json.dumps(str(tmp_path / "run" / "_disk_image" / "filesystem"), ensure_ascii=False)[1:-1].encode()

    def point_out(files: dict[str, bytes]) -> None:
        for name, data in files.items():
            if name.startswith("runs/1/rapidtriage-") and name.endswith((".json", ".jsonl")):
                files[name] = data.replace(inside, json.dumps(str(secret), ensure_ascii=False)[1:-1].encode())

    [bad] = _import(there, _changed(path, tmp_path / "bad.rapidcase", point_out))["result"]["run_ids"]
    assert str(secret) in json.dumps(_ok(there.get(f"/api/runs/{bad}/files")), ensure_ascii=False).replace("\\\\", "\\")
    assert not any(b"PRIVATE-TEXT" in data or b"evidence invoice" == data for data in _exported(there, bad)[1])
