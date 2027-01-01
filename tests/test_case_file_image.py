"""A case with a processed disk image goes to another PC: what the examiner sees there is what the sender saw, and the sender's case stays as it was."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import re
import sqlite3
import zipfile
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient

from rapidtriage.core.sqlite_files import content_digest, open_read_only
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.fat_volume_gen import FatBuilder
from tests.test_case_files import (  # noqa: F401 - pc is a fixture
    Pc,
    _ended,
    _import,
    pc,
    pcs,
)

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
MAIL = "From: a@example.com\r\nTo: b@example.com\r\nSubject: =?utf-8?b?6rOE7JW9?=\r\nDate: Wed, 01 May 2024 10:00:00 +0900\r\n\r\n송금 invoice 확인\r\n".encode()
LONG_NAME = "아주 긴 이름의 계약서 " * 8 + ".txt"


def _database(rows: int) -> bytes:
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute("CREATE TABLE memo(id INTEGER PRIMARY KEY, body TEXT)")
        connection.executemany("INSERT INTO memo(body) VALUES (?)", [(f"기록 {number}",) for number in range(rows)])
        connection.commit()
        return connection.serialize()


def _archive() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(zipfile.ZipInfo("안/내역.txt", (2020, 1, 2, 3, 4, 6)), "비자금 invoice")
    return data.getvalue()


def _image(path: Path) -> None:
    volume = FatBuilder(16, 9000)
    folder = volume.mkdir(volume.root, "김 대리 문서", clusters=8)
    for name, data in {
        "비자금 invoice 내역.txt": "비자금 invoice 송금 010-0000-0000".encode(), "사진.png": PNG, "묶음.zip": _archive(), "메일.eml": MAIL,
        "memo.sqlite": _database(20), LONG_NAME: b"contract",
        # The PC that is examined had Rapid on it too: these are evidence, not the program's own files.
        "rapidtriage-case.db": _database(3), "rapidtriage-case.db-wal": b"not a journal",
    }.items():  # fmt: skip
        volume.add(folder, name, data)
    volume.add(volume.root, "지운 메모.txt", b"deleted invoice", deleted=True)
    path.write_bytes(volume.image())


def _tree(folder: Path) -> dict[str, tuple[int, str]]:
    """Time and SHA-256 of every file below ``folder``."""
    return {
        path.relative_to(folder).as_posix(): (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def _ok(answer: object) -> dict:
    assert answer.status_code < 300, answer.text  # type: ignore[attr-defined]
    return answer.json()  # type: ignore[attr-defined]


class Sent:
    """The sending PC with its case, and the case file that it wrote."""

    def __init__(self, here: TestClient, base: Path) -> None:
        self.here, self.image = here, base / "증거" / "disk.raw"
        self.image.parent.mkdir()
        _image(self.image)
        digest = hashlib.sha256(self.image.read_bytes()).hexdigest()
        case = {"case_number": "2026-형제-77", "name": "이미지 사건", "examiner": "가검사", "organization": "나청", "case_type": "횡령", "requester": "다과", "description": "설명"}
        self.case_id = _ok(here.post("/api/cases", json=case))["case"]["case_id"]
        url = f"/api/cases/{self.case_id}"
        item = _ok(here.post(f"{url}/evidence", json={"path": str(self.image), "source_type": "raw", "evidence_number": "증1", "display_name": "책상 PC", "verify_hash": True, "expected_hash": digest}))["evidence"]
        for thread in list(here.app.state.case_workspace._hash_threads.values()):  # type: ignore[attr-defined]
            thread.join(60)
        self.run = base / "결과 폴더" / "run"
        self.run.parent.mkdir()
        made = _ok(here.post(f"{url}/runs", json={"evidence_citation_id": item["citation_id"], "mode": "fraud", "output_dir": str(self.run), "wait": True}))["run"]
        assert made["status"] == "completed", made
        self.run_id = made["run_id"]
        self._decide(url)
        self.before = _tree(self.run)
        self.path = base / "usb" / "사건.rapidcase"
        self.path.parent.mkdir()
        _ok(here.post(f"{url}/file", json={"path": str(self.path), "images": True}))
        _ended(here)
        self.result = here.get("/api/case-files/current").json()["move"]["result"]

    def _decide(self, url: str) -> None:
        here, run = self.here, f"/api/runs/{self.run_id}"
        for text in ("첫 메모", "지울 메모"):
            note = _ok(here.post(f"{url}/notes", json={"text": text, "author": "가검사"}))
        number = (note.get("note") or note)["id"]
        assert here.delete(f"{url}/notes/{number}").status_code == 200
        opened = _ok(here.get(f"{run}/review-counts"))
        own = {"database": opened["database"], "case_id": opened["case_id"]}
        tag = _ok(here.post(f"/api/cases/{opened['case_id']}/tags", params={"run_id": self.run_id}, json={"name": "핵심 증거", "color_token": "tag-1"}))
        first = {**own, "run_id": self.run_id, "targets": [{"collection": "files", "locator": "/candidates/0"}]}
        for verdict in ({"status": "relevant", "note": "판정 이유"}, {"tag_ids": [(tag.get("tag") or tag)["id"]]}):
            _ok(here.post("/api/case-db/review-batch", json={**first, **verdict}))
        _ok(here.post(f"{run}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "note": "중요한 파일", "review_status": "relevant", "include_in_report": True}))
        _ok(here.post("/api/case-db/saved-searches", json={**own, "name": "송금 찾기", "keywords": ["송금"]}))
        _ok(here.post(f"{run}/case-report", json={"examiner": "가검사"}))
        _ok(here.patch(url, json={"status": "closed"}))


@pytest.fixture(scope="module")
def sent(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Sent]:
    """Made once: the tests read it or write another case file from it, and nothing else."""
    base = tmp_path_factory.mktemp("sending")
    with pytest.MonkeyPatch.context() as environment, pcs(base, environment) as start:
        yield Sent(start("sender"), base)


def _neutral(value: object, names: dict[str, str]) -> object:
    """An answer of one PC without what only names the PC: the ids that it gave and its folders."""
    text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    for name, neutral in sorted(names.items(), key=lambda item: -len(item[0])):
        for spelled in (name, name.replace("\\", "/"), quote(name), quote(name, safe="")):
            text = text.replace(json.dumps(spelled, ensure_ascii=False)[1:-1], neutral)
    return json.loads(text)


def _differences(ours: object, theirs: object, at: str = "") -> list[str]:
    if isinstance(ours, dict) and isinstance(theirs, dict):
        return [line for key in sorted({*ours, *theirs}) for line in _differences(ours.get(key), theirs.get(key), f"{at}.{key}")]
    if isinstance(ours, list) and isinstance(theirs, list) and len(ours) == len(theirs):
        return [line for pair in zip(ours, theirs, strict=True) for line in _differences(*pair, f"{at}[]")]
    return [] if ours == theirs else [f"{at}: {str(ours)[:200]} != {str(theirs)[:200]}"]


# What may differ, by route: when the run came to this PC, where its evidence is here, and which folder the run had before.
_JOB = "the record of the job: here it was taken in, not processed"
MAY_DIFFER = {
    "": _JOB, "/validation-package": _JOB, "/validation-package/file": _JOB,
    "/processing-snapshot": r"\.(case\.(case_root|updated_at)|evidence\.(path|hash_from_other_pc|run_blocked_reason|runnable)"
                            r"|snapshot\.(evidence\.path|file|origin|recorded_there|resource_caps|safety|request\..*))",
    "/case": r"\.case\.(case_id|title|bookmarks\[\]\.reference\.recorded_path)",
    "/evidence-paths": r"\.roots",
    "/summary": r"\.(paths_on_the_other_pc|received_from_another_pc|recorded_output_dir|source\..*(path|paths\[\]|segment|route|stage_dir))",
    "/submission-manifest": r"\.(case_id|generated_at|title|items\[\]\.reference\.(recorded_path|file_verification\.modified_differs))",
    "/reviewer-bundle/file": r"bytes",
}  # fmt: skip
MAY_DIFFER["/submission-manifest/file"] = MAY_DIFFER["/submission-manifest"]


def _of_the_path(line: str) -> bool:
    """A preview names its own description by digests that the path goes into, and a copy of a file by its place on the disk;
    which files this process hashed before is no property of the case."""
    key, _, sides = line.partition(": ")
    left, _, right = re.sub("[0-9a-f]{20,}", "#", sides).partition(" != ")
    content = key.rpartition(".")[2] in {"sha256", "sha1", "md5", "hash"}
    return not content and left == right or key.endswith(("recorded_path", "st_ctime_ns", "st_ino", "st_dev")) or key.startswith(".hash_cache_assessment")


def test_the_other_pc_shows_what_the_sender_saw(sent: Sent, pc: Pc) -> None:  # noqa: F811
    here, there = sent.here, pc("receiver")
    result = _import(there, sent.path, expected_sha256=sent.result["sha256"])["result"]
    assert sent.result["left_out"] == sent.result["notes"] == result["notes"] == []
    folder, [new_run] = Path(result["folder"]), result["run_ids"]
    run = folder / "runs" / "1"

    # Every file, with its time, and every row of every database.
    ours, theirs = sent.before, _tree(run)
    assert set(theirs) - set(ours) == {"rapidtriage-received.json"}
    assert {name for name in set(ours) - set(theirs) if not name.endswith((".lock", ".db-wal", ".db-shm"))} == set()
    other = {name for name in set(ours) & set(theirs) if ours[name] != theirs[name]}
    assert other <= {"rapidtriage-case.db", "rapidtriage-search.db", "search/history.sqlite"}
    for name in other:
        with closing(open_read_only(sent.run / name)) as left, closing(open_read_only(run / name)) as right:
            assert content_digest(left) == content_digest(right), name
    extracted = [name for name in ours if name.startswith("_disk_image/filesystem/")]
    assert len(extracted) >= 9 and any(name.endswith("/rapidtriage-case.db-wal") for name in extracted)
    assert (folder / "images" / "1" / "disk.raw").read_bytes() == sent.image.read_bytes()

    # Every answer of the console about the run, and about each file of the evidence.
    shared = {str(sent.run): "<run>", str(sent.image): "<image>"}
    names = {here: {**shared, sent.run_id: "<id>", sent.case_id: "<case>"}, there: {**shared, str(run): "<run>", new_run: "<id>", result["case_id"]: "<case>"}}
    own = {here: (sent.run_id, sent.run), there: (new_run, run)}

    def differences(route: str, **params: str) -> list[str]:
        answers = []
        for client, (run_id, place) in own.items():
            found = {key: value.replace("<run>", str(place)) for key, value in params.items()}
            answers.append(client.get(f"/api/runs/{run_id}{route}", params=found))
        left, right = answers
        assert left.status_code == right.status_code, (route, params, left.text[:300], right.text[:300])
        if "json" not in left.headers.get("content-type", ""):
            return [] if left.content == right.content else ["bytes"]
        return _differences(_neutral(left.json(), names[here]), _neutral(right.json(), names[there]))

    prefix = "/api/runs/{run_id}"
    routes = [path.removeprefix(prefix) for path, methods in here.app.openapi()["paths"].items() if "get" in methods and path.startswith(prefix) and path.count("{") == 1]  # type: ignore[attr-defined]
    assert len(routes) > 50
    for route in routes:
        allowed = MAY_DIFFER.get(route, "nothing")
        if allowed is not _JOB:
            left = [line for line in differences(route) if not re.match(allowed, line)]
            assert left == [], route
    for name in extracted:
        opened = 0
        for route in ("source-preview", "source-text", "source-metadata", "source-file", "source-thumbnail", "source-document-look", "source-archive-entries", "source-search"):
            more = {"q": "invoice"} if route == "source-search" else {}
            assert [line for line in differences(f"/{route}", path=f"<run>/{name}", **more) if not _of_the_path(line)] == [], (route, name)
            opened += there.get(f"/api/runs/{new_run}/{route}", params={"path": str(run / name), **more}).status_code == 200
        assert opened >= 3, name

    # The case itself: what was noted, tagged, searched for and hashed.
    def case_of(client: TestClient, case_id: str) -> dict[str, object]:
        run_id = own[client][0]
        detail, notes = _ok(client.get(f"/api/cases/{case_id}"))["case"], _ok(client.get(f"/api/cases/{case_id}/notes", params={"include_deleted": True}))
        opened = _ok(client.get(f"/api/runs/{run_id}/review-counts"))
        tags = _ok(client.get(f"/api/cases/{opened['case_id']}/tags", params={"run_id": run_id}))["tags"]
        searches = _ok(client.post("/api/case-db/saved-searches/list", json={"database": opened["database"], "case_id": opened["case_id"]}))
        [evidence] = detail["evidence"]
        return {
            **{key: detail[key] for key in ("case_number", "name", "examiner", "organization", "case_type", "requester", "description", "status", "created_at", "citation_prefix")},
            "notes": [{key: note[key] for key in ("author", "text", "created_at", "updated_at", "deleted_at", "deleted_by")} for note in notes["notes"]],
            "history": [{key: event[key] for key in ("action", "actor", "at", "text")} for event in notes["history"]],
            "tags": tags, "searches": searches,
            "evidence": {key: evidence[key] for key in ("evidence_number", "display_name", "source_type", "size_bytes", "hash_status", "hashes", "hash_expected", "hash_checked_at", "hash_reference", "added_at")},
        }  # fmt: skip

    ours_case, theirs_case = case_of(here, sent.case_id), case_of(there, result["case_id"])
    assert _differences(_neutral(ours_case, names[here]), _neutral(theirs_case, names[there])) == []
    assert ours_case["status"] == "closed" and ours_case["evidence"]["hash_status"] == "matched" and len(ours_case["history"]) == 3 and ours_case["tags"]  # type: ignore[index, arg-type]

    # A report that is made there says what the one of the sender says; only the time and the places on the PC are its own.
    def report(client: TestClient) -> list[str]:
        run_id = own[client][0]
        _ok(client.post(f"/api/runs/{run_id}/case-report", json={"examiner": "가검사"}))
        text = client.get(f"/api/runs/{run_id}/case-report/file/md").text
        head, _, places = text.partition("파일 위치")
        assert head and str(sent.image) in places
        return [line for line in re.sub("R-[0-9A-F]{12}", "R", str(_neutral(head, names[client]))).splitlines() if "작성" not in line]

    assert report(here) == report(there)
    assert any("일치합니다" in line for line in report(there))


def test_the_case_of_the_sender_stays_as_it_was(sent: Sent, tmp_path: Path) -> None:
    def rows() -> dict[str, list[dict]]:
        with closing(open_read_only(sent.here.home / "cases.db")) as connection:  # type: ignore[attr-defined]
            connection.row_factory = sqlite3.Row
            tables = [name for (name,) in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'") if not re.search("_fts|trigram|^sqlite_|^citation_sequence$", name)]
            found = {name: [dict(row) for row in connection.execute(f'SELECT * FROM "{name}"')] for name in tables}
            # Every entry in the audit says that the case was touched now.
            return {name: [{key: value for key, value in row.items() if key != "updated_at"} for row in lines] for name, lines in found.items()}

    image, files, before = sent.image.read_bytes(), _tree(sent.run), rows()
    assert _ok(sent.here.get(f"/api/cases/{sent.case_id}/file", params={"images": True}))["left_out_count"] == 0
    _ok(sent.here.post(f"/api/cases/{sent.case_id}/file", json={"path": str(tmp_path / "b.rapidcase"), "images": True}))
    _ended(sent.here)
    after, unlocked = rows(), (lambda tree: {name: found for name, found in tree.items() if not name.endswith(".db-shm")})
    assert sent.image.read_bytes() == image and unlocked(_tree(sent.run)) == unlocked(files)
    [added] = [row for row in after.pop("audit_event") if row not in before["audit_event"]]
    assert added["action"] == "case.exported"
    before.pop("audit_event")
    assert after == before


def test_the_case_file_holds_nothing_of_the_program_or_of_other_cases(sent: Sent) -> None:
    with zipfile.ZipFile(sent.path) as archive:
        manifest = archive.read("rapidcase.json").decode()
        held = b"\n".join(archive.read(name) for name in archive.namelist())
    assert str(sent.image.parent) not in manifest and str(sent.run) not in manifest
    for own in (sent.here.home / "cases.db", sent.here.home / "runs.json"):  # type: ignore[attr-defined]
        assert str(own).encode() not in held
