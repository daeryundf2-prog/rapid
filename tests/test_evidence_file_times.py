"""The console's lists and the 특이사항 rules use the file times of the evidence, never the time of the working copy."""

from __future__ import annotations

import json
import os
import sqlite3
import time
import zipfile
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from rapidtriage.api.app import create_app
from rapidtriage.api.app.artifact_sort import build_sort_index, times_for_sort
from rapidtriage.api.app.evidence_times import EvidenceFileTimes
from rapidtriage.api.app.runops.artifact_export import (
    COPY_TIME_TEXT,
    EVIDENCE_TIME_TEXT,
    _with_file_times,
    build_run_artifact_export,
)
from rapidtriage.artifacts.generic.constants import ARCHIVE_SUFFIXES
from rapidtriage.artifacts.media.constants import IMAGE_EXTENSIONS, PSD_EXTENSIONS
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.helpers import normalize_path_for_db
from rapidtriage.core.case_db.run_locator import canonical_run_case
from rapidtriage.core.file_times import TimesByPath, timestamp_is_of_file
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.triage_rules import engine
from rapidtriage.core.triage_rules.stage import limit_messages
from tests.test_audit_rule_conclusions import run_rows
from tests.test_console_api_review import TOKEN
from tests.triage_cases.archives import archive
from tests.triage_cases.lnk import shortcut
from tests.triage_cases.media import camera
from tests.triage_cases.usb import INCIDENT, KEYBOARD_GUID, pnp

COPIED = "2026-12-01T00:00:00+00:00"
KEY = "details.source_file_mtime"


def test_a_list_shows_and_sorts_by_the_time_of_the_evidence_and_marks_the_rest(tmp_path: Path) -> None:
    evidence, output = tmp_path.resolve() / "evidence", tmp_path / "out"
    evidence.mkdir()
    # WHY: the timestamps of the copies give the order a, b, c, d; the evidence has b newer than a, no zone for c, nothing for d.
    for number, name in enumerate("abcd"):
        with zipfile.ZipFile(evidence / f"{name}.zip", "w") as handle:
            handle.writestr("note.txt", name)
        os.utime(evidence / f"{name}.zip", (1_700_000_000 + number, 1_700_000_000 + number))
    run_triage_mode(evidence, mode="fraud", output_dir=output)
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    database, case_id = canonical_run_case(store.get(run_id).summary, run_id)
    recorded = {"a.zip": "2021-05-01T00:00:00+00:00", "b.zip": "2022-05-01T00:00:00+00:00", "c.zip": "2020-05-01T09:00:00"}
    client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})

    def rows(**params: object) -> list[dict]:
        for _ in range(100):
            answer = client.get(
                f"/api/runs/{run_id}/artifacts",
                params={"kind": "generic-documents", "artifact_type": "archive-file-inventory", "limit": 50, "view": "list", **params},
            ).json()
            page = answer["artifacts"]["generic-documents"]
            if page.get("sort", {}).get("status") != "building":
                return page["artifacts"]
            time.sleep(0.05)
        raise AssertionError("the sort never finished")

    def names(found: list[dict]) -> list[str]:
        return [Path(row["path"]).name for row in found]

    assert names(rows(sort=KEY, order="asc")) == ["a.zip", "b.zip", "c.zip", "d.zip"]
    with closing(sqlite3.connect(database)) as connection, connection:
        for name, modified in recorded.items():
            changed = connection.execute(
                "UPDATE file_record SET id = id + 1000, modified_at = ? WHERE case_id = ? AND normalized_path = ?",
                (modified, case_id, normalize_path_for_db(str(evidence / name))),
            )
            assert changed.rowcount == 1
    shown = {Path(row["path"]).name: row["details"] for row in rows()}
    for name, modified in recorded.items():
        assert shown[name]["source_file_mtime"] == modified
        assert shown[name]["source_file_mtime_origin"] == "evidence"
        assert shown[name]["source_file_copy_mtime"].startswith("2023-11-14")
    assert shown["c.zip"]["source_file_mtime_timezone"] == "local-unknown"
    assert "source_file_mtime_timezone" not in shown["a.zip"]
    assert shown["d.zip"]["source_file_mtime_origin"] == "acquisition-copy"
    assert names(rows(sort=KEY, order="asc")) == ["c.zip", "a.zip", "b.zip", "d.zip"]
    assert names(rows(sort=KEY, order="desc")) == ["d.zip", "b.zip", "a.zip", "c.zip"]


def test_rules_that_compare_file_times_say_what_they_could_not_compare() -> None:
    old = {"name": "a.txt", "last_modified": "2030-03-10T12:00:00"}
    document = {
        "artifact_type": "document-metadata", "path": r"C:\Users\u\a.docx",
        "details": {"source_file_mtime": COPIED, "document_metadata": {"modified_at": "2020-01-01T00:00:00Z"}, "modified_at": "2020-01-01T00:00:00Z"},
    }
    kinds = {
        "generic-documents": [archive("copy.zip", mtime=COPIED, sample_entries=[old])["row"], document],
        "media-image": [camera(source_file_mtime=COPIED)["row"]],
    }
    flags, summary = run_rows(kinds)
    compared = {"archives.entry_time_later_than_container", "media.exif_vs_fs_time", "media.exif_future_or_pre_device"}
    assert not compared & set(flags)
    for rule in compared:
        assert summary["rule_limits"][rule] == {"without_evidence_file_time": 1}
    assert "documents.modified_vs_fs" not in flags
    assert any("증거에 기록된 파일 수정 시각이 없어" in message for message in limit_messages(summary))


RECORDED = "2021-05-01T00:00:00+00:00"
COPY_EPOCH = 1_700_000_000


def _run(tmp_path: Path, *, case_db: bool = True) -> Path:
    evidence, output = tmp_path.resolve() / "evidence", tmp_path / "out"
    evidence.mkdir()
    for name in ("listed.zip", "bare.zip"):
        with zipfile.ZipFile(evidence / name, "w") as handle:
            handle.writestr("note.txt", name)
        os.utime(evidence / name, (COPY_EPOCH, COPY_EPOCH))
    run_triage_mode(evidence, mode="fraud", output_dir=output, case_db=case_db)
    return output


def _rewrite(path: Path, change) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    change(payload)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _list_the_evidence_time(payload: dict) -> None:
    """The listing as the run writes it for a file whose time the image keeps."""
    for row in payload["candidates"]:
        if row["name"] == "listed.zip":
            row.update(fs_modified_at=RECORDED, modified_at=RECORDED, modified_at_origin="listing")


def _shown(output: Path) -> dict[str, dict]:
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
    answer = client.get(f"/api/runs/{run_id}/artifacts", params={"kind": "generic-documents", "limit": 50, "view": "list"}).json()
    rows = answer["artifacts"]["generic-documents"]["artifacts"]
    return {Path(row["path"]).name: row["details"] for row in rows if row["artifact_type"] == "archive-file-inventory"}


@pytest.mark.parametrize("imported_again", [False, True])
def test_a_run_that_did_not_record_where_its_times_come_from_keeps_the_mark_of_the_copy(tmp_path: Path, imported_again: bool) -> None:
    output = _run(tmp_path)
    copied = "2023-11-14T22:13:20+00:00"

    def without_origins(payload: dict) -> None:
        for row in payload["candidates"] + payload["inventory"]:
            for key in [key for key in row if key.startswith(("fs_", "source_file_")) or key in ("time_origin", "modified_at_origin")]:
                del row[key]
            row["modified_at"] = copied

    _rewrite(output / "rapidtriage-files.json", without_origins)
    _rewrite(output / "rapidtriage-run-summary.json", lambda summary: summary["disclosures"].pop("time_origin"))
    summary = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
    database, case_id = canonical_run_case(summary, "run")
    if imported_again:
        database.unlink()
        CaseDatabase(database).import_run_output(summary, case_id=case_id, hash_files=False)
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("UPDATE file_record SET modified_at = ?", (copied,))
        assert connection.execute("SELECT COUNT(*) FROM file_record WHERE modified_at = ?", (copied,)).fetchone()[0] >= 2
    for details in _shown(output).values():
        assert details["source_file_mtime"] == copied
        assert details["source_file_mtime_origin"] == "acquisition-copy"


def test_a_run_without_a_case_database_shows_the_times_of_its_own_listing(tmp_path: Path) -> None:
    output = _run(tmp_path, case_db=False)
    assert not list(output.glob("*.db"))
    _rewrite(output / "rapidtriage-files.json", _list_the_evidence_time)
    shown = _shown(output)
    assert (shown["listed.zip"]["source_file_mtime"], shown["listed.zip"]["source_file_mtime_origin"]) == (RECORDED, "evidence")
    assert shown["bare.zip"]["source_file_mtime_origin"] == "acquisition-copy"


def test_the_rows_of_an_earlier_import_of_the_folder_are_not_shown_as_times_of_the_evidence(tmp_path: Path) -> None:
    """A folder processed again: its files hold other rows than the first import read, and a second import read those."""
    output = _run(tmp_path)
    summary = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
    database, case_id = canonical_run_case(summary, "run")
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("UPDATE file_record SET modified_at = '2026-12-01T00:00:00+00:00'")
    _rewrite(output / "rapidtriage-files.json", _list_the_evidence_time)
    CaseDatabase(database).import_run_output(summary, case_id=case_id, hash_files=False)
    shown = _shown(output)
    assert shown["listed.zip"]["source_file_mtime"] == RECORDED
    assert shown["bare.zip"]["source_file_mtime_origin"] == "acquisition-copy"


def test_image_and_copy_at_the_same_path_have_distinct_cached_times(tmp_path: Path) -> None:
    from PIL import Image

    from rapidtriage.core.artifacts.collection import run_artifact_collection

    Image.new("RGB", (1, 1)).save(tmp_path / "picture.png")
    for kind, expected in (("mounted-image", EVIDENCE_TIME_TEXT), ("folder", COPY_TIME_TEXT)):
        result = run_artifact_collection(tmp_path, kind="media-image", input_kind=kind)
        (row,) = _with_file_times(result["artifacts"], lambda row: row, recorded_times=True)
        assert row["details"]["source_file_mtime_origin"] == expected


def test_filtered_file_retains_the_collectors_time_origin() -> None:
    picture = _photo("/e/filtered.png")
    copy = _photo("/copy/filtered.png")
    copy["details"]["source_file_mtime_origin"] = "acquisition-copy"
    for recorded, expected in ((True, EVIDENCE_TIME_TEXT), (False, COPY_TIME_TEXT)):
        rows = _with_file_times([picture, copy], lambda row: row, recorded_times=recorded)
        assert [row["details"]["source_file_mtime_origin"] for row in rows] == [expected, COPY_TIME_TEXT]


def test_the_workbook_holds_the_file_times_of_the_list_and_says_where_they_come_from(tmp_path: Path) -> None:
    output = _run(tmp_path, case_db=False)
    _rewrite(output / "rapidtriage-files.json", _list_the_evidence_time)
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    book = load_workbook(build_run_artifact_export(store, run_id, generated_by=None)["output"], read_only=True)
    found = {}
    for sheet in book:
        _title, *table = sheet.iter_rows(values_only=True)
        header, rows = (table[0], table[1:]) if table else ((), [])
        if "파일 수정 출처" in header:
            for row in rows:
                values = dict(zip(header, row, strict=False))
                found[Path(str(values["이 PC의 위치"])).name] = (values["파일 수정(일부는 사본 기준)"], values["파일 수정 출처"])
    assert found["listed.zip"] == (RECORDED, EVIDENCE_TIME_TEXT)
    assert found["bare.zip"][1] == COPY_TIME_TEXT


def _listed(path: str, modified: str | None, **more: object) -> dict[str, object]:
    return {
        "path": path, "name": path.replace("\\", "/").rsplit("/", 1)[-1], "fs_modified_at": modified, "time_origin": "acquisition-copy",
        "modified_at_origin": "listing" if modified else "acquisition-copy", **more,
    }


def _photo(path: str) -> dict[str, object]:
    row = camera("x.jpg")["row"]
    row["path"] = path
    row["details"].update(source_path=path, source_file_mtime=COPIED)
    return row


OLD_ENTRY = {"name": "a.txt", "last_modified": "2030-03-10T12:00:00"}
PHOTO_RULE, ARCHIVE_RULE = "media.exif_vs_fs_time", "archives.entry_time_later_than_container"


def test_every_type_a_collector_reads_is_compared() -> None:
    pictures = [_photo(f"/e/a{suffix}") for suffix in sorted(IMAGE_EXTENSIONS | PSD_EXTENSIONS)]
    archives = [archive(f"a{suffix}", sample_entries=[OLD_ENTRY])["row"] for suffix in sorted(ARCHIVE_SUFFIXES)]
    files = [_listed(str(row["path"]), "2020-01-01T00:00:00Z") for row in pictures + archives]
    flags, summary = run_rows({"media-image": pictures, "generic-documents": archives}, files={"candidates": files})
    assert len(flags[PHOTO_RULE]) == len(pictures)
    assert len(flags[ARCHIVE_RULE]) == len(archives)
    assert not summary["rule_limits"]


def test_a_listing_that_does_not_say_is_not_blamed_on_the_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = {"media-image": [_photo("/e/z.jpg")]}
    first, wanted = _listed("/e/q.jpg", "2020-01-01T00:00:00Z"), _listed("/e/z.jpg", "2020-01-01T00:00:00Z")

    def said(files: dict[str, object]) -> str:
        flags, summary = run_rows(rows, files=files)
        assert PHOTO_RULE not in flags
        [message] = limit_messages(summary)
        assert PHOTO_RULE not in message and "촬영 시각 ≠ 파일 시각 1건" in message
        return message

    assert said({"candidates": [first, _listed("/e/z.jpg", None)]}).startswith("증거에 기록된 파일 수정 시각이 없어")
    assert said({"candidates": [first], "summary": {"raw_candidate_count": 3, "candidate_count": 1}}).startswith("파일 목록에 없는 파일이라")
    assert said({"candidates": [{"path": "/e/z.jpg", "name": "z.jpg", "modified_at": COPIED}]}).startswith("이전 버전의 파일 목록이")
    monkeypatch.setattr(engine, "FILES_CONTEXT_MAX_ROWS", 1)
    assert said({"candidates": [first, wanted]}).startswith("파일 목록을 행 수 상한까지만 읽어")


def test_names_that_differ_only_in_case_keep_their_own_times() -> None:
    same_day = "2024-03-01T01:00:00Z"
    rows = [_photo("/e/A.jpg"), _photo("/e/a.jpg"), _photo("/e/B.JPG"), _photo("/E/lone.jpg")]
    files = [
        _listed("/e/A.jpg", same_day), _listed("/e/a.jpg", "2020-01-01T00:00:00Z"), _listed("/e/B.JPG", None),
        _listed("/e/b.jpg", "2020-01-01T00:00:00Z"), _listed("/e/LONE.jpg", "2020-01-01T00:00:00Z"),
    ]
    flags, summary = run_rows({"media-image": rows}, files={"candidates": files})
    assert [flag["index"] for flag in flags[PHOTO_RULE]] == [1, 3]
    assert summary["rule_limits"][PHOTO_RULE] == {"without_evidence_file_time": 1}


def test_a_shortcut_on_a_medium_without_a_zone_is_compared_with_every_zone_in_mind() -> None:
    """09:00 on a clock nine hours behind UTC is 18:00 UTC, after the target was made; two days earlier is before it anywhere."""
    path = r"C:\Users\user1\Desktop\a.lnk"

    def judged(files: list[dict[str, object]]) -> tuple[bool, dict[str, object]]:
        row = shortcut(r"C:\Users\user1\Documents\a.docx")["row"]
        row["path"] = path
        row["details"].pop("modified_at", None)
        row["details"].update(source_path=path, target_created_at="2024-05-01T12:00:00Z")
        flags, summary = run_rows({"recent-files": [row]}, files={"candidates": files})
        return "lnk.timestamp_anomaly" in flags, summary["rule_limits"].get("lnk.timestamp_anomaly", {})

    assert judged([_listed(path, "2024-05-01T09:00:00", fs_timezone="local-unknown")]) == (False, {})
    assert judged([_listed(path, "2024-04-29T09:00:00", fs_timezone="local-unknown")]) == (True, {})
    assert judged([_listed(path, None)]) == (False, {"without_evidence_file_time": 1})


def test_the_time_of_a_log_file_is_no_time_of_a_keyboard() -> None:
    row = pnp("HID Keyboard Device", "Keyboard", KEYBOARD_GUID, "2024-05-01T10:00:00Z")["row"]
    for key in ("first_install_date", "install_date", "first_install_at", "install_at"):
        row["details"].pop(key, None)
    window = dict(zip(("incident_start", "incident_end"), INCIDENT, strict=True))

    def judged(source: str) -> tuple[bool, dict[str, object]]:
        row["details"].update(timestamp="2024-05-01T10:00:00Z", timestamp_source=source)
        flags, summary = run_rows({"windows-execution": [row]}, **window)
        return "usb.non_storage_hid" in flags, summary["rule_limits"].get("usb.non_storage_hid", {})

    assert judged("section_start") == (True, {})
    assert judged("setupapi_log_modified_at") == (False, {"without_evidence_file_time": 1})


HISTORY = "Users/kim/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"


@pytest.fixture(scope="module")
def history_run(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A run over a history file and a hosts file; the image keeps the time of the first alone."""
    base = tmp_path_factory.mktemp("history").resolve()
    for name, text in ((HISTORY, "whoami\nInvoke-Expression (x)\n"), ("Windows/System32/drivers/etc/hosts", "10.0.0.1 a.example\n")):
        path = base / "evidence" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.utime(path, (COPY_EPOCH, COPY_EPOCH))
    run_triage_mode(base / "evidence", mode="hacking", output_dir=base / "out", case_db=False)

    def listed(payload: dict) -> None:
        for row in payload["candidates"] + payload["inventory"]:
            if row["name"] == "ConsoleHost_history.txt":
                row.update(fs_modified_at=RECORDED, modified_at=RECORDED, modified_at_origin="listing")

    _rewrite(base / "out/rapidtriage-files.json", listed)
    return base / "out"


def _client(output: Path) -> tuple[TestClient, str]:
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    return TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}), run_id


def _found(client: TestClient, run_id: str, **params: object) -> list[dict]:
    for _ in range(100):
        response = client.get(f"/api/runs/{run_id}/artifacts", params={"limit": 50, "view": "list", **params})
        assert response.status_code == 200, response.text
        answer = response.json()
        pages = [*answer["artifacts"].values(), answer.get("cross_kind") or {}]
        if not any((page.get("sort") or {}).get("status") == "building" for page in pages):
            return [row for page in answer["artifacts"].values() for row in page["artifacts"]]
        time.sleep(0.05)
    raise AssertionError("the sort never finished")


KINDS = ["windows-execution", "windows-system"]


# WHY: one kind, several kinds by record, and several kinds by time are three paths that give the rows of the evidence.
@pytest.mark.parametrize("asked", [{"kind": KINDS[:1]}, {"kind": KINDS}, {"kind": KINDS, "sort": "timestamp"}, {"kind": KINDS[:1], "sort": "timestamp"}])
def test_the_time_of_a_history_file_is_shown_filtered_and_sorted_as_the_evidence_has_it(history_run: Path, asked: dict) -> None:
    client, run_id = _client(history_run)
    types = {"artifact_type": ["powershell-history-command", "hosts-file"]}
    rows = {row["artifact_type"]: row["details"] for row in _found(client, run_id, **types, **asked)}
    history = rows["powershell-history-command"]
    assert (history["timestamp"], history["timestamp_origin"]) == (RECORDED, "evidence")
    assert history["source_file_copy_mtime"].startswith("2023-11-14")
    if len(asked["kind"]) > 1:
        assert rows["hosts-file"]["timestamp"].startswith("2023-11-14") and rows["hosts-file"]["timestamp_origin"] == "acquisition-copy"

    def names(**filters: object) -> set[str]:
        return {row["artifact_type"] for row in _found(client, run_id, **types, **asked, **filters)}

    assert names(**{"from": "2021-04-30T00:00:00Z", "to": "2021-05-02T00:00:00Z"}) == names(q="2021-05-01") == {"powershell-history-command"}
    assert "powershell-history-command" not in names(**{"from": "2023-11-01T00:00:00Z", "to": "2023-11-30T00:00:00Z"}) | names(q="2023-11-14")
    assert names(q="evidence whoami timestamp_origin") == set()


def test_the_order_of_a_kind_follows_the_times_it_shows(tmp_path: Path) -> None:
    records = tmp_path / "rows.jsonl"
    rows = [{"path": name, "details": {"timestamp": at, "timestamp_source": "qmgr_file_modified_at"}} for name, at in (("/e/a", "2024-01-01"), ("/e/b", "2023-01-01"))]
    records.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    listing = tmp_path / "files.json"
    listing.write_text(json.dumps({"candidates": [{"path": "/e/a", "fs_modified_at": "2021-01-01T00:00:00Z"}]}), encoding="utf-8")
    times = EvidenceFileTimes({"outputs": {"files": str(listing)}, "run_output_dir": str(tmp_path)}, "run", listing)
    assert times_for_sort(times, "timestamp", {"summary": {"artifact_count": 2}}) is times
    assert list(build_sort_index(records, "timestamp", None).order("asc")) == [1, 0]
    assert list(build_sort_index(records, "timestamp", None, file_times=times).order("asc")) == [0, 1]


@pytest.mark.parametrize(
    ("details", "expected"),
    [
        ({"timestamp_source": "webcache_file_modified_at"}, True),
        ({"timestamp_source": "etl_file_modified_at"}, True),
        ({"timestamp_source": "target_modified_at"}, False),
        ({"timestamp_source": "setupapi_context_timestamp"}, False),
        ({"timestamp_source": "export_file_modified_at", "archive_entry_modified_at": "2024-01-01T00:00:00"}, False),
        ({"timestamp_label": "modified", "modified_at": COPIED}, True),
        ({"timestamp_label": "last_written", "modified_at": COPIED}, False),
    ],
)
def test_the_rows_whose_timestamp_is_the_time_of_their_file(details: dict[str, object], expected: bool) -> None:
    assert timestamp_is_of_file({"timestamp": COPIED, **details}) is expected


def test_a_name_that_holds_two_colons_is_no_member_of_another_file() -> None:
    times: TimesByPath[str] = TimesByPath()
    times.add("/e/p.jpg", "2020-01-01")
    times.add("/e/p.jpg::2.jpg", None)
    assert [times.of_row(path) for path in ("/e/p.jpg::2.jpg", "/e/p.jpg::a.png", "/e/p.jpg")] == [None, "2020-01-01", "2020-01-01"]


def test_a_document_without_a_time_in_the_evidence_is_counted_as_not_compared() -> None:
    path = r"C:\Users\u\a.docx"
    row = {"artifact_type": "document-metadata", "path": path, "details": {"source_path": path, "modified_at": "2020-01-01T00:00:00Z"}}
    _flags, summary = run_rows({"generic-documents": [row]}, files={"candidates": [_listed(path, None)]})
    assert summary["rule_limits"]["documents.modified_vs_fs"] == {"without_evidence_file_time": 1}


def test_a_powershell_history_flag_cites_the_file_time_of_the_evidence() -> None:
    path = r"C:\Users\kim\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    row = {
        "artifact_type": "powershell-history-command", "path": path,
        "details": {"source_path": path, "timestamp": COPIED, "command_line": "iex (x)", "risk_flags": ["suspicious-command:invoke-expression"]},
    }
    flags, _summary = run_rows({"windows-execution": [row]}, files={"candidates": [_listed(path, "2024-05-01T00:00:00Z")]})
    [flag] = flags["antiforensics.powershell_hid_or_fetched_what_it_ran"]
    assert flag["evidence"]["history_file_modified"] == "2024-05-01T00:00:00+00:00"
    assert COPIED not in str(flag["evidence"])


@pytest.mark.parametrize("zone,expected", [("+09:00", "+09:00"), ("-0330", "-0330"), ("UTC", ""), ("local-unknown", "")])
def test_history_uses_the_listing_zone(tmp_path: Path, zone: str, expected: str) -> None:
    listing = tmp_path / "files.json"
    stamp = "2025-05-26T09:00:00"
    listing.write_text(json.dumps({"candidates": [_listed("log.txt", stamp, fs_timezone=zone)]}))
    times = EvidenceFileTimes({"outputs": {"files": str(listing)}, "run_output_dir": str(tmp_path)}, "run", listing)
    row = {"path": "log.txt", "details": {"timestamp": COPIED, "timestamp_source": "history_file_modified_at"}}
    with times.rows() as change:
        actual = change(row)["details"]
    assert actual["timestamp"] == stamp + expected
    if not expected:
        assert actual["timestamp_timezone"] == zone
    assert actual["source_file_copy_mtime"] == COPIED
