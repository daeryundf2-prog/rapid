"""POST /api/runs/{id}/selection-export: selected rows with their original file information, in four formats and as a ZIP."""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import zipfile
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from rapidtriage.api.app import create_app
from rapidtriage.api.app.analyses import runner
from rapidtriage.api.app.runops import selection_export
from rapidtriage.core import artifact_export
from rapidtriage.core.extraction_failures.stage_files import windows_path_length
from rapidtriage.core.files.candidates import (
    MFT_DELETED_SOURCE_ID,
    NAME_TIMES_NOTE,
)
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run.plan import boot_id
from rapidtriage.core.selection_export import SHORTEST_ROOM, copy_name
from rapidtriage.core.source_file_info import (
    ACCESS_MAY_HAVE_CHANGED,
    HASH_DIFFERS,
    NOT_APPLICABLE,
    NOT_RECORDED,
    UNREADABLE,
    EvidenceFacts,
    source_file_info,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "selection-export-test-token"
FORMATS = ("xlsx", "csv", "html", "json")
FORMULA = '=HYPERLINK("http://x","y")'
SI_TIME = "2026-03-01T01:02:03.1234567+00:00"
SI_TEXT = "2026-03-01 10:02:03.1234567 (KST, UTC+09:00) / 2026-03-01 01:02:03.1234567 (UTC)"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Run:
    """A finished run of an NTFS image with one row for each case an export has to tell apart."""

    def __init__(self, folder: Path, *, source_type: str = "e01", evidence: str = "evidence", output: str = "run", read_only: bool = False) -> None:
        self.root, self.output, self.outside = folder / evidence, folder / output, folder / "outside.txt"
        self.root.mkdir(parents=True)
        self.output.mkdir(parents=True, exist_ok=True)
        self.outside.write_bytes(b"not evidence")
        self.contents = {
            "계약서.txt": "계약 내용".encode(),
            "changed.txt": b"now",
            "deleted/7-old.txt": b"half",
            "fat.txt": b"fat",
            "name-times.txt": b"fn",
            "live.txt": b"live",
            "copy.txt": b"copy",
            "same.zip": b"PK-not-a-zip",
            "folder/NTUSER.DAT": b"hive",
        }
        for name, data in self.contents.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        si = {"fs_modified_at": SI_TIME, "fs_created_at": SI_TIME, "fs_accessed_at": SI_TIME, "modified_at_origin": "listing", "is_deleted": False}
        self.files = [
            self.file("계약서.txt", **si, sha256=sha256(self.contents["계약서.txt"]).upper(), recovery={"mft_ref": 41}, categories=["documents"]),
            self.file("changed.txt", **si, sha256=sha256(b"before")),
            self.file(
                "deleted/7-old.txt", **{**si, "is_deleted": True},
                recovery={"source_id": MFT_DELETED_SOURCE_ID, "original_size": 9, "recovered_size": 4, "mft_ref": 7},
            ),
            self.file("fat.txt", fs_modified_at="2026-03-01T10:02:04", fs_timezone="local-unknown", modified_at_origin="listing"),
            self.file("name-times.txt", **si, recovery={"limitations": [NAME_TIMES_NOTE]}),
            self.file("live.txt", **{**si, "modified_at_origin": "filesystem"}),
            self.file("copy.txt", modified_at="2026-05-05T00:00:00+00:00", source_file_mtime="2026-05-05T00:00:00+00:00", modified_at_origin="acquisition-copy"),
            self.file("gone.txt", **si),
            self.file("same.zip", **si, sha256=sha256(self.contents["same.zip"])),
            self.file("folder/NTUSER.DAT", **si, sha256=sha256(b"hive"), recovery={"content_status": "read-error", "listing_size": 400}),
        ]
        hive, folder_path = str(self.root / "folder" / "NTUSER.DAT"), str(self.root / "folder")
        self.records = [
            {"artifact_type": "windows-registry-value", "path": hive, "details": {"value_name": FORMULA, "flag": True, "ratio": 1.0, "wide": 2**60, "validation_matrix": ["x"], "body_truncated": True, "body": "앞"}},
            {"artifact_type": "x", "path": str(self.outside), "details": {"name": "밖"}},
            {"artifact_type": "x", "path": folder_path, "details": {"name": "폴더"}},
            {"artifact_type": "x", "details": {"name": "경로 없음"}},
            {"artifact_type": "x", "path": str(self.root / "unlisted.dat"), "details": {"name": "목록에 없음"}},
        ]
        docs = [{"path": f"{self.root / 'same.zip'}::안/메모.txt", "kind": "txt", "size": 12, "modified_at": "2026-02-02T03:04:06", "modified_at_origin": "zip-entry-local-time"}]
        partitions = [{"filesystem_guess": "ntfs", "start_sector": 2048, "selected_for_recovery": True}]
        outputs = {
            "files": {"command": "files", "candidates": self.files, "inventory": []},
            "docs": {"command": "docs", "candidates": docs, "results": []},
            "artifacts_registry": {"command": "artifacts", "kind": "registry", "artifacts": self.records},
            "e01": {"partition_table": partitions},
        }
        paths = {}
        for name, payload in outputs.items():
            paths[name] = str(self.output / f"rapidtriage-{name.replace('_', '-')}.json")
            Path(paths[name]).write_text(json.dumps(payload), encoding="utf-8")
        summary = {
            "mode": "fraud", "root": str(self.root), "output_dir": str(self.output), "outputs": paths,
            "safety": {"read_only": read_only},
            "source": {"type": source_type, "source_path": str(self.root) if source_type == "folder" else "C:/증거/kim.E01", "analysis_root": str(self.root), "file_times": "v1"},
        }
        (self.output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
        self.store = store = RunJobStore()
        self.run_id = store.import_completed_run(self.output).run_id
        self.client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.url = f"/api/runs/{self.run_id}/selection-export"

    def file(self, name: str, **row: object) -> dict[str, object]:
        path = self.root / name
        size = path.stat().st_size if path.exists() else 0
        return {"path": str(path), "name": path.name, "extension": path.suffix, "size": size, **row}

    def file_row(self, name: str) -> dict[str, str]:
        index = next(index for index, row in enumerate(self.files) if row["path"] == str(self.root / name))
        return {"collection": "files", "locator": f"/candidates/{index}"}

    def export(self, rows: list[dict[str, str]], format_name: str = "json", *, include_files: bool = False) -> dict[str, object]:
        ended = threading.Event()
        with patch.object(runner, "TERMINAL_HOOKS", [lambda _context: ended.set()]):
            answer = self.client.post(self.url, json={"rows": rows, "format": format_name, "include_files": include_files})
            assert answer.status_code == 202, answer.text
            assert ended.wait(30)
        state = self.client.get(f"{self.url}/{answer.json()['export_id']}").json()
        assert state["status"] == "completed", state["error"]
        return state["summary"]

    def table(self, rows: list[dict[str, str]], format_name: str = "json", *, include_files: bool = False) -> list[dict[str, str]]:
        answer = self.client.get(self.export(rows, format_name, include_files=include_files)["download_url"])
        assert answer.status_code == 200, answer.text
        if not include_files:
            return read_table(answer.content, format_name)
        with zipfile.ZipFile(io.BytesIO(answer.content)) as archive:
            return read_table(archive.read(f"선택 목록.{format_name}"), format_name)


def record(index: int) -> dict[str, str]:
    return {"collection": "artifacts", "kind": "registry", "locator": f"/artifacts/{index}"}


def read_table(data: bytes, format_name: str) -> list[dict[str, str]]:
    """Header and text of every filled cell, by row."""
    if format_name == "json":
        payload = json.loads(data)
        labels = {column["key"]: column["label"] for column in payload["columns"]}
        rows: list[Mapping[str, object]] = [{labels[key]: value for key, value in row.items()} for row in payload["rows"]]
    elif format_name == "csv":
        assert data.startswith(b"\xef\xbb\xbf")
        rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")))
    elif format_name == "xlsx":
        sheet = load_workbook(io.BytesIO(data)).worksheets[1]
        _title, headers, *cells = sheet.iter_rows(values_only=True)
        rows = [dict(zip(headers, row, strict=True)) for row in cells]
    else:
        sections = data.decode("utf-8").split("<h2>")[1:]
        rows = [dict(re.findall(r'<th scope="row">(.*?)</th><td>(.*?)</td>', section)) for section in sections]
        rows = [{html.unescape(str(key)): html.unescape(str(value)) for key, value in row.items()} for row in rows]
    return [{key: str(value).upper() if isinstance(value, bool) else str(value) for key, value in row.items() if value not in (None, "")} for row in rows]


@pytest.fixture
def run(tmp_path: Path) -> Iterator[Run]:
    made = Run(tmp_path.resolve())
    with made.client:
        yield made


def test_the_four_formats_give_the_same_values(run: Run) -> None:
    rows = [*({"collection": "files", "locator": f"/candidates/{index}"} for index in range(len(run.files))), *(record(index) for index in range(5)),
            {"collection": "docs", "locator": "/candidates/0"}]
    tables = {name: run.table(rows, name, include_files=True) for name in FORMATS}
    guarded = [{key: value.removeprefix("'") for key, value in row.items()} for row in tables["csv"]]
    assert len(tables["json"]) == len(rows)
    assert not [header for row in guarded for header in row if "validation" in header]
    assert guarded == tables["json"] == tables["xlsx"] == tables["html"]


def test_a_text_that_starts_a_formula_stays_text_and_korean_is_kept(run: Run) -> None:
    (row,) = run.table([record(0)], "csv")
    assert row["이름·내용"] == f"'{FORMULA}"
    summary = run.export([record(0)], "xlsx")
    sheet = load_workbook(io.BytesIO(run.client.get(str(summary["download_url"])).content)).worksheets[1]
    assert {cell.data_type for line in sheet.iter_rows() for cell in line} <= {"s", "inlineStr", "n", "b"}
    (row,) = run.table([run.file_row("계약서.txt")], "csv")
    assert row["원본 파일 이름"] == "계약서.txt"
    assert row["원본 전체 경로"].startswith("kim.E01 › ")


def test_html_holds_no_script_and_loads_nothing(run: Run) -> None:
    text = run.client.get(str(run.export([record(0)], "html")["download_url"])).content.decode("utf-8")
    assert "<script" not in text and "src=" not in text and "href=" not in text
    assert html.escape(FORMULA) in text


def test_each_time_says_what_it_is_the_time_of(run: Run) -> None:
    def times(name: str) -> tuple[str, str]:
        (row,) = run.table([run.file_row(name)])
        return row["수정한 시각"], row["위 시각들의 출처"]

    assert times("계약서.txt") == (SI_TEXT, "$SI(NTFS의 $STANDARD_INFORMATION)")
    assert times("name-times.txt") == (SI_TEXT, "$FN(NTFS의 $FILE_NAME)")
    assert times("fat.txt") == ("2026-03-01 10:02:04 (증거에 적힌 현지 시각, 시간대 미확정)", "FAT·exFAT의 폴더 항목")
    (copy,) = run.table([run.file_row("copy.txt")])
    assert copy["수정한 시각"] == copy["위 시각들의 출처"] == NOT_RECORDED
    assert copy["분석한 사본의 수정 시각(원본의 시각 아님)"].startswith("2026-05-05 09:00:00")
    (live,) = run.table([run.file_row("live.txt")])
    assert live["접근한 시각"] == f"{SI_TEXT} ({ACCESS_MAY_HAVE_CHANGED})"
    (member,) = run.table([{"collection": "docs", "locator": "/candidates/0"}])
    assert (member["수정한 시각"], member["위 시각들의 출처"]) == ("2026-02-02 03:04:06 (증거에 적힌 현지 시각, 시간대 미확정)", "압축 파일 안에 적힌 시각")
    assert member["원본 크기(byte)"] == "12"
    assert member["해시 설명"] == "이 항목이 들어 있는 파일 same.zip의 해시"


def test_the_two_ntfs_times_of_a_file_stay_apart() -> None:
    evidence = EvidenceFacts.for_run({"root": "C:/evidence", "source": {"type": "folder"}}, {"evidence_number": "E-1"})
    ntfs = {"si_modified_at": SI_TIME, "fn_modified_at": "2020-01-01T00:00:00+00:00", "entry_number": 5}
    info = source_file_info(evidence, "C:/evidence/a.txt", {"size": 1, "ntfs": ntfs}, row_source="파일 목록")
    assert (info["modified_at"], info["time_basis"]) == (SI_TEXT, "$SI(NTFS의 $STANDARD_INFORMATION)")
    assert info["name_times"] == "수정한 시각 2020-01-01 09:00:00 (KST, UTC+09:00) / 2020-01-01 00:00:00 (UTC)"
    assert (info["record_number"], info["evidence_number"]) == ("5", "E-1")


def test_recorded_and_computed_hashes_are_apart_and_a_difference_stands_out(run: Run) -> None:
    same, differs = run.table([run.file_row("계약서.txt"), run.file_row("changed.txt")])
    assert same["두 해시 비교"] == "같음"
    assert differs["처리할 때 기록한 SHA-256"] == sha256(b"before")
    assert differs["내보낼 때 계산한 SHA-256"] == sha256(b"now")
    assert differs["두 해시 비교"] == HASH_DIFFERS
    summary = run.export([run.file_row("changed.txt")], "xlsx")
    assert summary["hash_mismatch_count"] == 1
    sheet = load_workbook(io.BytesIO(run.client.get(str(summary["download_url"])).content)).worksheets[1]
    warned = [cell for line in sheet.iter_rows() for cell in line if cell.font and cell.font.bold]
    assert [cell.value for cell in warned] == [HASH_DIFFERS]


def test_the_hash_of_recovered_or_partly_read_content_is_not_called_that_of_the_original(run: Run) -> None:
    deleted, partial = run.table([run.file_row("deleted/7-old.txt"), run.file_row("folder/NTUSER.DAT")])
    assert "원본 전체의 해시가 아님" in deleted["해시 설명"]
    assert deleted["삭제·복구 상태"].startswith("삭제된 파일")
    assert deleted["원본 크기(byte)"] == "9"
    assert "일부만 읽은" in partial["해시 설명"]
    assert partial["원본 크기(byte)"] == "400"


def test_not_recorded_not_applicable_and_unreadable_are_told_apart(run: Run) -> None:
    folder, unlisted, no_path = run.table([record(2), record(4), record(3)])
    assert folder["원본 크기(byte)"] == NOT_APPLICABLE
    assert unlisted["원본 크기(byte)"] == NOT_RECORDED
    assert no_path["원본 전체 경로"] == NOT_RECORDED
    (gone, row) = run.table([run.file_row("gone.txt"), {"collection": "files", "locator": "/candidates/999"}])
    assert gone["내보낼 때 계산한 SHA-256"] == UNREADABLE
    assert gone["두 해시 비교"].startswith(UNREADABLE)
    assert row["이름·내용"] == UNREADABLE


def test_a_row_about_a_file_outside_the_run_is_listed_but_the_file_is_not_read(run: Run) -> None:
    opened: list[Path] = []
    read = selection_export.read_original

    def noted(source: Path, *rest: object) -> object:
        opened.append(source)
        return read(source, *rest)

    with patch.object(selection_export, "read_original", noted):
        rows = run.table([record(1), record(0)], include_files=True)
    assert opened == [run.root / "folder" / "NTUSER.DAT"]
    assert rows[0]["ZIP에 넣은 원본 파일"].startswith(f"{UNREADABLE}: ")
    assert rows[0]["내보낼 때 계산한 SHA-256"] == UNREADABLE


def test_rows_alone_carry_recorded_hashes_only(run: Run) -> None:
    (row,) = run.table([record(0)])
    assert not [header for header in row if header.startswith("내보낼 때") or header == "두 해시 비교"]


def test_the_zip_holds_the_list_the_files_and_their_hashes_and_no_path_of_this_computer(run: Run) -> None:
    names = ["계약서.txt", "deleted/7-old.txt", "gone.txt"]
    summary = run.export([*map(run.file_row, names), run.file_row("계약서.txt")], "csv", include_files=True)
    assert (summary["row_count"], summary["file_count"]) == (3, 2)
    assert summary["left_out"] == [{"reason": "증거에서 파일을 찾지 못함", "count": 1}]
    with zipfile.ZipFile(io.BytesIO(run.client.get(str(summary["download_url"])).content)) as archive:
        manifest = json.loads(archive.read("rapidtriage-extract-manifest.json"))
        assert {name for name in archive.namelist()} == {"rapidtriage-extract-manifest.json", *(entry["relative_path"] for entry in manifest["entries"])}
        for entry in manifest["entries"]:
            assert sha256(archive.read(entry["relative_path"])) == entry["sha256"]
        assert archive.read("원본 파일/00001_계약서.txt") == run.contents["계약서.txt"]
        listed = read_table(archive.read("선택 목록.csv"), "csv")
        assert [row["ZIP에 넣은 원본 파일"] for row in listed] == ["원본 파일/00001_계약서.txt", "원본 파일/00002_7-old.txt", f"{UNREADABLE}: 증거에서 파일을 찾지 못함"]
        for name in archive.namelist():
            assert str(run.root.parent).encode() not in archive.read(name).replace(b"\\\\", b"\\")


def test_the_export_is_in_the_history_and_has_an_audit_record(run: Run) -> None:
    summary = run.export([run.file_row("계약서.txt")], "html")
    (entry,) = run.client.get(f"/api/runs/{run.run_id}/dashboard").json()["exports"]
    assert (entry["type"], entry["label"], entry["item_count"]) == ("selection-export", "선택 항목 (HTML)", 1)
    assert entry["download_url"] == summary["download_url"]
    audit = json.loads((run.output / "extract" / f"{summary['name']}.audit.json").read_text(encoding="utf-8"))
    assert audit["provenance"]["input_files"][0]["sha256"] == sha256(run.contents["계약서.txt"])
    assert audit["integrity"]["generated_outputs"][0]["sha256"]
    assert not [path for path in (run.output / "analyses").rglob("*") if path.is_file() and path.name not in ("analysis.json", "rows.jsonl")]


def test_a_changed_list_is_not_handed_out(run: Run) -> None:
    summary = run.export([run.file_row("계약서.txt")], "csv")
    path = run.output / "extract" / str(summary["name"]) / "선택 목록.csv"
    path.write_bytes(path.read_bytes() + b"x")
    assert run.client.get(str(summary["download_url"])).status_code == 409


def test_a_list_with_a_wrong_recorded_size_is_not_handed_out(run: Run) -> None:
    summary = run.export([run.file_row("계약서.txt")], "csv")
    path = run.output / "extract" / str(summary["name"]) / "rapidtriage-extract-manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest["entries"][0]["size"] -= 1
    path.write_text(json.dumps(manifest), encoding="utf-8")
    assert run.client.get(str(summary["download_url"])).status_code == 409


def test_a_place_that_is_no_result_row_is_refused(run: Run) -> None:
    for row in ({"collection": "files", "locator": "/../x"}, {"collection": "outputs", "locator": "/files/0"}, {"collection": "artifacts", "locator": "/artifacts/0"},
                {"collection": "analysis", "kind": "a/b", "locator": "/rows/0"}, {"collection": "analysis", "kind": "..", "locator": "/rows/0"}):
        assert run.client.post(run.url, json={"rows": [row]}).status_code == 422, row
    assert run.client.post(run.url, json={"rows": []}).status_code == 422
    assert run.client.get(f"{run.url}/20261231T000000-00000000").status_code == 404


def test_rows_past_the_sheet_limit_go_to_a_further_sheet(run: Run) -> None:
    with patch.object(artifact_export, "MAX_SHEET_DATA_ROWS", 2):
        summary = run.export([record(index) for index in range(5)], "xlsx")
    workbook = load_workbook(io.BytesIO(run.client.get(str(summary["download_url"])).content))
    assert [sheet.max_row - 2 for sheet in workbook.worksheets[1:]] == [2, 2, 1]


def test_a_copy_name_is_one_windows_can_write() -> None:
    assert copy_name(3, "a:b?.txt. ") == "00003_a_b_.txt"
    long = copy_name(1, "가" * 300 + ".docx")
    assert long.endswith(".docx") and len(long) < 110
    for name in ("가" * 300 + ".docx", "가" * 90, "\U0001f4c4" * 99 + ".pdf", "a" * 98 + ". .b"):
        made = copy_name(50_000, name)
        # WHY: format: ext4 and most Linux file systems refuse a name of more than 255 bytes.
        assert len(made.encode("utf-8")) <= 255 and not made.endswith((".", " ")), name
    assert copy_name(1, "가" * 90 + ".docx", room=40) == "00001_" + "가" * 29 + ".docx"
    for room in range(SHORTEST_ROOM, 60):
        made = copy_name(1, "\U0001f600" * 40 + ".docx", room=room)
        assert windows_path_length(made) in (room - 1, room) and made.endswith("\U0001f600.docx")


def add_files(run: Run, contents: Mapping[str, bytes], records: list[dict[str, object]]) -> None:
    """Put more files and records into the results, and the files into the evidence."""
    for name, data in contents.items():
        (run.root / name).write_bytes(data)
        run.files.append({**run.file(name), "size": len(data), "sha256": sha256(data)})
    run.records.extend(records)
    for name, member, rows in (("files", "candidates", run.files), ("artifacts-registry", "artifacts", run.records)):
        path = run.output / f"rapidtriage-{name}.json"
        path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), member: rows}), encoding="utf-8")


def test_an_original_with_a_very_long_korean_name_is_copied(run: Run) -> None:
    name = "가" * 83 + ".txt"
    try:
        add_files(run, {name: b"long"}, [])
    except OSError:
        pytest.skip("this file system has no room for the name")
    assert run.export([run.file_row(name)], include_files=True)["file_count"] == 1


def test_two_files_that_differ_only_in_case_keep_their_own_size_and_hash(run: Run) -> None:
    paths = [str(run.root / name) for name in ("Twin.txt", "twin.txt")]
    other = str(run.root / "TWIN.txt")
    add_files(run, {"Twin.txt": b"one", "twin.txt": b"second"}, [{"artifact_type": "x", "path": path, "details": {"name": "n"}} for path in (*paths, other)])
    upper, lower, unknown = run.table([record(len(run.records) - 3 + index) for index in range(3)])
    assert (upper["원본 크기(byte)"], lower["원본 크기(byte)"]) == ("3", "6")
    assert (upper["처리할 때 기록한 SHA-256"], lower["처리할 때 기록한 SHA-256"]) == (sha256(b"one"), sha256(b"second"))
    assert unknown["원본 크기(byte)"] == NOT_RECORDED
    if (run.root / "Twin.txt").read_bytes() == b"one":
        rows = run.table([run.file_row("Twin.txt"), run.file_row("twin.txt")], include_files=True)
        assert [row["두 해시 비교"] for row in rows] == ["같음", "같음"]
        assert [row["ZIP에 넣은 원본 파일"] for row in rows] == ["원본 파일/00001_Twin.txt", "원본 파일/00002_twin.txt"]


def test_a_path_written_in_another_case_still_finds_the_only_file_of_that_name(run: Run) -> None:
    add_files(run, {}, [{"artifact_type": "x", "path": str(run.root / "CHANGED.TXT"), "details": {"name": "n"}}])
    (row,) = run.table([record(len(run.records) - 1)])
    assert row["처리할 때 기록한 SHA-256"] == sha256(b"before")


def test_json_stays_valid_with_a_number_that_json_does_not_have(run: Run) -> None:
    add_files(run, {}, [{"artifact_type": "x", "details": {"name": "n", "ratio": float("nan"), "list": [float("inf")]}}])

    def refuse(name: str) -> None:
        raise AssertionError(name)

    rows = [record(len(run.records) - 1)]
    json.loads(run.client.get(str(run.export(rows)["download_url"])).content, parse_constant=refuse)
    assert "nan" in run.table(rows)[0].values()


def test_two_files_with_one_path_keep_their_own_hash_and_copy(run: Run) -> None:
    # WHY: evidence: names that lost letters in the recovery of a long path can become the same.
    for name, data in (("lp-a.bin", b"first"), ("lp-b.bin", b"second!")):
        (run.output / name).write_bytes(data)
        recovery = {"content_path": str(run.output / name), "sha256": sha256(data)}
        run.files.append({"path": str(run.root / "very" / "____.txt"), "name": "____.txt", "size": len(data), "recovery": recovery})
    add_files(run, {}, [])
    places = [{"collection": "files", "locator": f"/candidates/{len(run.files) - 2 + index}"} for index in range(2)]
    rows = run.table(places, include_files=True)
    assert [row["내보낼 때 계산한 SHA-256"] for row in rows] == [sha256(b"first"), sha256(b"second!")]
    assert [row["두 해시 비교"] for row in rows] == ["같음", "같음"]
    assert [row["ZIP에 넣은 원본 파일"] for row in rows] == ["원본 파일/00001_____.txt", "원본 파일/00002_____.txt"]


def test_only_the_analysis_that_read_a_file_gives_its_hash_in_any_order(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    other = run.root.parent / "snap"
    (other / "dir").mkdir(parents=True)
    (other / "x.txt").write_bytes(b"from analysis")
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_ROOTS", f"{run.root}{os.pathsep}{other}")
    monkeypatch.setenv("RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS", str(run.output))
    records = [{"path": str(other / name), "details": {"name": "n"}} for name in ("x.txt", "dir")]
    reader, stranger = "20260301T000000-aaaaaaaa", "20260301T000000-bbbbbbbb"
    for name, options in ((reader, {"snapshot_root": str(other)}), (stranger, {})):
        folder = run.output / "analyses" / name
        folder.mkdir(parents=True)
        state = {"analysis_id": name, "kind": "vsc-compare", "status": "completed", "label": "L", "options": options, "row_count": 2}
        (folder / "analysis.json").write_text(json.dumps(state), encoding="utf-8")
        (folder / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    add_files(run, {}, [{"artifact_type": "x", **row} for row in records])
    for index, header, known in ((0, "내보낼 때 계산한 SHA-256", sha256(b"from analysis")), (1, "원본 크기(byte)", NOT_APPLICABLE)):
        rows = {name: {"collection": "analysis", "kind": name, "locator": f"/rows/{index}"} for name in (reader, stranger)}
        rows["artifact"] = record(len(run.records) - 2 + index)
        for order in ([reader, stranger, "artifact"], ["artifact", stranger, reader]):
            said = dict(zip(order, run.table([rows[name] for name in order], include_files=True), strict=True))
            assert [name for name in order if said[name][header] == known] == [reader], (index, order)


@pytest.mark.parametrize("name", ["a" * 110 + ".docx", "\U0001f600" + "a" * 100 + ".docx", "\U0001f600" * 10 + "a" * 90 + ".docx"])
@pytest.mark.parametrize("length", [103, 104, 130])
def test_the_finished_copy_has_a_path_that_windows_opens(tmp_path: Path, length: int, name: str) -> None:
    folder = tmp_path.resolve()
    room = length - len(str(folder)) - 1
    if room < 1:
        pytest.skip("the temporary folder is longer than the case")
    run = Run(folder, output="o" * room)
    with run.client, patch.object(selection_export, "os", SimpleNamespace(name="nt")):
        try:
            add_files(run, {name: b"data"}, [])
        except OSError:
            pytest.skip("this system refuses the path of the original")
        summary = run.export([run.file_row(name)], include_files=True)
        assert run.client.get(str(summary["download_url"])).status_code == 200
    (copy,) = (run.output / "extract" / str(summary["name"]) / "원본 파일").iterdir()
    assert windows_path_length(str(copy)) <= 259 and copy.name.endswith(".docx")


@pytest.mark.parametrize("include_files", [True, False])
def test_a_folder_that_leaves_no_room_for_a_name_is_refused_before_anything_is_written(run: Run, include_files: bool) -> None:
    extract = str(run.output / "extract")
    deep = Path(extract, "s" * (230 - len(extract)))
    ended = threading.Event()
    with patch.object(runner, "TERMINAL_HOOKS", [lambda _context: ended.set()]), patch.object(selection_export, "os", SimpleNamespace(name="nt")), \
            patch.object(selection_export, "_finished_folder", lambda _ctx: deep):
        answer = run.client.post(run.url, json={"rows": [run.file_row("계약서.txt")], "include_files": include_files})
        assert ended.wait(30)
    state = run.client.get(f"{run.url}/{answer.json()['export_id']}").json()
    assert state["status"] == "failed" and "경로가 너무 길어" in state["error"]
    assert not (run.output / "extract").exists()


def test_a_text_stored_in_part_is_marked_beside_very_many_details(run: Run) -> None:
    many = {f"k{number:03d}": number for number in range(300)}
    records = [{"artifact_type": "x", "details": dict(many)} for _ in range(3)]
    records += [{"artifact_type": "x", "details": {**many, "body": "앞부분", "body_truncated": True}}, *({"artifact_type": "x", "details": {"body": "b"}} for _ in range(5))]
    add_files(run, {}, records)
    rows = [record(len(run.records) - len(records) + index) for index in range(len(records))]
    for format_name in ("json", "xlsx"):
        cut = next(value for key, value in run.table(rows, format_name)[3].items() if "body" in key and value.startswith("앞부분"))
        assert cut.endswith("[처리할 때 앞부분만 저장함]"), format_name


def test_no_path_of_this_computer_is_in_a_name_or_in_the_place_of_a_result(run: Run) -> None:
    add_files(run, {}, [{"artifact_type": "x", "path": str(run.root / "copy.txt"), "details": {"name": str(run.root / "my copy.txt")}}])
    (named,) = run.table([record(len(run.records) - 1)])
    assert named["이름·내용"].startswith("kim.E01 › ") and named["이름·내용"].endswith("my copy.txt")
    source = {"output": "artifacts_registry", "output_path": str(run.output / "rapidtriage-artifacts-registry.json"), "pointer": "/artifacts/0/details/x"}
    path, summary_path = run.output / "rapidtriage-indicators.json", run.output / "rapidtriage-run-summary.json"
    path.write_text(json.dumps({"command": "indicators", "indicators": [{"type": "url", "value": "http://x", "sources": [source]}]}), encoding="utf-8")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["outputs"]["indicators"] = str(path)
    event = {"timestamp": "2026-01-01T00:00:00+00:00", "event_type": "x", "details": {"source_record": {"input_file": source["output_path"], "row_index": 2}}}
    (run.output / "rapidtriage-timeline.json").write_text(json.dumps({"command": "timeline", "events": [event]}), encoding="utf-8")
    summary["outputs"]["timeline"] = str(run.output / "rapidtriage-timeline.json")
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    run.run_id = run.store.import_completed_run(run.output).run_id
    run.url = f"/api/runs/{run.run_id}/selection-export"
    for found in run.table([{"collection": "indicators", "locator": "/indicators/0"}, {"collection": "timeline", "locator": "/events/0"}]):
        texts = " ".join(found.values())
        assert "rapidtriage-artifacts-registry.json" in texts and run.output.name + "/" not in texts.replace("\\", "/")


def test_every_verdict_is_read_however_many_there_are(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    # WHY: a verdict past a limit was written as "기록 없음", as if nobody had looked at the row.
    monkeypatch.setattr(selection_export, "MARKS_READ", 1, raising=False)
    case = run.client.post(f"/api/runs/{run.run_id}/case-db/ensure", json={}).json()
    rows = [run.file_row("계약서.txt"), run.file_row("changed.txt")]
    for number, row in enumerate(rows):
        mark = {"database": case["database"], "case_id": case["case_id"], "run_id": run.run_id, "status": "relevant", "note": f"메모 {number}", "targets": [row]}
        answer = run.client.post("/api/case-db/review-batch", json=mark)
        assert answer.status_code == 200, answer.text
    assert [row["메모"] for row in run.table(rows)] == ["메모 0", "메모 1"]


def test_an_export_too_large_to_download_says_so_at_once(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(selection_export, "EXTRACT_ZIP_MAX_BYTES", 100)
    ended = threading.Event()
    with patch.object(runner, "TERMINAL_HOOKS", [lambda _context: ended.set()]):
        answer = run.client.post(run.url, json={"rows": [record(0)], "format": "csv"})
        assert ended.wait(30)
    state = run.client.get(f"{run.url}/{answer.json()['export_id']}").json()
    assert state["status"] == "failed" and "나누어" in state["error"]
    assert not list((run.output / "extract").glob("selection-*"))


@pytest.mark.parametrize("read_only", [False, True])
@pytest.mark.parametrize(("evidence", "output"), [("evidence", "evidence"), ("evidence", "evidence/run"), ("run/extract", "run"), ("run/extract/a/b", "run")])
def test_copies_are_not_written_into_a_folder_that_overlaps_the_evidence(tmp_path: Path, evidence: str, output: str, read_only: bool) -> None:
    run = Run(tmp_path.resolve(), source_type="folder", evidence=evidence, output=output, read_only=read_only)
    before = sorted(run.root.rglob("*"))
    with run.client:
        answer = run.client.post(run.url, json={"rows": [run.file_row("계약서.txt")], "include_files": True})
    assert answer.status_code == 409
    assert "원본 파일의 사본을 만들지 않았습니다" in answer.json()["detail"]
    assert sorted(run.root.rglob("*")) == before


def test_a_read_only_run_beside_its_evidence_writes_the_copies_into_the_result_folder_only(tmp_path: Path) -> None:
    run = Run(tmp_path.resolve(), source_type="folder", read_only=True)
    before = {path: path.read_bytes() for path in run.root.rglob("*") if path.is_file()}
    with run.client:
        assert run.export([run.file_row("계약서.txt")], include_files=True)["file_count"] == 1
    assert {path: path.read_bytes() for path in run.root.rglob("*") if path.is_file()} == before


def leftover(run: Run, name: str, *, kind: str = "selection-export", pid: int, boot: int | None = None) -> Path:
    """The folder of an export whose process ended while it wrote, with one copy in it."""
    folder = run.output / "analyses" / f"20260301T000000-{name}"
    (folder / "work" / "원본 파일").mkdir(parents=True)
    (folder / "work" / "원본 파일" / "00001_a.txt").write_bytes(b"copy")
    owner = {"pid": pid, "boot_id": boot_id() if boot is None else boot, "heartbeat_at": time.time()}
    state = {"analysis_id": folder.name, "kind": kind, "status": "running", "created_at": "2026-03-01T00:00:00+00:00", "_owner": owner}
    (folder / "analysis.json").write_text(json.dumps(state), encoding="utf-8")
    return folder / "work"


def test_the_next_start_removes_the_copies_a_killed_export_left(run: Run) -> None:
    with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as other:
        ended = leftover(run, "aaaaaaaa", pid=other.pid, boot=1)
        running = leftover(run, "bbbbbbbb", pid=other.pid)
        analysis = leftover(run, "cccccccc", kind="ntfs-meta", pid=other.pid, boot=1)
        with TestClient(create_app(run.store, auth_token=TOKEN)):
            pass
        assert not ended.exists() and ended.parent.is_dir()
        assert running.is_dir() and analysis.is_dir()
        other.communicate(b"\n")
    with TestClient(create_app(run.store, auth_token=TOKEN)):
        pass
    assert not running.exists()
    assert run.store.state_notices == ()


def test_a_linked_folder_is_not_followed_and_copies_that_cannot_be_removed_are_named(run: Run, tmp_path: Path) -> None:
    linked, held = leftover(run, "aaaaaaaa", pid=1, boot=1), leftover(run, "bbbbbbbb", pid=1, boot=1)
    elsewhere = tmp_path / "elsewhere"
    linked.rename(elsewhere)
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(elsewhere), str(linked))
    else:
        linked.symlink_to(elsewhere, target_is_directory=True)
    remove = shutil.rmtree

    def refuse(path: Path, **options: object) -> None:
        if Path(path) == held:
            raise PermissionError(13, "in use")
        remove(path, **options)

    with patch("rapidtriage.api.app.runops.selection_export.shutil.rmtree", refuse), TestClient(create_app(run.store, auth_token=TOKEN)):
        pass
    assert (elsewhere / "원본 파일" / "00001_a.txt").read_bytes() == b"copy"
    (notice,) = run.store.state_notices
    assert str(held) in notice and "지우지 못했습니다" in notice
