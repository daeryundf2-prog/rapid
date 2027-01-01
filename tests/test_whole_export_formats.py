"""POST /api/runs/{id}/artifact-export?format=…: the whole export as XLSX, CSV and JSON says the same."""

from __future__ import annotations

import csv
import io
import json
import threading
import zipfile
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

pytest.importorskip("fastapi")

from openpyxl import load_workbook

from rapidtriage.api.app.analyses import runner
from rapidtriage.core.artifact_export import infer_header_pairs
from rapidtriage.core.source_file_info import (
    COMPUTED_FIELDS,
    NOT_APPLICABLE,
    NOT_RECORDED,
    SOURCE_FILE_FIELDS,
    UNREADABLE,
)
from tests.test_selection_export import (
    FORMULA,
    SI_TEXT,
    Run,
    add_files,
    read_table,
    record,
    sha256,
)

NAMES = {"xlsx": "rapidtriage-artifact-export.xlsx", "csv": "rapidtriage-artifact-export.csv", "json": "rapidtriage-artifact-export.json"}


@pytest.fixture
def run(tmp_path: Path) -> Iterator[Run]:
    made = Run(tmp_path.resolve())
    with made.client:
        yield made


def whole_export(run: Run, format_name: str) -> tuple[str, bytes]:
    """The name and the bytes of the whole export the server hands out."""
    ended = threading.Event()
    url = f"/api/runs/{run.run_id}/artifact-export"
    with patch.object(runner, "TERMINAL_HOOKS", [lambda _context: ended.set()]):
        assert run.client.post(url, params={"format": format_name}).status_code == 202
        assert ended.wait(30)
    answer = run.client.get(f"{url}/file")
    assert answer.status_code == 200, answer.text
    return answer.headers["content-disposition"], answer.content


def whole_rows(data: bytes, format_name: str) -> list[dict[str, str]]:
    """Header and text of every filled cell of the only kind."""
    if format_name == "json":
        payload = json.loads(data)
        (kind,) = payload["kinds"]
        assert kind["row_count"] == len(kind["rows"])
        return read_table(json.dumps(kind).encode(), "json")
    if format_name == "xlsx":
        _title, headers, *rows = load_workbook(io.BytesIO(data)).worksheets[1].iter_rows(values_only=True)
        return [{str(header): str(value).upper() if isinstance(value, bool) else str(value) for header, value in zip(headers, row, strict=True) if value not in (None, "")} for row in rows]
    return read_table(data, "csv")


def test_the_three_formats_give_the_same_values_and_the_information_of_the_original(run: Run) -> None:
    tables = {}
    for format_name, name in NAMES.items():
        disposition, data = whole_export(run, format_name)
        assert name in disposition
        tables[format_name] = whole_rows(data, format_name)
    unguarded = [{key: value.removeprefix("'") for key, value in row.items()} for row in tables["csv"]]
    floats = [{key: "1" if value == "1.0" else value for key, value in row.items()} for row in tables["json"]]
    assert [{key: "1" if value == "1.0" else value for key, value in row.items()} for row in unguarded] == floats == tables["xlsx"]
    assert tables["csv"][0]["value_name"] == f"'{FORMULA}"
    hive, _outside, folder, no_path, unlisted = tables["json"]
    assert (hive["수정한 시각"], hive["원본 크기(byte)"]) == (SI_TEXT, "400")
    assert folder["원본 크기(byte)"] == NOT_APPLICABLE
    assert no_path["원본 전체 경로"] == unlisted["원본 크기(byte)"] == NOT_RECORDED
    assert {header for key, header in SOURCE_FILE_FIELDS.items() if key not in COMPUTED_FIELDS} <= hive.keys()
    assert not [header for header in hive if header.startswith("내보낼 때")]


@pytest.mark.parametrize("name", ["C:\\사건\\kim\ud800.txt", "C:\\a\x00b", "~$보고서.docx", "가" * 300, "c/" * 2500])
def test_a_place_that_this_system_cannot_open_does_not_stop_an_export(run: Run, name: str) -> None:
    path = name if name.startswith(("C:", "~")) else str(run.root / name)
    add_files(run, {}, [{"artifact_type": "x", "path": path, "details": {"name": "n"}}])
    rows = whole_rows(whole_export(run, "json")[1], "json")
    assert len(rows) == len(run.records) and rows[-1]["원본 크기(byte)"] == NOT_RECORDED
    (row,) = run.table([record(len(run.records) - 1)], include_files=True)
    assert row["내보낼 때 계산한 SHA-256"] == UNREADABLE


def test_a_folder_without_permission_does_not_stop_an_export(run: Run) -> None:
    from rapidtriage.api.app.runops import file_records, selection_export

    def refuse(*_args: object, **_options: object) -> Path:
        raise PermissionError(13, "Permission denied")

    with patch.object(file_records, "resolve_allowed_source_file", refuse), patch.object(selection_export, "resolve_allowed_source_file", refuse):
        assert len(whole_rows(whole_export(run, "json")[1], "json")) == len(run.records)
        (row,) = run.table([record(4)], include_files=True)
    assert "권한이 없음" in row["ZIP에 넣은 원본 파일"]


def test_an_earlier_export_that_is_open_in_another_program_does_not_fail_the_new_one(run: Run) -> None:
    whole_export(run, "xlsx")
    unlink = Path.unlink

    def held(path: Path, missing_ok: bool = False) -> None:
        if path == run.output / NAMES["xlsx"]:
            raise PermissionError(13, "used by another process")
        unlink(path, missing_ok=missing_ok)

    with patch.object(Path, "unlink", held):
        disposition, _data = whole_export(run, "json")
    assert NAMES["json"] in disposition


def test_one_kind_as_csv_comes_with_the_cover_when_evidence_could_not_be_read(run: Run) -> None:
    with patch("rapidtriage.core.report_sections.lacking_evidence", lambda _summary: ["파티션 2"]):
        disposition, data = whole_export(run, "csv")
    assert ".zip" in disposition
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert "파티션 2" in archive.read("표지.csv").decode("utf-8-sig")


def test_a_flag_of_a_shortened_text_has_one_column() -> None:
    counts = {**{f"k{number}": 9 for number in range(254)}, "body": 9, "body_preview": 9, "body_truncated": 1}
    keys = [key for key, _header in infer_header_pairs({}, counts)]
    assert keys.count("details.body_truncated") == 1


def test_an_export_in_another_format_replaces_the_earlier_one_which_stays_in_the_history(run: Run) -> None:
    _disposition, workbook = whole_export(run, "xlsx")
    whole_export(run, "json")
    here = {path.name for path in run.output.glob("rapidtriage-artifact-export*") if path.is_file()}
    assert here == {"rapidtriage-artifact-export.json", "rapidtriage-artifact-export.audit.json"}
    (kept,) = (run.output / "rapidtriage-artifact-export-history").rglob(NAMES["xlsx"])
    assert kept.read_bytes() == workbook
    audit = json.loads((run.output / "rapidtriage-artifact-export.audit.json").read_text(encoding="utf-8"))
    assert audit["integrity"]["generated_outputs"][0]["sha256"] == sha256((run.output / NAMES["json"]).read_bytes())
    (entry,) = (entry for entry in run.client.get(f"/api/runs/{run.run_id}/dashboard").json()["exports"] if entry["type"] == "artifact-export")
    assert entry["label"] == "전체 아티팩트 (JSON)"


def test_several_kinds_are_one_csv_file_each_in_a_zip_and_json_stays_valid(run: Run) -> None:
    summary = json.loads((run.output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
    second = run.output / "rapidtriage-artifacts-usb.json"
    second.write_text('{"kind": "usb", "artifacts": [{"details": {"name": "키", "ratio": NaN}}]}', encoding="utf-8")
    summary["outputs"]["artifacts_usb"] = str(second)
    (run.output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    run.run_id = run.store.import_completed_run(run.output).run_id
    _disposition, data = whole_export(run, "csv")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert len(archive.namelist()) == 3
        cover = dict(csv.reader(io.StringIO(archive.read("표지.csv").decode("utf-8-sig"))))
        assert cover["읽지 못한 산출물"] == "없음"
        assert all(archive.read(name).startswith(b"\xef\xbb\xbf") for name in archive.namelist())
        assert [row["이름"] for row in read_table(archive.read("usb.csv"), "csv")] == ["키"]

    def refuse(name: str) -> None:
        raise AssertionError(name)

    _disposition, data = whole_export(run, "json")
    assert [kind["type"] for kind in json.loads(data, parse_constant=refuse)["kinds"]] == ["registry", "usb"]
