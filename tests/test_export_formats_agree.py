"""One item says the same about its original file in the report, the exports and the reviewer bundle."""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from unittest.mock import patch

import pytest

pytest.importorskip("fastapi")

from openpyxl import load_workbook

from rapidtriage.api.app.helpers import default_case_path
from rapidtriage.core.case import source_row_sha256
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.source_file_info import (
    COMPUTED_FIELDS,
    HASH_DIFFERS,
    SOURCE_FILE_FIELDS,
    UNREADABLE,
)
from tests.test_selection_export import (
    Run,
    add_files,
    read_table,
    record,
    sha256,
)
from tests.test_whole_export_formats import whole_export, whole_rows

RECORDED = [header for key, header in SOURCE_FILE_FIELDS.items() if key not in COMPUTED_FIELDS]
ALL = [*SOURCE_FILE_FIELDS.values()]
FN_TIME = "2020-01-01T00:00:00+00:00"
Rows = list[dict[str, str]]


@pytest.fixture
def run(tmp_path: Path) -> Iterator[Run]:
    made = Run(tmp_path.resolve())

    def with_name_times(_scope: object, rows: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
        return [{**row, "ntfs": {"fn_modified_at": FN_TIME, "entry_number": 77}} for row in rows]

    # WHY: provenance: the $FN times and the record number come from a later analysis of the volume, which each output has to ask for.
    with made.client, patch("rapidtriage.api.app.runops.file_records.joined_files", with_name_times):
        yield made


def add_indicators(run: Run, *indicators: list[dict[str, object]]) -> None:
    """Give the run an indicators output with one indicator per list of ``sources``."""
    path, summary_path = run.output / "rapidtriage-indicators.json", run.output / "rapidtriage-run-summary.json"
    found = [{"type": "url", "value": f"http://x/{number}", "sources": sources} for number, sources in enumerate(indicators)]
    path.write_text(json.dumps({"command": "indicators", "indicators": found}), encoding="utf-8")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["outputs"]["indicators"] = str(path)
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    import_again(run)


def import_again(run: Run) -> None:
    run.run_id = run.store.import_completed_run(run.output).run_id
    run.url = f"/api/runs/{run.run_id}/selection-export"


def put_in_report(run: Run, *places: tuple[str, str]) -> None:
    """Mark rows for the report, as the console stores them: ``(output file, pointer)`` of each."""
    bookmarks = []
    for number, (output, pointer) in enumerate(places, start=1):
        file = run.output / f"rapidtriage-{output}.json"
        payload = json.loads(file.read_text(encoding="utf-8"))
        _root, member, index = pointer.split("/")
        row = payload[member][int(index)]
        bookmarks.append({
            "bookmark_id": f"B-{number}", "summary": "s", "tags": [], "note": "확인함", "snapshot": {"path": row.get("path")},
            "reference": {"command": payload["command"], "file": str(file), "pointer": pointer, "row_sha256": source_row_sha256(row)},
            "review": {"status": "relevant", "include_in_report": True},
        })
    case = {"command": "case", "case_id": "C-1", "title": "t", "bookmarks": bookmarks}
    default_case_path(run.store, run.run_id).write_text(json.dumps(case), encoding="utf-8")


def report(run: Run) -> dict[str, bytes]:
    answer = run.client.post(f"/api/runs/{run.run_id}/case-report", json={})
    assert answer.status_code == 200, answer.text
    files = {name: run.client.get(f"/api/runs/{run.run_id}/case-report/file/{name}") for name in ("md", "html", "docx", "pdf", "xlsx", "manifest")}
    assert {name: answer.status_code for name, answer in files.items()} == dict.fromkeys(files, 200)
    return {name: answer.content for name, answer in files.items()}


def bundle(run: Run) -> bytes:
    answer = run.client.post(f"/api/runs/{run.run_id}/reviewer-bundle", json={})
    assert answer.status_code == 200, answer.text
    return run.client.get(f"/api/runs/{run.run_id}/reviewer-bundle/file").content


def of_item(rows: Rows, name: str, headers: Sequence[str]) -> dict[str, str]:
    (row,) = (row for row in rows if row["원본 파일 이름"] == name)
    return {header: row[header] for header in headers}


def bundled(archive: bytes) -> tuple[Rows, Rows]:
    with zipfile.ZipFile(io.BytesIO(archive)) as members:
        return tuple(read_table(members.read(f"rapidtriage-case-report.{suffix}"), suffix) for suffix in ("xlsx", "csv"))  # type: ignore[return-value]


def test_a_record_has_the_same_original_file_in_every_output(run: Run) -> None:
    put_in_report(run, ("artifacts-registry", "/artifacts/0"))
    listed = {
        "report": read_table(report(run)["xlsx"], "xlsx"),
        **{f"whole {name}": [row for row in whole_rows(whole_export(run, name)[1], name) if row.get("원본 파일 이름") == "NTUSER.DAT"] for name in ("xlsx", "csv", "json")},
        **{f"selected {name}": run.table([record(0)], name) for name in ("xlsx", "csv", "html", "json")},
    }
    listed["bundle xlsx"], listed["bundle csv"] = bundled(bundle(run))
    said = {name: of_item(rows, "NTUSER.DAT", RECORDED) for name, rows in listed.items()}
    first = said["report"]
    assert first["$FN에 적힌 시각"].startswith("수정한 시각 2020-01-01 09:00:00")
    assert first["원본 크기(byte)"] == "400" and first["이 행의 출처"].endswith("1번째 행")
    assert {name: info for name, info in said.items() if info != first} == {}


def test_files_have_the_same_hashes_and_sizes_in_the_report_and_its_lists(run: Run) -> None:
    names = ["계약서.txt", "changed.txt", "deleted/7-old.txt", "fat.txt", "copy.txt"]
    put_in_report(run, *(("files", run.file_row(name)["locator"]) for name in names))
    written = report(run)
    lists = {"report": read_table(written["xlsx"], "xlsx"), "selected": run.table([run.file_row(name) for name in names])}
    lists["bundle xlsx"], lists["bundle csv"] = bundled(bundle(run))
    text = written["md"].decode("utf-8")
    for name in names:
        (first, *others) = (of_item(rows, Path(name).name, ALL) for rows in lists.values())
        assert others == [first] * 3, name
        assert first["내보낼 때 계산한 SHA-256"] == sha256(run.contents[name])
        assert first["내보낼 때 계산한 SHA-256"] in text
        assert UNREADABLE not in first.values()
    assert of_item(lists["report"], "changed.txt", ALL)["두 해시 비교"] == HASH_DIFFERS
    assert "| 크기 | 9바이트 |" in text


def test_an_indicator_names_the_same_file_in_the_report_and_the_export(run: Run) -> None:
    # WHY: evidence: the first file the indicator was found in is gone, so both have to name the next one.
    sources = [{"source_path": str(run.root / name)} for name in ("gone.txt", "계약서.txt")]
    add_indicators(run, sources)
    put_in_report(run, ("indicators", "/indicators/0"))
    row = {"collection": "indicators", "locator": "/indicators/0"}
    lists = [read_table(report(run)["xlsx"], "xlsx"), run.table([row]), *bundled(bundle(run))]
    assert [of_item(rows, "계약서.txt", RECORDED) for rows in lists] == [of_item(lists[0], "계약서.txt", RECORDED)] * 4


def test_an_indicator_of_a_moved_run_has_the_record_of_its_file_in_every_list(tmp_path: Path) -> None:
    run = Run(tmp_path.resolve(), evidence="run/stage/files")
    summary_path = run.output / "rapidtriage-run-summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["source"]["stage_dir"] = str(run.output / "stage")
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    with run.client:
        add_indicators(run, [{"source_path": str(run.root / "계약서.txt")}])
        run.output = run.output.rename(tmp_path.resolve() / "moved")
        import_again(run)
        put_in_report(run, ("indicators", "/indicators/0"))
        lists = [run.table([{"collection": "indicators", "locator": "/indicators/0"}]), read_table(report(run)["xlsx"], "xlsx"), *bundled(bundle(run))]
    (first, *others) = (of_item(rows, "계약서.txt", RECORDED) for rows in lists)
    assert first["처리할 때 기록한 SHA-256"] == sha256(run.contents["계약서.txt"])
    assert others == [first] * 3


def test_many_indicators_whose_files_are_gone_read_each_output_once(run: Run) -> None:
    from rapidtriage.api.app.runops import selection_export

    gone = [{"artifact_type": "x", "path": str(run.root / f"gone-{number}.txt"), "details": {"name": "n"}} for number in range(6)]
    add_files(run, {}, [*gone, {"artifact_type": "x", "path": str(run.root / "계약서.txt"), "details": {"name": "n"}}])
    at, output = len(run.records) - 7, str(run.output / "rapidtriage-artifacts-registry.json")

    def sources(*numbers: int) -> list[dict[str, object]]:
        return [{"output_path": output, "pointer": f"/artifacts/{at + number}/details/name"} for number in numbers]

    add_indicators(run, sources(0, 1, 2), sources(3, 4, 6), sources(5, 0))
    read, passes = selection_export.read_payload_records, []

    def counted(payload: Mapping[str, object], indexes: set[int]) -> object:
        passes.append(indexes)
        return read(payload, indexes)

    with patch.object(selection_export, "read_payload_records", counted):
        rows = run.table([{"collection": "indicators", "locator": f"/indicators/{number}"} for number in range(3)])
    assert [row["원본 파일 이름"] for row in rows] == ["gone-0.txt", "계약서.txt", "gone-5.txt"]
    assert len(passes) == 1


def test_the_report_gives_the_size_of_a_file_that_the_list_lacks(run: Run) -> None:
    (run.root / "unlisted.dat").write_bytes(b"12345")
    docs_path = run.output / "rapidtriage-docs.json"
    docs = json.loads(docs_path.read_text(encoding="utf-8"))
    docs["results"] = [{"path": str(run.root / "unlisted.dat"), "name": "unlisted.dat", "kind": "txt"}]
    docs_path.write_text(json.dumps(docs), encoding="utf-8")
    put_in_report(run, ("docs", "/results/0"))
    assert "| 크기 | 5바이트 |" in report(run)["md"].decode("utf-8")


def test_the_report_and_its_list_give_the_size_recorded_for_a_document_that_the_file_list_lacks(run: Run) -> None:
    (run.root / "unlisted.dat").write_bytes(b"12345")
    docs_path = run.output / "rapidtriage-docs.json"
    docs = json.loads(docs_path.read_text(encoding="utf-8"))
    docs["results"] = [{"path": str(run.root / "unlisted.dat"), "name": "unlisted.dat", "kind": "txt", "size": 9}]
    docs_path.write_text(json.dumps(docs), encoding="utf-8")
    put_in_report(run, ("docs", "/results/0"))
    written = report(run)
    assert of_item(read_table(written["xlsx"], "xlsx"), "unlisted.dat", ["원본 크기(byte)"]) == {"원본 크기(byte)": "9"}
    assert "| 크기 | 9바이트 |" in written["md"].decode("utf-8")


def test_indicators_behind_a_damaged_record_find_their_files_in_one_pass(run: Run) -> None:
    from rapidtriage.api.app.runops import selection_export

    records_path = run.output / "rapidtriage-artifacts-big.records.jsonl"
    lines = [json.dumps({"artifact_type": "x", "path": str(run.root / name), "details": {}}) for name in ("gone-1.txt", "x", "계약서.txt", "fat.txt")]
    lines[1] = '{"artifact_type": "x", "pa'
    records_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output, summary_path = run.output / "rapidtriage-artifacts-big.json", run.output / "rapidtriage-run-summary.json"
    output.write_text(json.dumps({"command": "artifacts", "kind": "big", "artifacts": [], "records_path": str(records_path), "record_count": 4}), encoding="utf-8")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    summary["outputs"]["artifacts_big"] = str(output)
    summary_path.write_text(json.dumps(summary), encoding="utf-8")
    add_indicators(run, *([{"output_path": str(output), "pointer": f"/artifacts/{at}/details/a"} for at in (0, last)] for last in (2, 3)))
    read, passes = selection_export.read_payload_records, []

    def counted(payload: Mapping[str, object], indexes: set[int]) -> object:
        passes.append(sorted(indexes))
        return read(payload, indexes)

    with patch.object(selection_export, "read_payload_records", counted), patch("rapidtriage.core.case.read_payload_record", side_effect=AssertionError):
        rows = run.table([{"collection": "indicators", "locator": f"/indicators/{number}"} for number in range(2)])
    assert [row["원본 파일 이름"] for row in rows] == ["계약서.txt", "fat.txt"]
    assert passes == [[0, 2, 3]]


def test_a_reported_row_with_a_path_that_starts_with_a_tilde_is_named_and_not_an_error(run: Run) -> None:
    add_files(run, {}, [{"artifact_type": "x", "path": "~$보고서.docx", "details": {"name": "n"}}])
    put_in_report(run, ("artifacts-registry", f"/artifacts/{len(run.records) - 1}"))
    for name in ("case-report", "reviewer-bundle"):
        answer = run.client.post(f"/api/runs/{run.run_id}/{name}", json={})
        assert answer.status_code == 409 and "~$보고서.docx" in answer.text, answer.text


def test_a_damaged_file_list_stops_neither_report_nor_export_after_an_analysis_of_the_volume(tmp_path: Path) -> None:
    run = Run(tmp_path.resolve())
    with run.client, patch("rapidtriage.api.app.runops.file_records.latest_parsed_ntfs_analysis", lambda _scope: {"analysis_id": "a"}):
        put_in_report(run, ("artifacts-registry", "/artifacts/0"))
        path = run.output / "rapidtriage-files.json"
        text = path.read_text(encoding="utf-8")
        path.write_text(text[: len(text) * 2 // 3], encoding="utf-8")
        assert report(run)["xlsx"] and bundle(run)
        assert len(whole_rows(whole_export(run, "json")[1], "json")) == len(run.records)


def test_the_report_keeps_files_apart_that_differ_only_in_case(run: Run) -> None:
    paths = [str(run.root / name) for name in ("Twin.txt", "twin.txt")]
    add_files(run, {"Twin.txt": b"one", "twin.txt": b"second"}, [{"artifact_type": "x", "path": path, "details": {"name": path[-8:]}} for path in paths])
    at = len(run.records) - 2
    put_in_report(run, ("artifacts-registry", f"/artifacts/{at}"), ("artifacts-registry", f"/artifacts/{at + 1}"))
    whole = [row for row in whole_rows(whole_export(run, "json")[1], "json") if row.get("원본 파일 이름", "").lower() == "twin.txt"]
    lists = [read_table(report(run)["xlsx"], "xlsx"), whole, run.table([record(at), record(at + 1)]), *bundled(bundle(run))]
    assert [sorted((row["원본 파일 이름"], row["원본 크기(byte)"]) for row in rows) for rows in lists] == [[("Twin.txt", "3"), ("twin.txt", "6")]] * 5


def test_a_name_that_is_a_path_of_this_computer_starts_at_the_evidence_in_every_list(run: Run) -> None:
    add_files(run, {}, [{"artifact_type": "x", "path": str(run.root / "copy.txt"), "details": {"name": str(run.root / "my copy.txt")}}])
    at = len(run.records) - 1
    put_in_report(run, ("artifacts-registry", f"/artifacts/{at}"))
    lists = [read_table(report(run)["xlsx"], "xlsx"), run.table([record(at)]), *bundled(bundle(run))]
    (title,) = {of_item(rows, "copy.txt", ["이름·내용"])["이름·내용"] for rows in lists}
    assert title.startswith("kim.E01 › ") and title.endswith("my copy.txt")


def test_the_report_names_its_list_with_the_hash_and_a_changed_list_is_found(run: Run) -> None:
    put_in_report(run, ("files", "/candidates/0"))
    written = report(run)
    digest = sha256(written["xlsx"])
    assert f"SHA-256 {digest}" in written["md"].decode("utf-8") and digest in written["html"].decode("utf-8")
    assert json.loads(written["manifest"])["files"]["xlsx"]["sha256"] == digest
    cover = load_workbook(io.BytesIO(written["xlsx"])).worksheets[0]
    assert "보고서에 넣은 항목 1건" in {row[0]: row[1] for row in cover.iter_rows(values_only=True) if len(row) > 1}["범위"]
    audit = json.loads((run.output / "rapidtriage-case-report.audit.md").read_text(encoding="utf-8"))
    assert digest in {row["sha256"] for row in audit["integrity"]["generated_outputs"]}
    history = run.client.get(f"/api/runs/{run.run_id}/dashboard").json()["exports"]
    assert "보고서의 원본 파일 목록 (XLSX)" in {entry["label"] for entry in history}
    path = run.output / "rapidtriage-case-report.xlsx"
    path.write_bytes(path.read_bytes() + b"x")
    assert run.client.get(f"/api/runs/{run.run_id}/case-report/file/xlsx").status_code == 409


@pytest.mark.parametrize("suffix", ["xlsx", "csv"])
def test_the_bundle_check_finds_a_changed_list(run: Run, tmp_path: Path, suffix: str) -> None:
    put_in_report(run, ("files", "/candidates/0"))
    data, name = bundle(run), f"rapidtriage-case-report.{suffix}"
    whole, changed = tmp_path / "whole.zip", tmp_path / "changed.zip"
    whole.write_bytes(data)
    assert verify_deliverable(whole)["counts"]["changed"] == 0  # type: ignore[index]
    with zipfile.ZipFile(whole) as source, zipfile.ZipFile(changed, "w") as target:
        assert sha256(source.read(name)) in source.read("rapidtriage-case-report.md").decode("utf-8")
        for member in source.namelist():
            target.writestr(member, source.read(member) + (b"x" if member == name else b""))
    assert [item["name"] for item in verify_deliverable(changed)["items"] if item["status"] == "changed"] == [name]  # type: ignore[index,union-attr]
