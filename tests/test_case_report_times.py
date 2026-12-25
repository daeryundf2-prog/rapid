"""Times of a case report: what the evidence leaves open is said, and one field never lends its zone to another."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.report_times import short_time, time_lines
from rapidtriage.core.timeline import build_timeline_report
from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.file_events import extract_file_events
from rapidtriage.core.timeline.run import run_timeline

OPEN = "(증거에 적힌 현지 시각, 시간대 미확정)"


def _report(folder: Path, payload: dict[str, object], pointer: str, snapshot: dict[str, object]) -> str:
    file = folder / "output.json"
    file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    item = {
        "bookmark_id": "B-1", "summary": "s", "tags": [], "note": "", "review": {"status": "relevant", "include_in_report": True},
        "reference": {"command": payload["command"], "file": str(file), "pointer": pointer}, "snapshot": snapshot,
        "evidence": {"name": "a.bin", "path": "/e/a.bin", "size": 1, "hashes": {"sha256": "ab"}},
    }
    return build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": [item]})


def _facts(report: str) -> dict[str, str]:
    block = report.split("### 2.1 ", 1)[1].split("\n#", 1)[0]
    return dict(re.findall(r"^\| ([^|]+) \| (.*) \|$", block, re.MULTILINE))


def test_a_recorded_day_of_the_timeline_is_not_printed_as_midnight(tmp_path: Path) -> None:
    listed = {"candidates": [{"path": "/e/a.txt", "time_origin": "filesystem", "fs_accessed_at": "2024-03-02", "fs_timezone": "local-unknown"}]}
    rows = [
        {"artifact_type": "windows-installed-program", "path": "SOFTWARE", "details": {"display_name": "x", "install_date": "20240302"}},
        {"artifact_type": "mobile-call", "path": "calls.csv", "details": {"timestamp": "2024-03-02", "timestamp_timezone": "local-unknown"}},
    ]
    events = [
        *extract_file_events(listed, Path("f.json")),
        *extract_artifact_events({"kind": "windows-registry", "artifacts": rows}, Path("a.json")),
    ]
    assert len(events) == 3
    for index, event in enumerate(events):
        # WHY: a case saved by an earlier version holds a midnight timestamp for the day.
        report = _report(tmp_path, {"command": "timeline", "events": events}, f"/events/{index}", {"timestamp": event["timestamp"]})
        assert "2024-03-02 (날짜만 기록됨)" in _facts(report).values()
        assert "00:00:00" not in report.split("## 부록", 1)[0]
        assert "| 2024-03-02 (날짜만 기록됨) |" in report


def test_each_time_of_a_record_keeps_its_own_zone(tmp_path: Path) -> None:
    details = {
        "subject": "회의", "timezone": "UTC", "start": "2024-01-15T01:00:00+00:00",
        "end": "2024-01-15T11:00:00", "end_timezone": "local-unknown",
    }
    payload = {"command": "artifacts", "kind": "email", "artifacts": [{"artifact_type": "calendar-event", "path": "/e/a.ics", "details": details}]}
    facts = _facts(_report(tmp_path, payload, "/artifacts/0", {}))

    assert facts["시작 시각"] == "2024-01-15 10:00:00 (KST, UTC+09:00) / 2024-01-15 01:00:00 (UTC)"
    assert facts["종료 시각"] == f"2024-01-15 11:00:00 {OPEN}"


@pytest.mark.parametrize("label", ["local-unknown", "exif-local", "UTC", ""])
def test_a_written_offset_wins_over_the_label_of_the_row(label: str) -> None:
    assert time_lines("2024-01-15T01:00:00+00:00", label) == ["2024-01-15 10:00:00 (KST, UTC+09:00)", "2024-01-15 01:00:00 (UTC)"]
    assert short_time("2024-01-15T10:00:00+09:00", label) == "2024-01-15 10:00:00"


def test_a_label_is_read_as_what_it_states() -> None:
    assert time_lines("2024-01-15T10:00:00", "+09:00") == time_lines("2024-01-15T01:00:00Z")
    assert time_lines("2024-01-15T10:00:00", "local-unknown") == [f"2024-01-15 10:00:00 {OPEN}"]
    assert time_lines("2024-01-15T10:00:00", "Korea Standard Time") == ["2024-01-15 10:00:00 (증거에 적힌 시각, 시간대 표기 Korea Standard Time)"]
    assert short_time("2024-01-15T10:00:00", "Korea Standard Time") == "2024-01-15 10:00:00 (Korea Standard Time)"


def test_the_timeline_counts_the_times_it_merged_into_other_events(tmp_path: Path) -> None:
    same, later = "2025-05-28T01:00:00+00:00", "2025-05-28T02:00:00+00:00"
    rows = [
        {"path": name, "time_origin": "filesystem", "fs_created_at": same, "fs_modified_at": modified}
        for name, modified in (("/e/a.docx", same), ("/e/b.docx", later))
    ]
    listing, documents, artifacts = (tmp_path / name for name in ("files.json", "docs.json", "artifacts.json"))
    listing.write_text(json.dumps({"command": "files", "root": "/e", "summary": {}, "candidates": rows}), encoding="utf-8")
    documents.write_text(json.dumps({"command": "docs", "summary": {}, "candidates": [], "results": []}), encoding="utf-8")
    artifacts.write_text(json.dumps({"command": "artifacts", "kind": "browser", "summary": {}, "artifacts": []}), encoding="utf-8")
    payload = run_timeline(files_inputs=[listing], docs_inputs=[documents], artifacts_inputs=[artifacts])

    assert payload["summary"]["event_type_counts"] == {"file-created": 2, "file-modified": 1}
    assert payload["summary"]["merged_event_type_counts"] == {"file-modified": 1}
    assert "- `file-modified`: 1 (같은 시각의 다른 종류 이벤트에 합쳐진 1건 별도)" in build_timeline_report(payload)


def test_file_name_times_that_differ_are_shown_without_a_verdict(tmp_path: Path) -> None:
    times = {f"fn_{name}_at": "2015-03-24T18:48:41+00:00" for name in ("created", "modified", "mft_modified", "accessed")}
    row = {"path": "/e/a.docx", "name": "a.docx", "categories": ["documents"], "fs_created_at": "2015-03-24T18:48:41+00:00", **times}
    label = "NTFS 파일 이름 기록($FILE_NAME)의 시각"
    for differ in ("만든 시각, 접근 시각", "수정 시각, 접근 시각", ""):
        report = _report(tmp_path, {"command": "files", "candidates": [{**row, "fn_times_differ_ko": differ}]}, "/candidates/0", {})
        shown = _facts(report).get(label, "")
        assert bool(shown) == ("만든 시각" in differ)
        if shown:
            assert "기본 시각과 다른 것: 만든 시각, 접근 시각" in shown
            assert "조작했다고 볼 수 없습니다" in shown
