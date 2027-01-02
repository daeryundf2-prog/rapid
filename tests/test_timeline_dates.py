import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from rapidtriage.core.case import source_row_time
from rapidtriage.core.search_index.row_values import doc_time
from rapidtriage.core.timeline import (
    build_timeline_report,
    event_utc_ticks,
    extract_artifact_events,
    run_timeline,
)
from rapidtriage.core.timeline.file_events import (
    extract_document_candidate_events,
    extract_file_events,
)
from rapidtriage.core.timeline_export import build_unified_timeline_export


def _run(folder: Path, zone: str, day: str = "2024-05-01") -> dict:
    files, docs, artifacts = (folder / name for name in ("files.json", "docs.json", "artifacts.json"))
    path = "자료/보고서.hwp"
    payload = run_timeline(
        root=folder, files_inputs=[files], docs_inputs=[docs], artifacts_inputs=[artifacts],
        input_payloads={
            str(files): {"command": "files", "candidates": [{"path": path, "fs_modified_at": day, "fs_timezone": zone}]},
            str(docs): {"command": "docs", "results": [{"path": path, "matched_keywords": ["보고"]}]},
            str(artifacts): {"command": "artifacts", "artifacts": []},
        },
    )
    timeline = folder / "timeline.json"
    timeline.write_text(json.dumps(payload), encoding="utf-8")
    (folder / "rapidtriage-run-summary.json").write_text(json.dumps({"outputs": {"timeline": str(timeline)}}), encoding="utf-8")
    return payload


@pytest.mark.parametrize(("zone", "minute"), [
    ("UTC", "2024-05-01T12:00Z"), ("+09:00", "2024-04-30T15:01Z"), ("local-unknown", "2024-05-01T23:00Z"),
])
def test_a_minute_in_a_recorded_day_is_only_a_possible_match(tmp_path: Path, zone: str, minute: str) -> None:
    payload = _run(tmp_path, zone)
    result = build_unified_timeline_export(tmp_path, start=minute, end=minute)
    assert result["events"] == []
    assert {row["source"] for row in result["zone_undetermined_events"]} == {"files", "docs"}
    assert [source_row_time(row) for row in payload["events"]] == ["2024-05-01"] * 2
    assert all(event_utc_ticks(row) is None for row in payload["events"])
    assert payload["summary"]["offset_timezone_relabelled_utc"] == 0
    assert payload["summary"]["timezone"]["date_only_event_count"] == 2
    assert payload["summary"]["timezone"]["local_wall_clock_earliest"] is None
    assert build_timeline_report(payload).count("`2024-05-01`") == 2
    assert payload["summary"]["earliest_event_at"] is payload["summary"]["latest_event_at"] is None


def test_a_full_day_requires_both_boundaries_at_the_recorded_offset(tmp_path: Path) -> None:
    _run(tmp_path, "+09:00")
    start, end = "2024-04-30T15:00Z", "2024-05-01T14:59:59.9999999Z"
    result = build_unified_timeline_export(tmp_path, start=start, end=end)
    assert len(result["events"]) == 2
    assert result["summary"]["earliest_event_at"] is None
    assert all(row["zone_status"] == "date-only" for row in result["events"])
    partial = build_unified_timeline_export(tmp_path, start=start, end=end[:-2] + "8Z")
    assert not partial["events"] and len(partial["zone_undetermined_events"]) == 2
    after = build_unified_timeline_export(tmp_path, start="2024-05-01T15:00Z")
    assert not after["events"] and not after["zone_undetermined_events"]


@pytest.mark.parametrize(("day", "first", "last"), [
    ("2024-03-10", "2024-03-10T05:00Z", "2024-03-11T03:59Z"),
    ("2024-11-03", "2024-11-03T04:00Z", "2024-11-04T04:59Z"),
])
def test_assuming_a_zone_does_not_supply_a_missing_time(tmp_path: Path, day: str, first: str, last: str) -> None:
    _run(tmp_path, "local-unknown", day)
    result = build_unified_timeline_export(tmp_path, start=first, end=last, assume_local_timezone="America/New_York")
    assert len(result["events"]) == 2 and all("assumed_utc" not in row for row in result["events"])
    partial = build_unified_timeline_export(tmp_path, start=last, end=last, assume_local_timezone="America/New_York")
    assert not partial["events"] and len(partial["zone_undetermined_events"]) == 2


def test_scanned_document_inherits_only_the_recorded_day() -> None:
    times = {}
    candidate = {"path": "가.txt", "fs_modified_at": "2024-05-01", "fs_timezone": "local-unknown"}
    extract_file_events({"candidates": [candidate]}, Path("files.json"), file_times=times)
    doc, = extract_document_candidate_events([SimpleNamespace(path="가.txt")], Path("docs.json"), file_times=times)
    assert source_row_time(doc) == "2024-05-01"
    assert "날짜만 기록됨" in doc["summary"]


def test_install_day_and_a_recorded_midnight_are_distinct() -> None:
    details = {"install_date": "20240501", "timestamp": "2024-05-01T00:00:00",
               "timestamp_kind": "updated", "timestamp_timezone": "local-unknown"}
    row = {"artifact_type": "windows-installed-program", "path": "SOFTWARE", "details": details}
    events = extract_artifact_events({"artifacts": [row]}, Path("artifacts.json"))
    assert {e["timestamp_kind"]: source_row_time(e) for e in events} == {
        "installed": "2024-05-01", "updated": "2024-05-01T00:00:00",
    }


def test_wide_range_cannot_confirm_a_nonexistent_local_time(tmp_path: Path) -> None:
    _run(tmp_path, "local-unknown", "2024-03-10")
    path = tmp_path / "timeline.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    gap = {"timestamp": "2024-03-10T02:30:00", "timezone": "local-unknown"}
    data["events"].append(gap)
    path.write_text(json.dumps(data), encoding="utf-8")
    result = build_unified_timeline_export(tmp_path, start="2024-03-09", end="2024-03-11", assume_local_timezone="America/New_York")
    assert [e["zone_status"] for e in result["events"]] == ["date-only"] * 2
    assert [e["raw"] for e in result["zone_undetermined_events"]] == [gap]


@pytest.mark.parametrize(("stamp", "hour"), [
    ("2024-05-01T10:00Z", "10"), ("2024-05-01T10:00:00z", "10"),
    ("2024-05-01T10:00:00+09", "01"), ("2024-05-01t10:00:00+0900", "01"),
    ("20240501T100000+0900", "01"),
])
def test_explicit_zone_takes_precedence_over_a_separate_offset(stamp: str, hour: str) -> None:
    for zone in ("+09:00", "local-unknown"):
        details = {"timestamp": stamp, "timestamp_kind": "observed", "timestamp_timezone": zone}
        row = {"artifact_type": "lab-entry", "details": details}
        event, = extract_artifact_events({"artifacts": [row]}, Path("events.json"))
        assert event["timestamp"] == f"2024-05-01T{hour}:00:00+00:00"
        assert event["timezone"] == "UTC"
        assert doc_time(stamp, zone, "event") == doc_time(event["timestamp"], "UTC", "event")


@pytest.mark.parametrize("clock", ["20240501T190000", "2024-05-01t19:00:00", "2024-05-01T19:00:00"])
def test_short_offsets_keep_distinct_ticks_of_one_file(clock: str) -> None:
    candidate = {"path": "a", "fs_timezone": "+09:00", "fs_created_at": clock + ".1234561+09", "fs_modified_at": clock + ".1234567+09"}
    rows = extract_file_events({"candidates": [candidate]}, Path("files.json"))
    assert [row["timestamp"] for row in rows] == ["2024-05-01T10:00:00.1234561+00:00", "2024-05-01T10:00:00.1234567+00:00"]
