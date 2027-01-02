import json
from pathlib import Path

import pytest

from rapidtriage.core.artifact_profiles import read_payload_record
from rapidtriage.core.timeline import (
    TimelineBuilder,
    TimelineStats,
    extract_artifact_events,
)

STAMP = "2024-05-01T01:02:03Z"


@pytest.mark.parametrize("table", ["downloads", "moz_annos", ""])
def test_simultaneous_downloads_to_one_path_keep_each_source_row(table: str) -> None:
    rows = []
    for number in (11, 23):
        details = {
            "target_path": "받기/자료.zip",
            "source_url": f"https://example.test/{number}",
            "started_at": STAMP,
            "ended_at": STAMP,
        }
        if table:
            details.update(source_table=table, source_row_id=number)
        rows.append({"artifact_type": "browser-download", "path": "History", "details": details})
    builder = TimelineBuilder(TimelineStats())
    builder.extend(extract_artifact_events({"kind": "browser", "artifacts": rows}, Path("browser.json")))
    events = builder.events()
    assert [event["details"]["source_url"] for event in events] == [row["details"]["source_url"] for row in rows]
    assert [event["labels"] for event in events] == [["started", "ended"]] * 2


@pytest.mark.parametrize("has_table", [True, False])
def test_row_zero_in_two_exports_can_name_different_messages(has_table: bool) -> None:
    builder = TimelineBuilder(TimelineStats())
    for number in (11, 23):
        details = {"message_id": number, "timestamp": STAMP, "timestamp_kind": "message"}
        if has_table:
            details.update(source_table="messages", source_row_id=number)
        row = {"artifact_type": "mobile-message", "path": "기록.db", "details": details}
        builder.extend(extract_artifact_events({"kind": "mobile", "artifacts": [row]}, Path(f"{number}.json")))
    assert [(e["details"]["message_id"], e["details"]["source_record"]["input_file"]) for e in builder.events()] == [
        (11, "11.json"), (23, "23.json")
    ]


@pytest.mark.parametrize("prefix", ["", "null\n"])
def test_timeline_keeps_readable_records_and_counts_missing_rows(tmp_path: Path, prefix: str) -> None:
    records = tmp_path / "자료.jsonl"
    records.write_text(prefix + '{"artifact_type":"usn-record","details":{"timestamp":"2024-05-01T01:02:03Z"}}\n', encoding="utf-8")
    payload = {"kind": "windows-filesystem", "record_count": 2, "records_file": records.name}
    stats = TimelineStats()
    event, = extract_artifact_events(payload, tmp_path / "artifacts.json", stats=stats)
    assert event["timestamp_kind"] == "change"
    assert stats.as_dict()["missing_artifact_row_count"] == 1
    assert stats.row_truncation_disclosure()["windows-filesystem"]["missing_rows"] == 1


@pytest.mark.parametrize("recorded", [4, None])
@pytest.mark.parametrize("damaged", [b'{"artifact_type":"browser-visit","det', b'{"artifact_type":"browser-visit","path":"\xff"}', b"[]"])
@pytest.mark.parametrize("last", [True, False])
def test_a_damaged_record_costs_only_itself(tmp_path: Path, last: bool, damaged: bytes, recorded: int | None) -> None:
    lines = [
        json.dumps({"artifact_type": "browser-visit", "path": "History", "details": {"visited_at": f"2024-05-01T0{hour}:00:00Z"}}).encode()
        for hour in (1, 2, 3)
    ]
    lines.insert(3 if last else 1, damaged)
    records = tmp_path / "자료.jsonl"
    records.write_bytes(b"\n".join(lines))
    payload = {"kind": "browser", "records_file": records.name, **({"record_count": recorded} if recorded else {})}
    stats = TimelineStats()
    events = extract_artifact_events(payload, tmp_path / "artifacts.json", stats=stats)
    assert [event["timestamp"][11:13] for event in events] == ["01", "02", "03"]
    assert stats.as_dict()["missing_artifact_row_count"] == 1
    for event in events:
        row = read_payload_record(payload, event["details"]["source_record"]["row_index"], payload_path=tmp_path / "artifacts.json")
        assert row["details"]["visited_at"][11:13] == event["timestamp"][11:13]


@pytest.mark.parametrize("order", ["EAB", "AEB", "ABE"])
def test_all_detections_follow_their_event_in_any_input_order(order: str) -> None:
    stats = TimelineStats()
    builder = TimelineBuilder(stats)
    for label in order:
        details = {"timestamp": STAMP, "record_id": 17}
        if label != "E":
            details["rule"] = {"id": label}
        row = {"artifact_type": "eventlog-event" if label == "E" else "eventlog-detection", "path": "System.evtx", "details": details}
        builder.extend(extract_artifact_events({"artifacts": [row]}, Path(f"{label}.json")))
    event, = builder.events()
    assert event["details"]["source_record"]["input_file"] == "E.json"
    assert event["details"]["has_detection"]
    assert [(d["rule_id"], d["source_record"]["input_file"]) for d in event["details"]["detections"]] == [
        ("A", "A.json"), ("B", "B.json")
    ]
    assert stats.merged_detections == 2
