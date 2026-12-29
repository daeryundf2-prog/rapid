from __future__ import annotations

import json
from pathlib import Path

import pytest

from rapidtriage.api.app.row_conditions import parse_row_conditions
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    SearchOptions,
    run_count,
    run_query,
)
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.timeline.file_events import extract_file_events
from rapidtriage.core.timeline_export import build_unified_timeline_export


@pytest.mark.parametrize(
    "zone,start,after",
    [
        ("UTC", "2025-01-02T00:00Z", "2025-01-03T00:00Z"),
        ("+09:00", "2025-01-01T15:00Z", "2025-01-02T15:00Z"),
        ("-0330", "2025-01-02T03:30Z", "2025-01-03T03:30Z"),
    ],
)
def test_recorded_day_has_no_minute(tmp_path: Path, zone: str, start: str, after: str) -> None:
    candidate = dict(path="/ev/당직표.txt", name="당직표.txt", fs_modified_at="2025-01-02", fs_timezone=zone)
    files = tmp_path / "files.json"
    files.write_text(json.dumps({"candidates": [candidate]}))
    events = extract_file_events({"candidates": [candidate]}, files)
    timeline = tmp_path / "timeline.json"
    timeline.write_text(json.dumps({"events": events}))
    summary = dict(root="/ev", output_dir=str(tmp_path), outputs=dict(files=str(files), timeline=str(timeline)))
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary))
    build_search_index(tmp_path, summary)
    db = tmp_path / INDEX_FILE_NAME
    meta = index_meta(db)
    options = SearchOptions(tz=zone if zone != "-0330" else "-03:30")

    def query(term: str) -> dict:
        return run_query(db, meta, QueryRequest(q=term, options=options), budget=Budget(15))

    [hit] = query("당직표")["rows"]
    assert hit["ts"] is None and hit["ts_wall"] == "2025-01-02"
    assert hit["time_precision"] == "date" and hit["ts_timezone"] == zone
    assert query("time:2025-01-02")["page"]["total"] == 1
    assert query("time:2025-01-03")["page"]["total_exact"]
    minute = "time:2025-01-02T17:15"
    result = query(minute)
    assert not result["rows"] and not result["page"]["total_exact"]
    assert any("1건" in warning for warning in result["query"]["parsed"]["warnings"])
    count = run_count(db, meta, [{"q": minute}], options, offset=0, budget=Budget(15))
    assert count["items"][0]["count"] == 0 and not count["items"][0]["count_exact"]
    for collection, row in (("files", candidate), ("timeline", events[0])):
        assert parse_row_conditions(time_from=start, time_to=start).matches(row, collection) is None
    export = build_unified_timeline_export(tmp_path, start=start, end=start)
    assert not export["events"] and len(export["zone_undetermined_events"]) == 1
    assert not build_unified_timeline_export(tmp_path, start=after)["zone_undetermined_events"]
