"""What a timeline export says about the events its limit left out."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rapidtriage.core.timeline_export import (
    TimelineExportError,
    build_unified_timeline_export,
)


def _run(tmp_path: Path, extra: tuple[dict[str, object], ...] = ()) -> Path:
    events = [
        {"timestamp": f"2026-01-01T00:00:0{index}Z", "timezone": "UTC", "source": "fs", "event_type": "modified", "path": f"f{index}"}
        for index in range(5)
    ]
    timeline = tmp_path / "timeline.json"
    timeline.write_text(json.dumps({"command": "timeline", "events": [*events, *extra, "damaged"]}), encoding="utf-8")
    (tmp_path / "rapidtriage-run-summary.json").write_text(
        json.dumps({"command": "run", "outputs": {"timeline": str(timeline)}}), encoding="utf-8"
    )
    return tmp_path


def test_limit_reports_the_matching_events_it_left_out(tmp_path: Path) -> None:
    export = build_unified_timeline_export(_run(tmp_path), start="2026-01-01T00:00:01Z", limit=2)

    assert [event["path"] for event in export["events"]] == ["f1", "f2"]
    summary = export["summary"]
    assert (summary["event_count"], summary["matched_event_count"], summary["omitted_by_limit_count"]) == (2, 4, 2)
    assert summary["unreadable_event_count"] == 1


def test_time_that_cannot_be_read_is_not_placed_in_the_range(tmp_path: Path) -> None:
    unread = tuple(
        {"timestamp": text, "timezone": zone, "source": "fs", "event_type": "modified", "path": f"{text}/{zone}"}
        for text, zone in (("unknown", "UTC"), ("0000", "UTC"), ("unknown", "local-unknown"))
    )
    run = _run(tmp_path, unread)
    for bounds in ({"start": "2026-01-01"}, {"end": "2026-01-01"}):
        export = build_unified_timeline_export(run, **bounds)
        assert [event["path"] for event in export["events"]] == [f"f{index}" for index in range(5)]
        assert [event["path"] for event in export["unreadable_time_events"]] == [event["path"] for event in unread]
        assert export["summary"]["range_filter"]["unreadable_time_event_count"] == 3
    whole = build_unified_timeline_export(run)
    assert [event["zone_status"] for event in whole["events"] if event["path"].startswith("unknown")] == ["timestamp-unreadable"] * 2
    assert whole["unreadable_time_events"] == []


def test_whole_export_omits_nothing(tmp_path: Path) -> None:
    summary = build_unified_timeline_export(_run(tmp_path))["summary"]

    assert (summary["event_count"], summary["matched_event_count"], summary["omitted_by_limit_count"]) == (5, 5, 0)


def test_negative_limit_is_refused_instead_of_dropping_the_last_events(tmp_path: Path) -> None:
    with pytest.raises(TimelineExportError):
        build_unified_timeline_export(_run(tmp_path), limit=-1)


@pytest.mark.parametrize("status", ["relevant", "unreviewed"])
def test_a_review_status_filter_is_refused_as_run_events_carry_no_marks(tmp_path: Path, status: str) -> None:
    with pytest.raises(TimelineExportError, match="review marks"):
        build_unified_timeline_export(_run(tmp_path), reviewed_status=status)


@pytest.mark.parametrize("bound", ["2026/01/01", "yesterday", "2026-13-01T00:00:00Z"])
def test_range_bound_that_is_no_time_is_refused_not_compared_as_text(tmp_path: Path, bound: str) -> None:
    for name in ("start", "end"):
        with pytest.raises(TimelineExportError, match=name):
            build_unified_timeline_export(_run(tmp_path), **{name: bound})
