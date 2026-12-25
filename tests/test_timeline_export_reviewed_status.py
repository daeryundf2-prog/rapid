"""A run timeline holds no review marks, so a review-status filter is refused instead of answering wrongly."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rapidtriage.core.timeline_export import (
    TimelineExportError,
    build_unified_timeline_export,
)


def _summary(root: Path) -> Path:
    timeline = root / "timeline.json"
    event = {"timestamp": "2024-01-01T00:00:00Z", "event_type": "file-modified", "source": "files", "path": "a.txt"}
    timeline.write_text(json.dumps({"events": [event]}), encoding="utf-8")
    summary = root / "summary.json"
    summary.write_text(json.dumps({"outputs": {"timeline": str(timeline)}}), encoding="utf-8")
    return summary


@pytest.mark.parametrize("status", ["relevant", "unreviewed"])
def test_a_review_status_filter_is_refused(tmp_path: Path, status: str) -> None:
    summary = _summary(tmp_path)

    with pytest.raises(TimelineExportError, match="no review marks"):
        build_unified_timeline_export(summary, reviewed_status=status)
    assert build_unified_timeline_export(summary)["summary"]["event_count"] == 1
