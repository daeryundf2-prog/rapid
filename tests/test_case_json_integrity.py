"""The case JSON holds every examiner decision of a run: no write may lose one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from rapidtriage.core import case


def _source(tmp_path: Path, count: int = 3) -> Path:
    path = tmp_path / "timeline.json"
    events = [
        {"timestamp": f"2026-01-01T00:00:0{index}Z", "source": "fs", "event_type": "modified", "path": f"f{index}", "summary": f"s{index}"}
        for index in range(count)
    ]
    path.write_text(json.dumps({"command": "timeline", "events": events}), encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def _any_source_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(case, "validate", lambda *_: None)


def _bookmark(case_path: Path, source: Path, pointer: str) -> dict[str, object]:
    payload = case.create_or_update_case_payload(
        case_path, source_path=source, source_pointer=pointer, review_status="relevant", include_in_report=True
    )
    case.save_case_payload(case_path, payload)
    return payload


def test_interrupted_save_keeps_the_previous_decisions(tmp_path: Path) -> None:
    case_path = tmp_path / "rapidtriage-case.json"
    _bookmark(case_path, _source(tmp_path), "/events/0")
    before = case_path.read_bytes()

    with pytest.raises(TypeError):
        case.save_case_payload(case_path, {"command": "case", "bookmarks": [object()]})

    assert case_path.read_bytes() == before
    assert [path.name for path in tmp_path.iterdir() if path.name.endswith(".tmp")] == []


@pytest.mark.parametrize("index", ["-1", "01", "1_0", " 1", "+1"])
def test_pointer_index_must_be_a_json_pointer_index(tmp_path: Path, index: str) -> None:
    with pytest.raises(case.CaseBookmarkError):
        _bookmark(tmp_path / "case.json", _source(tmp_path, 11 if index == "1_0" else 3), f"/events/{index}")
