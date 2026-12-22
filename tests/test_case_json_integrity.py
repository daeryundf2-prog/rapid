"""The case JSON holds every examiner decision of a run: no write may lose one."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from rapidtriage.cli import case as cli_case
from rapidtriage.cli import main
from rapidtriage.core import case
from rapidtriage.core.case_report import bookmark_record_time_line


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


def test_two_writers_of_one_case_both_keep_their_bookmark(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case_path, source = tmp_path / "case.json", _source(tmp_path)
    build = cli_case.create_or_update_case_payload

    def save(pointer: str) -> None:
        main(["case", str(case_path), "--source", str(source), "--pointer", pointer, "--review-status", "relevant"])

    second = threading.Thread(target=save, args=("/events/1",))

    def build_while_another_writer_saves(*args: object, **kwargs: object) -> dict[str, object]:
        payload = build(*args, **kwargs)
        if kwargs["source_pointer"] == "/events/0":
            second.start()
            second.join(timeout=1.0)
        return payload

    monkeypatch.setattr(cli_case, "create_or_update_case_payload", build_while_another_writer_saves)
    save("/events/0")
    second.join(timeout=30)

    saved = case.load_case_payload(case_path)["bookmarks"]
    assert sorted(item["reference"]["pointer"] for item in saved) == ["/events/0", "/events/1"]


def test_writer_gives_up_with_a_reason_when_the_case_stays_locked(tmp_path: Path) -> None:
    case_path = tmp_path / "case.json"

    with (
        case.case_json_lock(case_path),
        pytest.raises(case.CaseBookmarkError, match="다른 프로세스"),
        case.case_json_lock(case_path, timeout=0.1),
    ):
        pass


@pytest.mark.parametrize(
    ("times", "expected"),
    [
        ({"modified_at_origin": "acquisition-copy"}, None),
        ({"modified_at_origin": "acquisition-copy", "fs_modified_at": "2020-01-01T00:00:00Z"}, "2020-01-01T00:00:00Z"),
        ({"modified_at_origin": "listing", "fs_modified_at": "2020-01-01T00:00:00Z"}, "2020-01-01T00:00:00Z"),
        ({"modified_at_origin": "filesystem"}, "2026-12-23T00:00:00Z"),
        ({}, "2026-12-23T00:00:00Z"),
    ],
)
def test_bookmark_time_is_never_the_extraction_time(tmp_path: Path, times: dict[str, str], expected: str | None) -> None:
    source = tmp_path / "files.json"
    row = {"path": "C:/evidence/a.txt", "name": "a.txt", "modified_at": "2026-12-23T00:00:00Z", **times}
    source.write_text(json.dumps({"command": "files", "candidates": [row]}), encoding="utf-8")

    bookmark = _bookmark(tmp_path / "case.json", source, "/candidates/0")["bookmarks"][0]
    again = _bookmark(tmp_path / "case.json", source, "/candidates/0")["bookmarks"]

    assert bookmark["snapshot"]["timestamp"] == expected
    assert len(again) == 1
    line = bookmark_record_time_line(bookmark)
    assert line == (f"- 기록 시각: `{expected}`" if expected else "")
