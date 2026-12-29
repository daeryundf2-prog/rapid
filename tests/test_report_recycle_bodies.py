"""What the reports say about the content of a recycled file: a $R file that is there is not always its content."""

from __future__ import annotations

from pathlib import Path

import pytest

from rapidtriage.core.timeline.artifact_events import extract_artifact_events
from rapidtriage.core.timeline.report import ActivityCounts
from tests.test_case_report_times import _facts, _report

STATES = {"present": 11, "missing": 7, "empty": 5, "zero-filled": 4, "size-mismatch": 3, "reused": 2, "unreadable": 6, "ambiguous": 8, "partly-reused": 1, "unconfirmed": 2, "incomplete-copy": 3, "folder-files": 4, "unlisted": 2}


def _row(status: str) -> dict[str, object]:
    details = {
        "original_path": "C:\\docs\\a.txt", "deleted_at": "2024-03-02T01:00:00+00:00", "recycle_id": "ABCDEF.txt",
        "paired_payload_path": "" if status in ("missing", "ambiguous", "folder-files", "unlisted") else "/e/$RABCDEF.txt", "recycle_body_status": status,
    }
    return {"artifact_type": "recycle-bin-entry", "path": "/e/$IABCDEF.txt", "details": details}


def test_every_recycled_item_is_in_exactly_one_count() -> None:
    rows = [_row(status) for status, count in {**STATES, "a-later-state": 1}.items() for _ in range(count)]
    counts = ActivityCounts()
    for event in extract_artifact_events({"kind": "windows-filesystem", "artifacts": rows}, Path("a.json")):
        counts.add(event)

    assert counts.lines()[2:] == [
        "- 휴지통($I) 항목: 59건. 대응 $R 본문 있음 11건, 대응 본문 없음 7건, $R이 비었음 5건, $R 내용이 전부 0 4건, "
        "$R 크기가 기록과 다름 3건, $R 저장 자리를 다른 파일이 씀 2건, "
        "$R 저장 자리 일부를 다른 파일이 씀 1건, 복구한 $R이 원래 내용인지 확인 못 함 2건, $R을 이미지에서 끝까지 꺼내지 못함 3건, 지워진 폴더 안의 파일을 복구함 4건, $R을 읽지 못함 6건, 휴지통 폴더 목록을 읽지 못해 $R이 있는지 모름 2건, $R이 어느 것인지 알 수 없음 8건, 확인 불가 1건"
    ]


@pytest.mark.parametrize(("status", "said"), [
    ("present", "본문 있음"), ("missing", "본문 없음"), ("empty", "비어 있음"), ("zero-filled", "전부 0"),
    ("size-mismatch", "기록과 다름"), ("reused", "원래 내용 아님"), ("partly-reused", "일부"), ("unconfirmed", "확인하지 못함"),
    ("incomplete-copy", "끝까지 꺼내지 못함"), ("folder-files", "안에 있던 파일"), ("unreadable", "읽지 못함"), ("ambiguous", "알 수 없음"),
    ("unlisted", "목록을 끝까지 읽지 못해"),
])
def test_a_reported_item_says_whether_its_content_is_there(tmp_path: Path, status: str, said: str) -> None:
    payload = {"command": "artifacts", "kind": "windows-filesystem", "artifacts": [_row(status)]}
    [event] = extract_artifact_events(payload, Path("a.json"))

    assert said.removeprefix("본문 ") in event["summary"]

    assert said in _facts(_report(tmp_path, payload, "/artifacts/0", {}))["$R 파일 상태"]


@pytest.mark.parametrize(("present", "note", "said"), [
    (True, "", "지금 증거에 있습니다. 휴지통에서 복원했거나"),
    (False, "지금 증거의 폴더에 이 경로가 없습니다.", "지금 증거의 폴더에 이 경로가 없습니다."),
    (None, "상위 폴더의 목록을 읽지 못함", "있는지 확인하지 못했습니다. 사유: 상위 폴더의 목록을 읽지 못함."),
])
def test_an_emptied_item_says_whether_a_file_is_at_its_original_path(tmp_path: Path, present: bool | None, note: str, said: str) -> None:
    row = _row("missing")
    row["details"] |= {"original_path_in_evidence": present, "presence_note_ko": note}  # type: ignore[operator]
    payload = {"command": "artifacts", "kind": "windows-filesystem", "artifacts": [row]}

    assert _facts(_report(tmp_path, payload, "/artifacts/0", {}))["원래 경로의 파일"].startswith(said)
    row["details"] |= {"original_path_kind": "folder", "recycle_body_note_ko": "복구한 파일 1개"}  # type: ignore[operator]
    facts = _facts(_report(tmp_path, payload, "/artifacts/0", {}))
    assert ("다시 만든 폴더일" in facts["원래 경로의 폴더"]) is (present is True)
    assert facts["$R 설명"] == "복구한 파일 1개."
    payload["artifacts"] = [_row("missing")]
    assert "원래 경로의 파일" not in _facts(_report(tmp_path, payload, "/artifacts/0", {}))
