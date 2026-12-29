"""The time of a record that is only its file's: the time in the evidence, or the copy's time under that name."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.submission import recorded_file_times

COPIED = "2026-12-27T19:20:13+00:00"
ORIGINAL = "2026-11-20T07:07:06"


def _report(folder: Path, row: dict, **evidence: object) -> str:
    file = folder / "rapidtriage-artifacts-x.json"
    file.write_text(json.dumps({"command": "artifacts", "kind": "x", "artifacts": [row]}, ensure_ascii=False), encoding="utf-8")
    item = {
        "bookmark_id": "B-1", "summary": "s", "tags": [], "note": "", "review": {"status": "relevant", "include_in_report": True},
        "reference": {"command": "artifacts", "file": str(file), "pointer": "/artifacts/0"},
        "snapshot": {"timestamp": COPIED},
        "evidence": {"name": "a", "path": "/e/a", "size": 1, "hashes": {"sha256": "ab"}, "modified_at": COPIED, **evidence},
    }
    return build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": [item]})


def _facts(report: str) -> dict[str, str]:
    block = report.split("### 2.1 ", 1)[1].split("\n#", 1)[0]
    return dict(re.findall(r"^\| ([^|]+) \| (.*) \|$", block, re.MULTILINE))


RECORDS = {
    "picture": {"artifact_type": "media-image", "path": "/e/a", "details": {"entry_name": "a.png", "decoded": True, "source_file_mtime": COPIED}},
    "archive": {"artifact_type": "archive-file-inventory", "path": "/e/a", "details": {"archive_format": "zip", "source_file_mtime": COPIED}},
    "recycle": {
        "artifact_type": "recycle-bin-entry", "path": "/e/a",
        "details": {"source_format": "recycle-bin-i-file", "metadata_status": "unreadable", "deleted_at": "", "modified_at": COPIED},
    },
    "log file": {"artifact_type": "windows-bits-job-store", "path": "/e/a", "details": {"modified_at": COPIED, "timestamp": COPIED}},
    "web storage": {"artifact_type": "browser-web-storage-entry", "path": "/e/a", "details": {"timestamp": COPIED, "timestamp_kind": "source-file-modified"}},
}


def test_snapshot_alone_does_not_establish_a_file_time(tmp_path: Path) -> None:
    facts = _facts(_report(tmp_path, {"artifact_type": "browser-visit", "path": "/e/a", "details": {}}))
    assert facts["기록 시각"].startswith("2026-12-28 04:20:13")
    assert "분석한 사본의 수정 시각" not in facts


@pytest.mark.parametrize("row", RECORDS.values(), ids=RECORDS)
def test_the_time_of_the_copy_is_never_the_time_of_the_evidence(row: dict, tmp_path: Path) -> None:
    report = _report(tmp_path, row, modified_at_subject="acquisition-copy")
    facts = _facts(report)
    assert facts["분석한 사본의 수정 시각"].startswith("2026-12-28 04:20:13")
    assert "증거에 기록된 시각으로 볼 수 없음" in facts["분석한 사본의 수정 시각"]
    assert not [name for name in facts if name != "분석한 사본의 수정 시각" and "2026-12-28" in facts[name]]
    assert "2026-12-28 04:20:13 (사본)" in report


@pytest.mark.parametrize("row", RECORDS.values(), ids=RECORDS)
def test_the_time_the_evidence_keeps_is_shown_with_where_it_is_from(row: dict, tmp_path: Path) -> None:
    report = _report(
        tmp_path, row, modified_at_subject="acquisition-copy", original_modified_at=ORIGINAL,
        original_modified_at_origin="listing", original_modified_at_timezone="local-unknown",
    )
    assert "2026-11-20 07:07:06 (증거에 적힌 현지 시각, 시간대 미확정)" in report
    assert "증거 이미지의 파일 목록에 기록된 값" in report
    assert "2026-12-28" not in report.split("## 부록", 1)[0]


def test_a_time_of_the_record_itself_comes_before_that_of_its_file(tmp_path: Path) -> None:
    row = {**RECORDS["picture"], "details": {**RECORDS["picture"]["details"], "exif_datetime_original": "2026-11-01T01:02:03+00:00"}}
    facts = _facts(_report(tmp_path, row, modified_at_subject="acquisition-copy"))
    assert facts["분석한 사본의 수정 시각"].startswith("2026-12-28")
    assert any(value.startswith("2026-11-01 10:02:03") for value in facts.values())
    assert "2026-11-01 10:02:03 |" in _report(tmp_path, row, modified_at_subject="acquisition-copy")


def test_a_damaged_item_says_what_was_not_read(tmp_path: Path) -> None:
    facts = _facts(_report(tmp_path, RECORDS["recycle"]))
    assert "원래 경로와 지운 시각을 읽지 못했습니다" in facts["읽지 못한 부분"]
    broken = {**RECORDS["picture"], "artifact_type": "media-image-unreadable"}
    broken["details"] = {**broken["details"], "decoded": False, "decode_reason": "손상됨"}
    assert "손상됨" in _facts(_report(tmp_path, broken))["읽지 못한 부분"]
    assert "읽지 못한 부분" not in _facts(_report(tmp_path, RECORDS["picture"]))


def test_a_file_row_takes_the_damage_from_the_documents_and_the_collectors(tmp_path: Path) -> None:
    (tmp_path / "rapidtriage-docs.json").write_text(
        json.dumps({"command": "docs", "candidates": [{"path": "/e/a.docx", "text_status": "error"}]}), encoding="utf-8"
    )
    rows = [{"path": path, "name": path[3:], "size": 1, "categories": ["documents"]} for path in ("/e/a.docx", "/e/Security.evtx", "/e/ok.txt")]
    listing = tmp_path / "rapidtriage-files.json"
    listing.write_text(json.dumps({"command": "files", "candidates": rows}), encoding="utf-8")
    items = [
        {
            "bookmark_id": f"B-{index}", "summary": row["name"], "review": {"include_in_report": True}, "snapshot": {},
            "reference": {"command": "files", "file": str(listing), "pointer": f"/candidates/{index}"},
            "evidence": {"name": row["name"], "path": row["path"], "size": 1, "hashes": {}},
        }
        for index, row in enumerate(rows)
    ]
    report = build_case_report_markdown(
        run_summary={"disclosures": {"unread_sources": {"/e/Security.evtx": "이벤트 로그를 끝까지 읽지 못했습니다."}}},
        case_payload={}, submission_manifest={"items": items},
    )
    assert report.count("| 읽지 못한 부분 |") == 2
    assert "본문을 읽지 못했습니다(사유: 추출 실패)" in report
    assert "2건은 내용의 전부나 일부를 읽지 못한 것입니다" in report


def test_the_row_of_a_collector_finds_the_time_the_listing_of_the_image_gives(tmp_path: Path) -> None:
    copy = tmp_path / "shot.png"
    copy.write_bytes(b"x")
    (tmp_path / "artifacts").mkdir()
    file = tmp_path / "artifacts" / "rapidtriage-artifacts-media-images.json"
    file.write_text(json.dumps({"command": "artifacts", "kind": "x", "artifacts": [{"path": str(copy), "details": {}}]}), encoding="utf-8")
    listed = {"path": str(copy), "time_origin": "acquisition-copy", "fs_modified_at": ORIGINAL, "fs_timezone": "local-unknown"}
    (tmp_path / "rapidtriage-files.json").write_text(json.dumps({"command": "files", "candidates": [listed]}), encoding="utf-8")
    reference = {
        "command": "artifacts", "file": str(file), "pointer": "/artifacts/0", "recorded_path": str(copy),
        "row_verification": {"status": "verified"},
    }
    found = recorded_file_times(reference, copy, {})
    assert (found["original_modified_at"], found["original_modified_at_timezone"]) == (ORIGINAL, "local-unknown")
    assert found["modified_at_subject"] == "acquisition-copy"


def test_a_damaged_picture_shortcut_or_pdf_cited_as_a_file_says_so(tmp_path: Path) -> None:
    (tmp_path / "artifacts").mkdir()
    for kind, row in (
        ("media-image", {"artifact_type": "media-image-unreadable", "path": "/e/a.jpg", "details": {"decoded": False, "decode_reason": "손상됨"}}),
        ("recent-files", {"artifact_type": "recent-shortcut-invalid-content", "path": "/e/a.lnk", "details": {}}),
    ):
        output = tmp_path / "artifacts" / f"rapidtriage-artifacts-{kind}.json"
        output.write_text(json.dumps({"command": "artifacts", "kind": kind, "artifacts": [row]}), encoding="utf-8")
    documents = {"command": "docs", "candidates": [{"path": "/e/a.pdf", "kind": "pdf", "text_status": "no-text"}]}
    (tmp_path / "rapidtriage-docs.json").write_text(json.dumps(documents), encoding="utf-8")
    listing = tmp_path / "rapidtriage-files.json"
    notes = {}
    for name in ("a.jpg", "a.lnk", "a.pdf", "b.jpg"):
        listing.write_text(json.dumps({"command": "files", "candidates": [{"path": f"/e/{name}", "name": name, "size": 1}]}), encoding="utf-8")
        item = {
            "bookmark_id": "B-1", "summary": name, "review": {"include_in_report": True}, "snapshot": {},
            "reference": {"command": "files", "file": str(listing), "pointer": "/candidates/0"},
            "evidence": {"name": name, "path": f"/e/{name}", "size": 1, "hashes": {}},
        }
        report = build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": [item]})
        notes[name] = _facts(report).get("읽지 못한 부분", "")
    assert "손상됨" in notes["a.jpg"]
    assert "가리키는 대상을 읽지 못했습니다" in notes["a.lnk"]
    assert "글자를 찾지 못했습니다" in notes["a.pdf"]
    assert notes["b.jpg"] == ""


@pytest.mark.parametrize(("kind", "details", "label"), [
    ("browser-visit", {"timestamp_kind": "visited", "url": "https://example.test"}, "방문 시각"),
    ("mobile-message", {"message_text": "회의"}, "시각"),
])
def test_record_time_can_coincide_with_copy_time(tmp_path: Path, kind: str, details: dict, label: str) -> None:
    row = {"artifact_type": kind, "path": "/e/a", "details": {**details, "timestamp": COPIED}}
    facts = _facts(_report(tmp_path, row, modified_at_subject="acquisition-copy"))
    assert any(label in key and value.startswith("2026-12-28 04:20:13") for key, value in facts.items())
    assert "분석한 사본의 수정 시각" not in facts


def test_zip_member_clocks_keep_their_local_time_in_a_mixed_list() -> None:
    from rapidtriage.core.report_items import ReportItem, _fill_file_time
    from rapidtriage.core.report_sections import summary_table

    member = ReportItem(citation="", title="회의", place="")
    row = {"modified_at": ORIGINAL, "modified_at_origin": "zip-entry-local-time"}
    _fill_file_time(member, row, {"item_path": "a.zip::회의.txt", "modified_at": COPIED})
    assert member.time_label == "ZIP 내부 파일 수정 시각"
    known = ReportItem(citation="", title="자료", place="", time=COPIED)
    table = "\n".join(summary_table([member, known], "2"))
    assert "시각(한국 표준시)" not in table
    assert "2026-11-20 07:07:06 (시간대 미확정)" in table
    assert "2026-12-28 04:20:13 KST" in table


@pytest.mark.parametrize("seconds", [25, "20", "0.5"])
def test_call_number_and_length_keep_their_meaning(tmp_path: Path, seconds: object) -> None:
    details = {"contact_name": "가", "phone_number": "01000000000", "call_type": "incoming", "duration_seconds": seconds}
    facts = _facts(_report(tmp_path, {"artifact_type": "mobile-call", "details": details}))
    assert facts["상대"] == "가"
    assert facts["전화번호"] == details["phone_number"]
    assert facts["통화 길이(초)"] == str(seconds)
    assert facts["방향"] == "수신"


def test_only_the_repeated_excerpt_is_omitted(tmp_path: Path) -> None:
    details = {"message_text_preview": "회의", "message_text": "회의"}
    row = {"artifact_type": "mobile-message", "details": details}
    facts = _facts(_report(tmp_path, row))
    assert facts["본문"] == "회의"
    assert "본문 일부" not in facts
    details["message_text"] = "회의 자료"
    assert _facts(_report(tmp_path, row))["본문 일부"] == "회의 자료"
