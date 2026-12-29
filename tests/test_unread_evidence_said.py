"""What a run could not read is said to be unread; it is not reported as finished, absent or healthy."""

from __future__ import annotations

import datetime as dt
import errno
import io
import json
import os
import struct
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.api.app.email.messages import (
    read_email_messages_with_diagnostics,
)
from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts._coverage import (
    failed_source_record,
    with_unread_files,
    without_empty_sources,
)
from rapidtriage.artifacts._shared import unreadable_source_record
from rapidtriage.artifacts.email.sources import collect_eml
from rapidtriage.artifacts.generic import GenericDocumentArtifactProvider
from rapidtriage.artifacts.windows.recent_files import WindowsRecentFilesProvider
from rapidtriage.cli import main
from rapidtriage.core.doc_text import extract_pdf_document_text
from rapidtriage.core.docs.mail_text import iter_mail_messages
from rapidtriage.core.files.signatures import scan_file_head
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.report_disclosures import unread_files
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import summary_outcome
from rapidtriage.core.run.summary.disclosures import unread_document_files
from tests.test_journald import Packed, lz4_payload, make_journal
from tests.unified_log_fixture import write_fixture
from tests.windows_artifact_fixtures import build_evtx_with_checked_chunk

WHEN = dt.datetime(2026, 12, 4, 1, tzinfo=dt.timezone.utc)
LOGS = "Windows/System32/winevt/Logs"
BIN = "$Recycle.Bin/S-1-5-21-1-2-3-1001"
RECENT = "Users/kim/AppData/Roaming/Microsoft/Windows/Recent"
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
LOCKABLE = os.name == "posix" and os.geteuid() != 0


def _put(root: Path, name: str, content: bytes) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _index(original: str) -> bytes:
    name = f"{original}\0".encode("utf-16le")
    ticks = int((WHEN - dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)).total_seconds()) * 10**7
    return struct.pack("<QQQI", 2, 3, ticks, len(name) // 2) + name


def _problems(output: Path) -> dict:
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})
    return client.get(f"/api/runs/{run_id}/problems").json()


def _run(root: Path, output: Path) -> tuple[dict, str]:
    summary = run_triage_mode(root, mode="seizure", output_dir=output)
    return summary, (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")


@pytest.mark.skipif(not LOCKABLE, reason="needs a file system permission this user cannot pass")
def test_a_refused_event_log_folder_and_recycle_index_are_named(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    log = build_evtx_with_checked_chunk(11, WHEN, ["ok"])
    _put(root, f"{LOGS}/Application.evtx", log)
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    _put(root, f"{BIN}/$IAAAAA1.txt", _index("C:\\a.txt"))
    _put(root, f"{BIN}/$RAAAAA1.txt", b"abc")
    _put(root, f"{BIN}/$IAAAAA2.txt", _index("C:\\b.txt")[:20])
    locked = [
        _put(root, f"{LOGS}/Security.evtx", log),
        _put(root, f"{LOGS}/old.evt", b"\x30\x00\x00\x00LfLe"),
        _put(root, f"{BIN}/$IAAAAA3.txt", _index("C:\\c.txt")),
        _put(root, "Users/kim/Documents/프로젝트/b.txt", b"hello").parent,
    ]
    for path in locked:
        path.chmod(0)
    try:
        summary, report = _run(root, tmp_path / "out")
        problems = _problems(tmp_path / "out")
    finally:
        for path in locked:
            path.chmod(0o700)

    for name in ("Security.evtx", "old.evt", "$IAAAAA2.txt", "$IAAAAA3.txt", "프로젝트"):
        assert name in report
    assert "전부 완료" not in report and "이상 없음" not in report
    assert "폴더 1개를 열지 못했습니다" in report
    assert "휴지통 기록($I) 2건은 지운 시각을 읽지 못해" in report
    assert "사유 없음" not in report and "남은 행" not in report
    unread = next(group for group in problems["unanalyzed"]["groups"] if group["reason_id"] == "folder-not-opened")
    assert unread["count"] == 1 and unread["detail_ko"][0].endswith("프로젝트")
    refused = {item["message"] for group in problems["groups"] if group["reason_id"].startswith("parser-error") for item in group["items"]}
    assert any("Security.evtx" in message for message in refused)
    assert sum(any(mark in item["message"] for mark in ("폴더 1개를", "읽지 못한 폴더나")) for group in problems["groups"] for item in group["items"]) == 1
    # WHY: the address of the format description a collector cites is no address of the evidence.
    indicators = json.loads(Path(summary["outputs"]["indicators"]).read_text(encoding="utf-8"))
    assert not [row["value"] for row in indicators["indicators"] if "github" in row["value"]]


@pytest.mark.skipif(not LOCKABLE, reason="needs a file system permission this user cannot pass")
def test_a_run_whose_only_loss_is_a_folder_is_not_called_complete(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    locked = _put(root, "Users/kim/Documents/프로젝트/b.txt", b"hello").parent
    locked.chmod(0)
    try:
        _summary, report = _run(root, tmp_path / "out")
    finally:
        locked.chmod(0o700)
    assert "전부 완료" not in report and "이상 없음" not in report
    assert "일부 완료. ‘파일 인벤토리’ 단계를 끝까지 처리하지 못해 파일 목록이 없거나 일부만 있습니다." in report
    assert "프로젝트 (열 권한이 없음)" in report


def test_a_zeroed_event_log_is_damaged_not_shortened(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    log = build_evtx_with_checked_chunk(11, WHEN, ["ok"])
    _put(root, f"{LOGS}/Application.evtx", log)
    _put(root, f"{LOGS}/Security.evtx", log[:4096] + bytes(len(log) - 4096))
    _summary, report = _run(root, tmp_path / "out")

    job = RunJobStore().import_completed_run(tmp_path / "out")
    shown = job.to_dict()
    assert (shown["status"], shown["plan_outcome"]) == ("completed", "partial")
    assert shown["failure"]["cause"] == "‘이벤트 로그’ 단계를 끝까지 처리하지 못해 이 단계의 흔적이 일부만 있습니다."
    assert "Security.evtx 이벤트 로그가 잘렸거나 일부가 손상되어 읽지 못한 기록이 있을 수 있습니다." in report
    assert "없는 구역 1개" in report
    assert "긴 값의 일부만 저장" not in report
    assert "전부 완료" not in report
    assert "이상 없음" not in report


def test_a_chat_export_is_not_said_to_be_absent_and_bytes_are_no_mail(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _put(root, "Users/kim/Documents/KakaoTalk_20261201_1010_11_222_group.txt", "[김민수] [오전 9:00] 안녕\n".encode())
    _put(root, "Users/kim/Documents/broken.eml", b"\x00\xff\x00\x01" * 200)
    _put(root, "Users/kim/Documents/ok.eml", b"From: a@b.example\r\nSubject: x\r\n\r\nbody\r\n")
    summary, report = _run(root, tmp_path / "out")

    absent = report.split("### 해당 자료가 없어 넘어간 것", 1)[1].split("###", 1)[0]
    assert "카카오톡" not in absent
    assert "카카오톡에서 내보낸 대화로 보이는 파일 1개" in report
    mails = json.loads(Path(summary["outputs"]["artifacts_email"]).read_text(encoding="utf-8"))["artifacts"]
    assert [Path(row["path"]).name for row in mails if row["artifact_type"] == "email-message"] == ["ok.eml"]
    assert "broken.eml" in report


JOURNAL = "var/log/journal/m/system.journal"
MAC_LOGS = "private/var/db/diagnostics"


def _journal() -> bytes:
    return bytes(make_journal([[f"MESSAGE=entry {number}".encode()] for number in range(1, 7)])[0])


def _partial(output: Path, report: str, *names: str) -> None:
    shown = RunJobStore().import_completed_run(output).to_dict()
    assert shown["plan_outcome"] == "partial"
    assert "전부 완료" not in report and "이상 없음" not in report
    for name in names:
        assert name in report


def test_a_whole_journal_and_unified_log_are_read_to_their_end(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _put(root, "etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
    _put(root, JOURNAL, bytes(make_journal([[b"MESSAGE=a"]], state=1)[0]))
    write_fixture(root / MAC_LOGS, root / "private/var/db/uuidtext")
    summary, report = _run(root, tmp_path / "out")
    assert not [step["name"] for step in summary["steps"] if step.get("parser_error_count")]
    assert "전부 완료" in report


def test_a_cut_journal_and_trace_are_named_as_read_in_part(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    whole = _journal()
    _put(root, JOURNAL, whole[: len(whole) // 2])
    write_fixture(root / MAC_LOGS, root / "private/var/db/uuidtext")
    trace = root / MAC_LOGS / "Persist/sample.tracev3"
    trace.write_bytes(trace.read_bytes()[:-20])
    summary, report = _run(root, tmp_path / "out")

    _partial(tmp_path / "out", report, "system.journal", "sample.tracev3")
    errors = {step["name"]: step["parser_error_count"] for step in summary["steps"] if step.get("parser_error_count")}
    assert errors == {"artifacts-linux-journald": 1, "artifacts-macos-unified-log": 1}


@pytest.mark.skipif(not LOCKABLE, reason="needs a file system permission this user cannot pass")
def test_a_refused_journal_and_trace_are_named_with_the_reason(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    locked = [_put(root, JOURNAL, _journal())]
    write_fixture(root / MAC_LOGS, root / "private/var/db/uuidtext")
    locked.append(root / MAC_LOGS / "Persist/sample.tracev3")
    for path in locked:
        path.chmod(0)
    try:
        _summary, report = _run(root, tmp_path / "out")
    finally:
        for path in locked:
            path.chmod(0o600)
    _partial(tmp_path / "out", report, "system.journal", "sample.tracev3", "권한 부족")


def test_a_unit_link_that_leads_out_of_the_evidence_is_no_damage(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    _put(root, "etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
    units = root / "etc/systemd/system"
    units.mkdir(parents=True)
    os.symlink("/run/systemd/generator/gone.service", units / "gone.service")
    summary, report = _run(root, tmp_path / "out")

    assert "링크 대상이 증거에 없음" in report and "gone.service" in report
    assert "파일 손상·형식 불일치" not in report
    assert not [step["name"] for step in summary["steps"] if step.get("parser_error_count")]


MAIL = b"From: Kim <kim@corp.example>\nTo: lee@corp.example\nSubject: plan\nDate: Fri, 01 Mar 2024 08:30:00 +0900\n\nsee http://45.33.32.9/a\n"


@pytest.mark.parametrize(
    "before", [b"\xef\xbb\xbf", b"\n", b" \r\n\r\n", b">From kim@corp.example Fri Mar  1 00:00:00 2024\n", b"\xef\xbb\xbf\nFrom kim@corp.example Fri Mar  1 00:00:00 2024\n"]
)
def test_a_mail_is_read_past_what_a_program_put_before_its_headers(tmp_path: Path, before: bytes) -> None:
    path = _put(tmp_path, "a.eml", before + MAIL)
    (row,) = collect_eml(path)
    assert (row.artifact_type, row.details["subject"], row.details["date"]) == ("email-message", "plan", "Fri, 01 Mar 2024 08:30:00 +0900")
    assert "http://45.33.32.9/a" in row.details["body_preview"] and "Subject:" not in row.details["body_preview"]
    (text,) = iter_mail_messages(path, "eml")
    (source,), _diagnostics = read_email_messages_with_diagnostics(path, ".eml")
    assert text["subject"] == source.message["subject"] == "plan"
    assert (before + MAIL)[source.raw_offset :] == source.raw == MAIL[MAIL.index(b"From:") :] or source.raw.startswith(b"From ")


def test_the_place_of_an_attached_mail_counts_the_bytes_before_the_headers(tmp_path: Path) -> None:
    head = b'From: a@b.example\nTo: c@b.example\nSubject: fwd\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: message/rfc822\n\n'
    whole = b"\xef\xbb\xbf" + head + MAIL + b"--B--\n"
    (row,) = collect_eml(_put(tmp_path, "a.eml", whole))
    (attached,) = row.details["attachments"]
    assert whole[attached["source_byte_offset"] :].startswith(b"From: Kim")


@pytest.mark.parametrize(("content", "kind"), [(b"only words, no header\n", "email-message"), ("제목만 있는 글\n".encode("cp949"), "email-message"), (b"\x00\xff\x00\x01" * 200, "collection-error"), (b"\n\n", "collection-error")])
def test_only_bytes_that_are_no_text_are_called_damaged(tmp_path: Path, content: bytes, kind: str) -> None:
    assert [row.artifact_type for row in collect_eml(_put(tmp_path, "a.eml", content))] == [kind]


DAMAGED = {
    "Users/kim/Documents/bad.docx": b"PK\x03\x04garbage" * 40,
    "Users/kim/Documents/bad.xls": OLE + b"g" * 900,
    "Users/kim/Documents/bad.pdf": b"%PDF-1.4 garbage",
    "Users/kim/Documents/zero.pdf": bytes(900),
    "Users/kim/Documents/bad.msg": OLE + b"g" * 900,
    "Users/kim/Documents/bad.iso": b"garbage" * 40,
    "Users/kim/Pictures/bad.jpg": b"\xff\xd8\xff\xe0garbage",
    "Users/kim/Pictures/zero.jpg": bytes(900),
    "Users/kim/Videos/zero.mp4": bytes(900),
    "Users/kim/NTUSER.DAT": b"regf" + b"garbage" * 4000,
    "Users/kim/Documents/bad.doc": OLE + b"g" * 900,
    "Users/kim/Documents/bad.ppt": OLE + b"g" * 900,
    "Users/kim/Documents/bad.hwp": OLE + b"g" * 900,
    f"{RECENT}/bad.lnk": b"garbage" * 30,
    f"{RECENT}/AutomaticDestinations/5d696d521de238c3.automaticDestinations-ms": b"garbage" * 30,
    f"{RECENT}/CustomDestinations/5d696d521de238c3.customDestinations-ms": b"garbage" * 30,
    "Windows/Prefetch/A.EXE-11111111.pf": b"garbage" * 20,
}


def _said(output: Path, name: str, capsys: pytest.CaptureFixture[str]) -> None:
    """Every place that says how the run ended says 일부, and the console and the report name ``name``."""
    job = RunJobStore().import_completed_run(output).to_dict()
    assert job["plan_outcome"] == "partial"
    assert job["failure"]["cause"].endswith("일부만 있습니다.")
    problems = _problems(output)
    assert [item for group in problems["groups"] for item in group["items"] if name in item["message"] and item["level"] in ("error", "warning")]
    report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
    assert "| 처리 결과 | 일부 완료." in report
    assert name in report.split("### 읽지 못한 파일", 1)[1].split("###", 1)[0]
    capsys.readouterr()
    assert main(["run-plan", str(output)]) == 0
    assert "결과 일부 완료" in capsys.readouterr().out
    assert main(["run-plan", str(output), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["outcome"] == "partial"
    store = RunJobStore()
    run_id = store.import_completed_run(output).run_id
    client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})
    assert client.get(f"/api/runs/{run_id}/plan").json()["outcome"] == "partial"


@pytest.mark.parametrize("name", DAMAGED)
def test_a_damaged_file_makes_the_run_partial_everywhere_and_is_named(name: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "evidence"
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    _put(root, name, DAMAGED[name])
    _run(root, tmp_path / "out")
    _said(tmp_path / "out", name.rsplit("/", 1)[-1], capsys)


@pytest.mark.skipif(not LOCKABLE, reason="needs a file system permission this user cannot pass")
@pytest.mark.parametrize("name", ["secret.docx", "secret.txt", "secret.exe", "secret"])
def test_a_refused_file_makes_the_run_partial_everywhere_and_is_named(name: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "evidence"
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    locked = _put(root, f"Users/kim/Documents/{name}", b"MZ hello")
    locked.chmod(0)
    try:
        _run(root, tmp_path / "out")
    finally:
        locked.chmod(0o600)
    _said(tmp_path / "out", name, capsys)
    unanalyzed = _problems(tmp_path / "out")["unanalyzed"]["groups"]
    [group] = [group for group in unanalyzed if group["reason_id"] == "file-not-read"]
    assert group["count"] == 1 and group["detail_ko"][0].endswith(name)


def test_files_that_were_read_leave_the_run_complete(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, output = tmp_path / "evidence", tmp_path / "out"
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    _put(root, "Users/kim/Documents/empty.txt", b"")
    _put(root, "Users/kim/Documents/~$report.docx", b"\x03kim" + bytes(158))
    _put(root, "Users/kim/Documents/picture.docx", b"\x89PNG\r\n\x1a\n" + b"0" * 90)
    _put(root, "Users/kim/Pictures/page.jpg", b"<html>hello</html>")
    assert main(["run", str(root), "--mode", "seizure", "--output-dir", str(output)]) == 0
    assert "일부" not in capsys.readouterr().out
    assert RunJobStore().import_completed_run(output).plan_outcome == "complete"
    assert "| 처리 결과 | 전부 완료. 결과에 영향을 주는 한계는 제2장에 있습니다. |" in (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")


# WHY: the header of an AppleDouble file, format version 2, with no entry: what macOS writes beside a file on exFAT.
COMPANION = bytes.fromhex("00051607 00020000") + b"Mac OS X        " + bytes(2)
HARMLESS = {
    "new.docx": b"", "new.pptx": b"", "new.xlsx": b"", "new.pdf": b"", "new.hwp": b"", "new.bmp": b"", "new.mp3": b"", "new.mp4": b"",
    "new.zip": b"", "new.eml": b"", "new.msg": b"", "new.pst": b"", "new.ics": b"", "new.iso": b"", "new.egg": b"", "new.lnk": b"", "new.evtx": b"",
    **{f"._x{suffix}": COMPANION for suffix in (".zip", ".eml", ".msg", ".pst", ".iso", ".egg", ".docx", ".jpg")},
}


def _zip(**members: bytes) -> bytes:
    held = io.BytesIO()
    with zipfile.ZipFile(held, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return held.getvalue()


def test_empty_files_and_macos_companions_are_listed_and_are_no_damage(tmp_path: Path) -> None:
    root, output = tmp_path / "evidence", tmp_path / "out"
    _put(root, "Users/kim/Documents/a.txt", b"hello")
    for name, content in HARMLESS.items():
        _put(root, f"Users/kim/Documents/{name}", content)
    _put(root, f"{LOGS}/Security.evtx", b"")
    _put(root, f"{RECENT}/empty.lnk", b"")
    _put(root, "Users/kim/Documents/simplejson-3.8-py2.7.egg", _zip(**{"EGG-INFO/PKG-INFO": b"Name: simplejson"}))
    _put(root, "Users/kim/Documents/holds.zip", _zip(**{"new.docx": b"", "new.eml": b"", "new.pst": b"", "in.zip": b"", "__MACOSX/._in.zip": COMPANION, "__MACOSX/._a.eml": COMPANION}))
    summary, report = _run(root, output)

    assert RunJobStore().import_completed_run(output).plan_outcome == "complete"
    assert "| 처리 결과 | 전부 완료. 결과에 영향을 주는 한계는 제2장에 있습니다. |" in report
    problems = json.dumps(_problems(output), ensure_ascii=False)
    assert "손상됐" not in problems and "열지 못" not in problems and "._x" not in problems
    files = Path(summary["outputs"]["files"]).read_text(encoding="utf-8")
    documents = json.loads(Path(summary["outputs"]["docs"]).read_text(encoding="utf-8"))["candidates"]
    assert not [name for name in HARMLESS if name not in files]
    shown = {Path(row["path"]).name: row for row in documents}
    assert {shown[f"new.{kind}"]["text_reason"] for kind in ("docx", "pdf", "hwp", "msg")} == {"파일 크기가 0바이트"}
    assert not [name for name in shown if name.startswith("._")]
    archives = {
        Path(row.path).name: row.details for row in GenericDocumentArtifactProvider().collect(root) if row.artifact_type == "archive-file-inventory"
    }
    egg = archives["simplejson-3.8-py2.7.egg"]
    assert (egg["archive_format"], egg["entry_count"]) == ("zip", 1)
    assert archives["new.egg"]["coverage_status"] == archives["new.zip"]["coverage_status"] == "empty-file"


def test_a_file_refused_or_cut_to_nothing_while_it_was_read_stays_unread(tmp_path: Path) -> None:
    path = _put(tmp_path, "a.eml", b"")
    refused = unreadable_source_record("x", path, PermissionError(errno.EACCES, "refused"))
    cut = failed_source_record("x", path, "expected 12288 bytes, read 0", reason="io")
    damaged = failed_source_record("x", path, "no header")
    rows = list(without_empty_sources([refused, cut, damaged]))
    assert [row.details.get("parser_error", False) for row in rows] == [True, True, False]


def test_an_empty_custom_jump_list_is_whole(tmp_path: Path) -> None:
    whole = struct.pack("<4I", 2, 1, 0, 0) + struct.pack("<2I", 2, 0) + b"\xab\xfb\xbf\xba"
    for content, damaged in ((whole, False), (b"garbage" * 9, True)):
        _put(tmp_path, f"{RECENT}/CustomDestinations/5d696d521de238c3.customDestinations-ms", content)
        rows = [row for row in collect_rows(WindowsRecentFilesProvider(), tmp_path) if "customDestinations" in row.path]
        assert [row.artifact_type for row in rows] == ["jumplist-custom", *["collection-error"] * damaged]


def test_a_pdf_that_only_carries_attachments_is_not_called_damaged(tmp_path: Path) -> None:
    head = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Collection << >> >>\nendobj\n"
    whole = head + b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n"
    assert extract_pdf_document_text(_put(tmp_path, "whole.pdf", whole)).status == "no-text"
    assert extract_pdf_document_text(_put(tmp_path, "cut.pdf", head + b"trailer\n<< /Root 1 0 R >>\n")).status == "error"


@pytest.mark.parametrize("packing", ["zstd", "lz4"])
def test_a_journal_value_that_was_not_decoded_makes_the_run_partial(packing: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("rapidtriage.artifacts.journald.zstd_module", lambda: None)
    text = b"MESSAGE=sshd: Accepted password for root from 203.0.113.9 " + b"padding " * 80
    field = Packed.of(b"\x28\xb5\x2f\xfd", text) if packing == "zstd" else Packed.of(lz4_payload(text)[:8] + b"\xff" * 20, text)
    root, output = tmp_path / "evidence", tmp_path / "out"
    flag = {"zstd": 4, "lz4": 2}[packing]
    _put(root, JOURNAL, bytes(make_journal([[b"_COMM=sshd", (flag, field)], [b"_COMM=cron", b"MESSAGE=ok"]])[0]))
    _summary, report = _run(root, output)

    _partial(output, report, "system.journal")
    assert ("값 1개는 ZSTD로 압축돼" in report) is (packing == "zstd")
    assert ("파일이 손상된 것은 아닙니다" in report) is (packing == "zstd")
    assert ("손상된 곳이 1군데" in report) is (packing == "lz4")
    groups = {group["reason_id"] for group in _problems(output)["groups"]}
    assert ("parser-error-unsupported-compression" in groups) is (packing == "zstd")


def test_a_value_that_entries_share_is_one_missing_value() -> None:
    lost = {"reason": "compressed-unsupported", "codec": "ZSTD", "source_offset": 400}
    entries = [ArtifactRecord(provider="x", artifact_type="entry", path="/e/a.journal", supported=True, details={"limitations": [lost]}) for _ in range(3)]
    *_entries, error = with_unread_files("x", entries, subject_ko="저널을", is_loss=lambda _row: True, lost_values=lambda row: row.details["limitations"])
    assert error.details["unread_reasons"] == {"compressed-unsupported:ZSTD": 1}


def test_a_refused_document_is_counted_once_however_many_there_are() -> None:
    names = [f"/e/{number:03}.docx" for number in range(300)]
    refused = {"candidates": [{"path": name, "text_status": "error"} for name in names], "extraction_errors": [{"path": name, "error_type": "PermissionError"} for name in names]}
    refused["candidates"].append({"path": "/e/bad.docx", "text_status": "error"})
    legacy = unread_document_files(refused, limit=200)
    legacy["files"] = legacy.pop("listed")
    recorded = {"files": {"exclusion_reason_counts": {"file-unreadable": 300}, "unread_paths": names[-200:]}, "documents": {"unread": legacy}}
    assert unread_files(recorded)[0] == 301
    recorded["documents"]["unread"].pop("refused_count")
    assert unread_files({**recorded, "files": {"exclusion_reason_counts": {"file-unreadable": 200}, "unread_paths": names[:200]}})[0] == 301


def test_a_path_too_long_to_write_out_is_no_refused_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(number: int):
        def opened(path: Path, *_args: object) -> None:
            raise OSError(number, os.strerror(number), str(path))

        return opened

    for number, unopened in ((errno.ENAMETOOLONG, False), (errno.EACCES, True)):
        monkeypatch.setattr("rapidtriage.core.collection_index.open_content", refuse(number))
        assert scan_file_head(Path("/e/zero.docx"), "zero.docx", ".docx")[1].unopened is unopened


def test_the_run_command_says_partial_for_evidence_it_could_not_read(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root, output = tmp_path / "evidence", tmp_path / "out"
    _put(root, f"{LOGS}/Security.evtx", b"garbage" * 30)
    assert main(["run", str(root), "--mode", "seizure", "--output-dir", str(output)]) == 0
    said = capsys.readouterr().out
    assert "처리 결과: 일부 완료" in said
    assert "‘이벤트 로그’ 단계를 끝까지 처리하지 못해 이 단계의 흔적이 일부만 있습니다." in said


def test_a_run_recorded_before_unread_documents_were_named_is_partial_too() -> None:
    documents = {"text_status_counts": {"ok": 3, "error": 1}}
    summary = {"plan": {"outcome": "complete", "groups": []}, "steps": [], "disclosures": {"documents": documents}}
    assert summary_outcome(summary) == "partial"
    documents["text_status_counts"]["error"] = 0
    assert summary_outcome(summary) == "complete"
