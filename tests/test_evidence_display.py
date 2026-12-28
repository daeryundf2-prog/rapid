from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from rapidtriage.core.artifact_export import (
    EVIDENCE_PATH_KEY,
    infer_header_pairs,
    rows_with_evidence_paths,
    with_evidence_paths,
)
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.extraction_failures.deleted_listing import (
    SOURCE_MFT,
    deleted_log_path,
    write_deleted_log,
)
from rapidtriage.core.extraction_failures.existing_listing import (
    existing_log_path,
)
from rapidtriage.core.report_items import record_heading


def image_run(tmp_path: Path) -> tuple[dict[str, object], Path]:
    stage = tmp_path / "out" / "_disk_image"
    write_deleted_log(
        stage,
        SOURCE_MFT,
        [
            {"output_path": "_deleted_mft/30-퇴사 전 정리.docx", "source_path": "Users/kim/Documents/퇴사 전 정리.docx"},
            {"output_path": "_deleted_mft/31-a_b.txt", "source_path": "Users/kim/a?b.txt"},
            {"output_path": "_deleted_mft/149-record-149", "source_path": "(이름 없는 MFT 레코드 149)"},
            {"output_path": "Users/kim/still.tmp", "source_path": "Users/kim/still.tmp", "still_indexed": True},
        ],
    )
    root = stage / "filesystem"
    summary: dict[str, object] = {
        "root": str(root),
        "output_dir": str(tmp_path / "out"),
        "source": {"source_path": r"D:\사건\kim.dd", "analysis_root": str(root), "stage_dir": str(stage)},
    }
    return summary, root


@pytest.mark.parametrize(
    ("stored", "shown", "name"),
    [
        ("Users/kim/견적서.docx", "kim.dd › /Users/kim/견적서.docx", "견적서.docx"),
        ("_deleted_mft/30-퇴사 전 정리.docx", "kim.dd › /Users/kim/Documents/퇴사 전 정리.docx", "퇴사 전 정리.docx"),
        ("_deleted_mft/31-a_b.txt", "kim.dd › /Users/kim/a?b.txt", "a?b.txt"),
        ("_deleted_mft/149-record-149", "kim.dd › /(이름 없는 MFT 레코드 149)", "(이름 없는 MFT 레코드 149)"),
        ("_deleted_mft/99-x.txt", "kim.dd › /(삭제 전 위치 기록 없음)/x.txt", "x.txt"),
        ("Users/kim/run.exe:Zone.Identifier", "kim.dd › /Users/kim/run.exe:Zone.Identifier", "run.exe:Zone.Identifier"),
        ("Users/kim/a.zip::b/c.docx", "kim.dd › /Users/kim/a.zip › b/c.docx", "c.docx"),
    ],
)
def test_image_evidence_shows_the_path_before_extraction(tmp_path: Path, stored: str, shown: str, name: str) -> None:
    summary, root = image_run(tmp_path)
    display = EvidenceDisplay.for_run(summary)
    assert display.show(f"{root.as_posix()}/{stored}") == shown
    assert display.name(f"{root.as_posix()}/{stored}") == name


def test_windows_spelling_and_paths_of_the_search_index(tmp_path: Path) -> None:
    summary, root = image_run(tmp_path)
    display = EvidenceDisplay.for_run(summary)
    windows = str(root).replace("/", "\\")
    assert display.show(windows + r"\_deleted_mft\30-퇴사 전 정리.docx") == r"kim.dd › \Users\kim\Documents\퇴사 전 정리.docx"
    assert display.show(r"\_deleted_mft\30-퇴사 전 정리.docx") == r"kim.dd › \Users\kim\Documents\퇴사 전 정리.docx"


def test_a_windows_run_opened_on_another_system_keeps_windows_paths() -> None:
    summary = {"root": r"D:\case\run\_e01\fs", "recorded_output_dir": r"D:\case\run", "output_dir": "/srv/run"}
    display = EvidenceDisplay(evidence="kim.dd", roots=(str(summary["root"]), "/srv/run/_e01/fs"))
    assert display.show("/srv/run/_e01/fs/Users/kim/a.txt") == r"kim.dd › \Users\kim\a.txt"
    linux = EvidenceDisplay(evidence="srv.dd", roots=("/srv/run/_e01/fs",))
    assert (display.console_view()["windows"], linux.console_view()["windows"]) == (True, False)
    assert linux.show("/srv/run/_e01/fs/home/kim/a.txt") == "srv.dd › /home/kim/a.txt"


def test_a_windows_volume_read_on_linux_has_windows_paths(tmp_path: Path) -> None:
    log = existing_log_path(tmp_path)
    log.parent.mkdir(parents=True)
    log.write_text("{}\n", encoding="utf-8")
    display = EvidenceDisplay(evidence="kim.dd", roots=("/srv/run/_disk_image/filesystem",), stage=str(tmp_path))
    assert display.show("/srv/run/_disk_image/filesystem/Users/a.txt") == r"kim.dd › \Users\a.txt"


def test_only_extraction_roots_treat_the_sweep_folder_as_deleted(tmp_path: Path) -> None:
    summary, root = image_run(tmp_path)
    image = EvidenceDisplay.for_run(summary)
    plain = EvidenceDisplay.for_run({"root": str(root)})
    for n in range(10):
        path = str(root / f"_deleted_mft/{n}-plan.txt")
        assert plain.name(path) == f"{n}-plan.txt"
        assert not plain.locate(path).recovered
        assert image.locate(path).recovered
    for name in ("a.doc", "B.doc", "3.txt", "other/1-x", "photos/a.jpg"):
        assert not plain.locate(str(root / name)).recovered
    path = str(root / "_deleted_mft/99-x.txt")
    assert image.locate(path).recovered
    assert not plain.locate(path).recovered
    assert plain.name(path) == "99-x.txt"


def test_folder_evidence_and_paths_outside_it() -> None:
    display = EvidenceDisplay.for_run({"root": r"D:\수집\PC01", "output_dir": r"E:\out"})
    assert display.show(r"d:\수집\pc01\Users\a.txt") == r"PC01 › \Users\a.txt"
    assert display.show(r"D:\수집\PC01") == "PC01"
    assert display.show(r"D:\수집\PC011\a.txt") == r"D:\수집\PC011\a.txt"
    assert display.show(r"\\server\share\a.txt") == r"\\server\share\a.txt"


def test_a_moved_run_shows_the_recorded_and_the_present_path_alike(tmp_path: Path) -> None:
    summary, root = image_run(tmp_path)
    recorded = r"C:\옛 자리\out"
    source = {
        "source_path": r"D:\사건\kim.dd",
        "analysis_root": recorded + r"\_disk_image\filesystem",
        "stage_dir": recorded + r"\_disk_image",
    }
    moved = {**summary, "root": source["analysis_root"], "recorded_output_dir": recorded, "source": source}
    display = EvidenceDisplay.for_run(moved)
    assert display.show(recorded + r"\_disk_image\filesystem\_deleted_mft\31-a_b.txt") == r"kim.dd › \Users\kim\a?b.txt"
    # WHY: a run recorded on Windows keeps Windows-style evidence paths wherever it is opened (0450c9cf4).
    assert display.show(f"{root.as_posix()}/_deleted_mft/31-a_b.txt") == r"kim.dd › \Users\kim\a?b.txt"


@pytest.mark.parametrize("damaged", [False, True])
def test_readable_recovery_paths_on_both_sides_of_a_damaged_line(tmp_path: Path, damaged: bool) -> None:
    summary, root = image_run(tmp_path)
    log = deleted_log_path(root.parent)
    lines = [json.dumps({"output_path": f"_deleted_mft/{n}-x", "source_path": f"folder/{n}/x"}).encode() for n in range(6)]
    if damaged:
        lines.insert(2, b"{")
    log.write_bytes(b"\n".join(lines))
    view = EvidenceDisplay.for_run(summary).console_view()
    assert view["roots"] == [str(root)]
    assert view["recovered"] == {f"folder/{n}/": [f"{n}-x"] for n in range(6)}
    folder = "삭제 전 위치 확인 불가, 복구 기록 일부 손상" if damaged else "삭제 전 위치 기록 없음"
    assert EvidenceDisplay.for_run(summary).show(str(root / "_deleted_mft/99-y")).replace("\\", "/") == f"kim.dd › /({folder})/y"
    if damaged:
        assert view["recovery_log_issues"] == {log.name: [3]}


def test_damaged_log_values_do_not_invent_paths_or_hide_following_records(tmp_path: Path) -> None:
    summary, root = image_run(tmp_path)
    log = deleted_log_path(root.parent)
    damaged = [
        b'{"output_path":"_deleted_mft/1-x","source_path":["wrong"]}',
        b"[" * 2000 + b"]" * 2000,
        b"\xff",
    ]
    lines = [json.dumps({"output_path": f"_deleted_mft/{n}-x", "source_path": f"folder/{n}/x"}).encode() for n in range(10)]
    log.write_bytes(b"\n".join(lines[:5] + damaged + lines[5:]))
    view = EvidenceDisplay.for_run(summary).console_view()
    assert view["recovered"] == {f"folder/{n}/": [f"{n}-x"] for n in range(10)}
    assert view["recovery_log_issues"] == {log.name: [6, 7, 8]}


def test_the_console_view_names_every_recovered_copy_once(tmp_path: Path) -> None:
    summary, root = image_run(tmp_path)
    view = EvidenceDisplay.for_run(summary).console_view()
    assert view == {
        "evidence": "kim.dd",
        "roots": [str(root)],
        "extracted": True,
        "windows": os.name == "nt",
        "recovered": {
            "Users/kim/Documents/": ["30-퇴사 전 정리.docx"],
            "Users/kim/": [["31-a_b.txt", "a?b.txt"]],
            "": [["149-record-149", "(이름 없는 MFT 레코드 149)"]],
        },
    }
    json.dumps(view)


def test_the_workbook_names_the_evidence_first_and_this_computer_last() -> None:
    stored = "D:\\out\\_disk_image\\filesystem\\Users\\kim\\a.docx"
    display = EvidenceDisplay("kim.dd", ("D:\\out\\_disk_image\\filesystem",), "D:\\out\\_disk_image")
    pairs = with_evidence_paths(infer_header_pairs({"path": "", "name": "", "timestamp_utc": ""}), extracted=True)
    assert [header for _, header in pairs] == ["증거 경로", "시각(UTC)", "이름", "추출 사본 위치"]
    assert with_evidence_paths([("path", "경로")], extracted=False)[-1] == ("path", "이 PC의 위치")
    [row] = rows_with_evidence_paths([{"path": stored, "name": "a.docx", "details": {"source_path": stored, "count": 1, "stream": "D:\\out\\_disk_image\\ads\\31.bin"}}], display)
    assert (row[EVIDENCE_PATH_KEY], row["path"]) == ("kim.dd › \\Users\\kim\\a.docx", stored)
    assert "D:" not in str(row["details"]) and '"count": 1' in str(row["details"])


def test_the_workbook_keeps_a_command_line_of_an_examined_drive() -> None:
    row = {"command": r'cmd /c "C:\Users\a.exe"', "nested": {"command": r'cmd /c "C:\Users\a.exe"'}}
    [shown] = rows_with_evidence_paths([row], EvidenceDisplay("C:", ("C:\\",)))
    assert shown["command"] == row["command"]
    assert json.loads(str(shown["nested"])) == row["nested"]


@pytest.mark.parametrize(
    ("name", "stored", "shown"),
    [
        ("details.command_line", r"C:\Users\kim\AppData\a.exe /S /D=C:\x https://evil.test/p", None),
        ("details.image_path", r"C:\Users\kim\svc.exe /S -k netsvcs", r"kim › \svc.exe /S -k netsvcs"),
        ("details.source_path", r"C:\Users\kim\보고서 -최종.hwp", r"kim › \보고서 -최종.hwp"),
        ("details.message", r"C:\Users\kim\a.db could not be read", None),
        ("details.value", r"C:\Users\kim2\a.exe", None),
        ("details.value", r"C:\Users\kim\AppData/mixed\a.exe", r"kim › \AppData/mixed\a.exe"),
        ("details.profile_dir", "C:\\Users\\kim\\User Data\\", "kim › \\User Data\\"),
        ("details.source_path", r"c:/users/KIM/Documents/퇴사 전 정리.docx", "kim › /Documents/퇴사 전 정리.docx"),
        ("details.home_root", r"C:\Users\kim", "kim"),
    ],
)
def test_the_workbook_replaces_only_the_evidence_folder_of_a_path(name: str, stored: str, shown: str | None) -> None:
    display = EvidenceDisplay("kim", (r"C:\Users\kim",))
    field = name.removeprefix("details.")
    [row] = rows_with_evidence_paths([{name: stored, "details": {field: [stored], "evidence_refs": [f"source_path:{stored}"]}}], display)
    assert row[name] == (shown or stored)
    assert json.loads(str(row["details"]))[field] == [shown or stored]


def test_the_workbook_never_shows_the_extraction_folder() -> None:
    stage = r"D:\out\_disk_image"
    file = stage + r"\filesystem\Users\kim\보고서 -최종.hwp"
    row = {
        "details.source_path": file,
        "details.hive": stage + r"\filesystem\Users\kim\My Files\NTUSER.DAT",
        "details.message": f"mail.pst:{file}\nread from {stage.upper()} and {stage}2\\x, not {stage}.old",
        "details.command": f'"{stage.replace(chr(92), "/")}/ads/1.bin" /S https://evil.test/p',
        "details.error": f"[Errno 2] No such file or directory: {file!r}",
        "details": {"files": {file: 1, file.upper(): 2}, "note": f"\n{stage}\\filesystem"},
    }
    [shown] = rows_with_evidence_paths([row], EvidenceDisplay("kim.dd", (stage + r"\filesystem",), stage))
    assert shown["details.source_path"] == r"kim.dd › \Users\kim\보고서 -최종.hwp"
    assert shown["details.hive"] == r"kim.dd › \Users\kim\My Files\NTUSER.DAT"
    assert shown["details.message"] == (
        f"mail.pst:kim.dd › \\Users\\kim\\보고서 -최종.hwp\nread from 추출 사본 and {stage}2\\x, not {stage}.old"
    )
    assert shown["details.error"] == r"[Errno 2] No such file or directory: 'kim.dd › \\Users\\kim\\보고서 -최종.hwp'"
    assert shown["details.command"] == '"추출 사본/ads/1.bin" /S https://evil.test/p'
    assert json.loads(str(shown["details"])) == {
        "files": {r"kim.dd › \Users\kim\보고서 -최종.hwp": 1, r"kim.dd › \USERS\KIM\보고서 -최종.HWP": 2}, "note": "\nkim.dd",
    }


def test_a_marked_record_is_named_as_the_report_names_it() -> None:
    mail = {"artifact_type": "email-message", "path": "D:\\x\\kim.pst", "details": {"subject": "회의 일정", "sent_at": "2026-01-06T05:10:00+00:00"}}
    assert record_heading(mail, "email") == ("회의 일정", "2026-01-06T05:10:00+00:00")
    assert record_heading({"artifact_type": "synthetic", "details": {}}, "synthetic") == ("", "")
