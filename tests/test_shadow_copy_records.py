"""Records of the old files of a shadow copy: only what the present files do not say, each with the time of the copy."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts.shadow_copy_records import (
    RECORD_TYPE,
    ShadowCopyRecordsProvider,
)
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.core.timeline import iter_artifact_detail_events
from rapidtriage.core.vss_store import SHADOW_FILE_LOG_NAME, SHADOW_FILE_LOG_VERSION
from tests.sqlite_deleted_support import open_database

CREATED = "2015-03-25T14:57:27.2938055Z"
BEFORE, AFTER = 1_427_200_000, 1_427_400_000
PROFILE = "Users/kim/AppData/Local/Google/Chrome/User Data/Default"
HISTORY = f"{PROFILE}/History"


def history(path: Path, numbers: range, *, wal: range = range(0)) -> None:
    """A Chrome history with one page per number; the ones of ``wal`` are in the write-ahead log only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = open_database(path)
    connection.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER, last_visit_time INTEGER)")

    def add(number: int) -> None:
        connection.execute("INSERT INTO urls VALUES(?, ?, ?, 1, ?)", (number, f"https://a.test/{number}", f"page {number}", 13_071_000_000_000_000 + number * 10**6))

    for number in numbers:
        add(number)
    if wal:
        assert connection.execute("PRAGMA journal_mode = WAL").fetchone()[0] == "wal"
        connection.execute("PRAGMA wal_autocheckpoint = 0")
        for number in wal:
            add(number)
        copy = path.with_name("kept")
        shutil.copyfile(path, copy)
        shutil.copyfile(f"{path}-wal", f"{copy}-wal")
        connection.close()
        os.replace(copy, path)
        os.replace(f"{copy}-wal", f"{path}-wal")
    connection.close()


class Extraction:
    """The recovered tree of an image extraction next to what it kept of one shadow copy."""

    def __init__(self, folder: Path) -> None:
        self.root = folder / "fs"
        self.vss = folder / "_system" / "vss"
        self.label = self.vss / "files" / "20150325T145727Z-9b365826"
        self.root.mkdir()
        self.rows: list[dict[str, object]] = []

    def old(self, path: str, status: str = "changed", content: str = "copied") -> Path:
        """List ``path`` as different and give the place of its old copy."""
        target = self.label / path
        target.parent.mkdir(parents=True, exist_ok=True)
        current = {"path": path} if status == "changed" else None
        output = target.relative_to(self.vss).as_posix() if content == "copied" else ""
        self.rows.append({
            "status": status, "path": path, "modified": CREATED, "encrypted": False, "current": current, "shadow_copy_created_at": CREATED,
            "store_identifier": "9b365826", "also_in": [], "content": content, "output_path": output,
        })
        return target

    def collect(self) -> tuple[list[dict[str, object]], str]:
        lines = [{"log": SHADOW_FILE_LOG_VERSION}, *self.rows]
        (self.vss / SHADOW_FILE_LOG_NAME).write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")
        provider = ShadowCopyRecordsProvider()
        rows = list(collect_rows(provider, self.root))
        assert {row.artifact_type for row in rows} <= {RECORD_TYPE}
        assert not [event for row in rows for event in iter_artifact_detail_events(row.artifact_type, row.details)]
        return [row.details for row in rows], " ".join(provider.collection_notes)


@pytest.fixture
def image(tmp_path: Path) -> Extraction:
    return Extraction(tmp_path.resolve())


def pages(rows: list[dict[str, object]]) -> list[int]:
    return sorted(int(row["record"]["url"].rpartition("/")[2]) for row in rows if row["record_type"] == "browser-history")  # type: ignore[index]


def test_only_records_the_present_file_lacks_are_listed(image: Extraction) -> None:
    history(image.old(HISTORY), range(1, 6))
    history(image.root / HISTORY, range(3, 9))
    rows, notes = image.collect()
    assert pages(rows) == [1, 2]
    row = rows[0]
    assert (row["shadow_copy_created_at"], row["comparison"], row["record_kind"]) == (CREATED, "not-in-present-file", "browser")
    assert (row["original_path"], row["source_path"]) == ("\\" + HISTORY.replace("/", "\\"), str(image.label / HISTORY))
    assert row["record_time"] == "2015-03-16T17:20:01+00:00"
    assert "rapidtriage-oldfiles-" not in json.dumps(rows, default=str)
    assert "똑같이 있는 기록은 넣지 않았습니다: 브라우저(캐시·WebCache 포함) 3개" in notes
    present = [row.artifact_type for row in collect_rows(WindowsBrowserArtifactsProvider(), image.root)]
    assert present.count("browser-history") == 6


def test_a_file_that_is_gone_gives_its_rows_and_deleted_rows(image: Extraction) -> None:
    path = image.old(HISTORY, "deleted")
    history(path, range(1, 6))
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA secure_delete = OFF")
    connection.execute("DELETE FROM urls WHERE id = 5")
    connection.commit()
    connection.close()
    rows, _notes = image.collect()
    assert pages(rows) == [1, 2, 3, 4]
    [deleted] = [row for row in rows if row["record_type"] == "sqlite-deleted-record"]
    assert deleted["record"]["recovered_values"]["url"] == "https://a.test/5"  # type: ignore[index]
    assert {row["comparison"] for row in rows} == {"file-gone"}


def test_a_database_is_read_with_its_log_of_that_time(image: Extraction) -> None:
    """Only the log was written since: the database itself is not in the list and is the present file."""
    history(image.root / HISTORY, range(1, 3), wal=range(3, 5))
    shutil.move(f"{image.root / HISTORY}-wal", image.old(f"{HISTORY}-wal", "deleted"))
    os.utime(image.root / HISTORY, (BEFORE, BEFORE))
    rows, _notes = image.collect()
    assert pages(rows) == [3, 4]


def test_a_log_written_later_is_not_taken_for_an_old_one(image: Extraction) -> None:
    history(image.old(HISTORY), range(1, 3))
    history(image.root / HISTORY, range(1, 3), wal=range(3, 5))
    os.utime(f"{image.root / HISTORY}-wal", (AFTER, AFTER))
    rows, _notes = image.collect()
    assert pages(rows) == []


def test_what_is_not_known_is_said(image: Extraction) -> None:
    history(image.old(HISTORY), range(1, 3))
    image.old(f"{HISTORY}-wal", content="not-kept")
    rows, notes = image.collect()
    assert pages(rows) == [1, 2]
    assert {row["comparison"] for row in rows} == {"not-compared"}
    assert "그때 내용을 알 수 없어" in notes


def test_an_event_log_with_no_other_event_is_left_out(image: Extraction) -> None:
    path = "Windows/System32/winevt/Logs/System.evtx"
    record = b"**\x00\x00" + bytes(range(20))
    image.old(path).write_bytes(b"ElfFile\x00" + bytes(4088) + record)
    (image.root / path).parent.mkdir(parents=True)
    (image.root / path).write_bytes(b"ElfFile\x00" + bytes(4088) + record + b"**\x00\x00" + bytes(range(20, 40)))
    rows, notes = image.collect()
    assert rows == []
    assert "모든 이벤트가 지금 파일에도 있어" in notes


def test_no_shadow_copy_gives_nothing(tmp_path: Path) -> None:
    root = tmp_path / "fs"
    root.mkdir()
    assert list(collect_rows(ShadowCopyRecordsProvider(), root)) == []
