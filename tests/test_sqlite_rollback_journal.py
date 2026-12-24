"""A collected database whose last write was not finished: read once with and once without its rollback journal."""

from __future__ import annotations

import shutil
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts.windows.browser.provider import (
    WindowsBrowserArtifactsProvider,
)
from rapidtriage.core.sqlite_journal import JOURNAL_MAGIC
from rapidtriage.core.sqlite_salvage import source_damage_sink
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot

ROWS = 300


def _unfinished_write(folder: Path, name: str, *, table: str = "visits", rows: int = ROWS) -> Path:
    """``name`` and its journal in ``folder`` as an image of a running computer holds them, during a write of 200 more rows."""
    folder.mkdir(parents=True, exist_ok=True)
    producer = folder.parent / f"producer-{name}.db"
    connection = sqlite3.connect(producer, isolation_level=None)
    connection.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, body TEXT)")
    connection.execute("BEGIN")
    connection.executemany(f"INSERT INTO {table} VALUES (?, ?)", ((index, "저장됨" * 60) for index in range(rows)))
    connection.execute("COMMIT")
    connection.execute("PRAGMA cache_size=1")
    connection.execute("BEGIN")
    connection.execute(f"UPDATE {table} SET body = 'unfinished'")
    connection.executemany(f"INSERT INTO {table} VALUES (?, ?)", ((index, "끝나지 않음" * 40) for index in range(rows, rows + 200)))
    target = folder / name
    shutil.copyfile(producer, target)
    shutil.copyfile(f"{producer}-journal", f"{target}-journal")
    connection.execute("ROLLBACK")
    connection.close()
    return target


def _read(database: Path) -> tuple[tuple[int, int], dict[str, object], list[str]]:
    provenance: dict[str, object] = {}
    notes: list[str] = []
    before = {path.name: path.read_bytes() for path in database.parent.iterdir()}
    with source_damage_sink(lambda _source, reason: notes.append(reason)):
        with open_sqlite_snapshot(database, provenance=provenance) as connection:
            rows = tuple(connection.execute("SELECT count(*), coalesce(sum(body = 'unfinished'), 0) FROM visits").fetchone())
    assert before == {path.name: path.read_bytes() for path in database.parent.iterdir()}
    return rows, provenance, notes


def test_an_unfinished_write_is_undone_and_the_difference_is_told(tmp_path: Path) -> None:
    rows, provenance, notes = _read(_unfinished_write(tmp_path / "evidence", "History"))

    assert rows == (ROWS, 0)
    assert provenance["journal_outcome"] == "applied"
    assert len(notes) == 1
    assert f"visits {ROWS:,}행(적용 전 " in notes[0]


def test_the_journal_of_another_database_is_left_out(tmp_path: Path) -> None:
    folder = tmp_path / "evidence"
    database = _unfinished_write(folder, "History")
    other = _unfinished_write(tmp_path / "other", "Quota", table="buckets", rows=40)
    Path(f"{database}-journal").unlink()
    with sqlite3.connect(database) as connection:
        stored = connection.execute("SELECT count(*) FROM visits").fetchone()[0]
    shutil.copyfile(f"{other}-journal", f"{database}-journal")

    rows, provenance, notes = _read(database)

    assert rows[0] == stored
    assert provenance["journal_outcome"] == "not-applied"
    assert len(notes) == 1
    assert "적용하지 않고" in notes[0]


@pytest.mark.parametrize("rows", [1, 3, 40, 400])
def test_pages_of_another_database_never_become_rows(tmp_path: Path, rows: int) -> None:
    folder = tmp_path / "evidence"
    folder.mkdir()
    database = folder / "History"
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, body TEXT)")
        connection.execute("INSERT INTO visits VALUES (1, 'own')")
    other = _unfinished_write(tmp_path / "other", "Quota", table="buckets", rows=rows)
    shutil.copyfile(f"{other}-journal", f"{database}-journal")

    read, provenance, _notes = _read(database)

    assert read == (1, 0)
    assert provenance["journal_outcome"] != "applied"


@pytest.mark.parametrize("still_there", [True, False])
def test_a_journal_that_names_another_file_never_reaches_that_file(tmp_path: Path, still_there: bool) -> None:
    database = _unfinished_write(tmp_path / "evidence", "History")
    victim = tmp_path / "분석관.txt"
    victim.write_text("keep", encoding="utf-8")
    if still_there:
        (database.parent / victim.name).write_bytes(b"")
    name = str(victim).encode()
    record = bytes(4) + name + len(name).to_bytes(4, "big") + (sum(byte - 256 if byte > 127 else byte for byte in name) % 2**32).to_bytes(4, "big") + JOURNAL_MAGIC
    with Path(f"{database}-journal").open("ab") as journal:
        journal.write(record)

    _rows, provenance, _notes = _read(database)

    assert provenance["journal_outcome"] == ("applied" if still_there else "no-change")
    assert victim.read_text(encoding="utf-8") == "keep"


def test_browser_rows_say_how_the_journal_was_read(tmp_path: Path) -> None:
    profile = tmp_path / "Users" / "kim" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"
    profile.mkdir(parents=True)
    database = profile / "History"
    connection = sqlite3.connect(database, isolation_level=None)
    connection.executescript(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER);"
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);"
        "INSERT INTO urls VALUES (1, 'https://example.com/', 'Example', 1, 0, 13166000000000000);"
        "INSERT INTO visits VALUES (1, 1, 13166000000000000, 0, 0);"
    )
    connection.close()
    other = _unfinished_write(tmp_path / "other", "Quota", table="buckets", rows=40)
    shutil.copyfile(f"{other}-journal", f"{database}-journal")

    rows = [row.to_dict() for row in collect_rows(WindowsBrowserArtifactsProvider(), tmp_path)]

    assert any("https://example.com/" in str(row.get("details")) for row in rows)
    assert any("적용하지 않고" in str(row["details"].get("reason_ko")) for row in rows if isinstance(row.get("details"), dict))
