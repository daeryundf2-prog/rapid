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


def _unfinished_write(folder: Path, name: str, *, table: str = "visits", rows: int = ROWS, extra_table: bool = False) -> Path:
    """``name`` and its journal in ``folder`` as an image of a running computer holds them.

    The write is larger than the memory of SQLite: most of its pages are in the file already, the last ones are not."""
    folder.mkdir(parents=True, exist_ok=True)
    producer = folder.parent / f"producer-{name}.db"
    connection = sqlite3.connect(producer, isolation_level=None)
    connection.execute(f"CREATE TABLE {table}(id INTEGER PRIMARY KEY, body TEXT)")
    if extra_table:
        connection.execute("CREATE TABLE other(body TEXT)")
        connection.execute("INSERT INTO other VALUES ('x')")
    connection.execute("BEGIN")
    connection.executemany(f"INSERT INTO {table} VALUES (?, ?)", ((index, "저장됨" * 60) for index in range(rows)))
    connection.execute("COMMIT")
    connection.execute("PRAGMA cache_size=10")
    connection.execute("BEGIN")
    connection.executemany(f"INSERT INTO {table} VALUES (?, ?)", ((index, "끝나지 않음" * 40) for index in range(rows, rows + 200)))
    connection.execute(f"UPDATE {table} SET body = 'unfinished' WHERE id < {rows}")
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


def test_a_twin_of_the_database_never_gives_rows(tmp_path: Path) -> None:
    """Two new profiles of one browser have the same tables, sizes and change counters, so their first pages are equal."""
    folders = {}
    for name in ("own", "twin"):
        folder = folders[name] = tmp_path / name
        folder.mkdir()
        with closing(sqlite3.connect(folder / "History", isolation_level=None)) as connection:
            connection.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, body TEXT)")
            connection.execute("BEGIN")
            connection.executemany("INSERT INTO visits VALUES (?, ?)", ((index, f"{name:>8}{index:040}") for index in range(60)))
            connection.execute("COMMIT")
            if name == "twin":
                connection.execute("BEGIN IMMEDIATE")
                connection.executemany("INSERT INTO visits VALUES (?, ?)", ((index, "x" * 3000) for index in range(60, 90)))
                connection.execute("PRAGMA cache_spill = 1")
                connection.execute("PRAGMA cache_size = 1")
                connection.executemany("INSERT INTO visits VALUES (?, ?)", ((index, "x" * 3000) for index in range(90, 99)))
                shutil.copyfile(folder / "History-journal", folders["own"] / "History-journal")
                connection.execute("ROLLBACK")

    provenance: dict[str, object] = {}
    with open_sqlite_snapshot(folders["own"] / "History", provenance=provenance) as connection:
        bodies = {row[0].split("0")[0].strip() for row in connection.execute("SELECT body FROM visits")}

    assert bodies == {"own"}
    assert provenance["journal_outcome"] != "applied"


@pytest.mark.parametrize(("folder", "leftover", "outcome"), [
    ("evidence", True, "applied"),
    ("evidence", False, "no-change"),
    ("elsewhere", False, "not-applied"),
])
@pytest.mark.parametrize("magic_alone", [False, True])
def test_a_file_named_in_the_journal_is_never_touched(
    tmp_path: Path, folder: str, leftover: bool, outcome: str, magic_alone: bool
) -> None:
    database = _unfinished_write(tmp_path / "evidence", "History")
    victim = tmp_path / folder / "분석관.txt"
    victim.parent.mkdir(exist_ok=True)
    if leftover or folder != "evidence":
        victim.write_text("keep", encoding="utf-8")
    name = str(victim).encode()
    checksum = sum(byte - 256 if byte > 127 else byte for byte in name) % 2**32
    record = bytes(4) + name + len(name).to_bytes(4, "big") + checksum.to_bytes(4, "big") + JOURNAL_MAGIC
    journal = Path(f"{database}-journal")
    if magic_alone:
        journal.write_bytes(journal.read_bytes()[:28] + record[4:])
    else:
        with journal.open("ab") as handle:
            handle.write(record)

    _rows, provenance, _notes = _read(database)

    if not magic_alone:
        assert provenance["journal_outcome"] == outcome
    if leftover or folder != "evidence":
        assert victim.read_text(encoding="utf-8") == "keep"


def test_damage_elsewhere_does_not_bring_back_unfinished_rows(tmp_path: Path) -> None:
    folder = tmp_path / "evidence"
    database = _unfinished_write(folder, "History", extra_table=True)
    with closing(sqlite3.connect(f"{database.as_uri()}?mode=ro&immutable=1", uri=True)) as connection:
        root = connection.execute("SELECT rootpage FROM sqlite_master WHERE name = 'other'").fetchone()[0]
        page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    with database.open("r+b") as handle:
        handle.seek((root - 1) * page_size)
        handle.write(b"\xee" * page_size)

    rows, provenance, _notes = _read(database)

    assert rows == (ROWS, 0)
    assert provenance["journal_outcome"] == "applied"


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
