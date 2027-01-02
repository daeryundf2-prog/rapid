"""A run import files its rows under the normalized case ID, and never into the case of another given ID."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.cli import main
from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError


def _run(folder: Path) -> dict[str, object]:
    folder.mkdir(exist_ok=True)
    output = folder / "rows.json"
    output.write_text(json.dumps({"artifacts": [{"artifact_type": "t", "path": "a"}]}), encoding="utf-8")
    return {"command": "run", "root": str(folder), "outputs": {"artifacts_rows": str(output)}}


def test_an_invalid_search_cursor_does_not_create_a_case_database(tmp_path: Path) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    with pytest.raises(CaseDatabaseError, match="invalid case-search cursor"):
        database.search_case(case_id="2026/1", keywords="sample", cursor="corrupt")
    assert not database.path.exists()


def test_a_case_id_with_a_space_imports_into_the_normalized_case(tmp_path: Path) -> None:
    summary = _run(tmp_path)
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()

    first = database.import_run_output(summary, case_id="CASE 01", hash_files=False, only_once=True)
    second = database.import_run_output(summary, case_id="CASE 01", hash_files=False, only_once=True)

    assert first["case_id"] == "CASE-01"
    assert second == {"case_id": "CASE-01", "already_imported": True}
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        assert connection.execute("SELECT case_id FROM case_record").fetchall() == [("CASE-01",)]
        assert connection.execute("SELECT case_id FROM artifact").fetchall() == [("CASE-01",)]


@pytest.mark.parametrize(("first", "second"), [("CASE-1", "CASE#1"), ("2026 형제 12", "2026/형제/12"), ("???", "!!!")])
def test_two_case_ids_stored_alike_are_not_joined(tmp_path: Path, first: str, second: str) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    database.import_run_output(_run(tmp_path / "a"), case_id=first, case_name="김씨 사건", hash_files=False)

    with pytest.raises(CaseDatabaseError, match="이미 있는 사건") as refused:
        database.import_run_output(_run(tmp_path / "b"), case_id=second, case_name="이씨 사건", hash_files=False)
    assert f"'{first}'(김씨 사건)" in str(refused.value)
    database.import_run_output(_run(tmp_path / "c"), case_id=first, case_name="김씨 사건", hash_files=False)

    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        assert connection.execute("SELECT name FROM case_record").fetchall() == [("김씨 사건",)]
        assert connection.execute("SELECT COUNT(*) FROM evidence_source").fetchone() == (2,)


def test_the_stored_id_means_its_case_unless_another_name_comes_with_it(tmp_path: Path) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    database.create_case(case_id="CASE 1", name="김씨 사건")

    assert database.import_run_output(_run(tmp_path / "a"), case_id="CASE-1", new_case_name="처리 작업", hash_files=False)["case_id"] == "CASE-1"
    with pytest.raises(CaseDatabaseError, match="'CASE 1'"):
        database.import_run_output(_run(tmp_path / "b"), case_id="CASE-1", case_name="이씨 사건", hash_files=False)


def test_the_command_line_refuses_a_second_case_id_stored_alike(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    summary = tmp_path / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps(_run(tmp_path / "a")), encoding="utf-8")
    arguments = ["case-db", str(tmp_path / "case.db"), "--import-run", str(summary), "--case-id"]

    assert [main([*arguments, "CASE 1"]), main([*arguments, "CASE 1"])] == [0, 0]
    with pytest.raises(SystemExit):
        main([*arguments, "CASE#1"])
    assert "이미 있는 사건 'CASE 1'" in capsys.readouterr().err


def test_a_case_of_an_earlier_version_takes_its_unchanged_import_again(tmp_path: Path) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    database.create_case(case_id="CASE-01", name="kim")
    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        # WHY: provenance: earlier versions stored "CASE 01" as "CASE-01" and did not record the ID the case was given.
        connection.execute("DELETE FROM schema_info WHERE key <> 'schema_version'")
        connection.commit()

    assert database.import_run_output(_run(tmp_path / "a"), case_id="CASE 01", case_name="kim", hash_files=False)["case_id"] == "CASE-01"
    for name in ("lee", None):
        with pytest.raises(CaseDatabaseError, match="'CASE-01'"):
            database.import_run_output(_run(tmp_path / "b"), case_id="CASE#01", case_name=name, hash_files=False)


def test_a_new_case_refuses_another_id_under_the_same_name(tmp_path: Path) -> None:
    database = CaseDatabase(tmp_path / "case.db")
    database.create_case(case_id="CASE-1", name="kim")

    with pytest.raises(CaseDatabaseError, match="'CASE-1'"):
        database.import_run_output(_run(tmp_path / "a"), case_id="CASE#1", case_name="kim", hash_files=False)


def test_a_sqlite_file_that_is_no_case_database_is_refused_unchanged(tmp_path: Path) -> None:
    foreign = tmp_path / "History"
    with contextlib.closing(sqlite3.connect(foreign)) as connection:
        connection.execute("CREATE TABLE urls (url TEXT)")
        connection.commit()
    before = foreign.read_bytes()

    with pytest.raises(CaseDatabaseError, match="unsupported case DB"):
        CaseDatabase(foreign).import_run_output(_run(tmp_path / "a"), case_id="C-1", hash_files=False)
    assert foreign.read_bytes() == before
    assert sorted(path.name for path in tmp_path.iterdir()) == ["History", "a"]
