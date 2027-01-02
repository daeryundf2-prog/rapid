"""Case intake answers: the digests beside a check time come from that check, and cut history lists say so."""

from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path

import pytest

from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
from rapidtriage.core.case_db.intake import CaseIntake


@pytest.fixture
def intake(tmp_path: Path) -> CaseIntake:
    database = CaseDatabase(tmp_path / "cases.db")
    database.initialize()
    opened = CaseIntake(database.connect)
    opened.create_case(case_id="C-1", fields={"case_number": "2026-1"}, case_root="", actor="kim")
    return opened


def _add_evidence(intake: CaseIntake, path: Path) -> str:
    row = intake.add_evidence(
        "C-1", evidence_number="E-1", display_name="disk", source_type="e01", path=str(path), size_bytes=1,
        hash_verify=True, hash_expected="", hash_status="hashing", hash_message="", actor="kim",
    )
    return str(row["citation_id"])


@pytest.mark.parametrize("status", ["failed", "media-not-hashed"])
def test_a_check_that_gave_no_digest_does_not_show_an_earlier_one(intake: CaseIntake, tmp_path: Path, status: str) -> None:
    citation = _add_evidence(intake, tmp_path)
    intake.set_evidence_hash(citation, status="computed", digests={"sha256": "a" * 64})
    assert intake.get_evidence("C-1", citation)["hashes"] == {"sha256": "a" * 64}

    intake.restart_hash("C-1", citation, actor="kim")
    assert intake.get_evidence("C-1", citation)["hashes"] == {"sha256": "a" * 64}
    intake.set_evidence_hash(citation, status=status, message="the media could not be decoded")

    row = intake.get_evidence("C-1", citation)
    assert (row["hash_status"], row["hashes"]) == (status, {})


def test_note_history_tells_how_many_records_it_left_out(intake: CaseIntake, tmp_path: Path) -> None:
    intake.add_note("C-1", text="first", author="kim")
    with contextlib.closing(sqlite3.connect(tmp_path / "cases.db")) as connection, connection:
        connection.executemany(
            "INSERT INTO case_note_history (note_id, case_id, action, at, text) VALUES (1, 'C-1', 'created', 't', ?)",
            [(str(number),) for number in range(500)],
        )

    notes = intake.list_notes("C-1")

    assert (len(notes["history"]), notes["history_count"]) == (500, 501)


@pytest.mark.parametrize(
    "damage",
    [
        {"notes": {"id": 7, "text": "첫째"}},
        {"note_history": {"note_id": 7, "text": "첫째"}},
        {"notes": [{"id": 7, "text": "첫째"}, {"id": 7, "text": "둘째"}]},
        {"notes": [{"id": 8, "text": "둘째"}]},
        {"notes": [{"id": 7, "text": None}]},
        {"notes": [{"id": 7, "text": "첫째", "deleted_at": ["2026-12-31"]}]},
    ],
)
def test_broken_note_links_do_not_import_a_partial_case(intake: CaseIntake, damage: dict) -> None:
    rows = {
        **intake.case_rows("C-1"),
        "notes": [{"id": 7, "text": "첫째"}],
        "note_history": [{"note_id": 7, "action": "created", "text": "첫째"}],
        **damage,
    }
    with pytest.raises(CaseDatabaseError):
        intake.receive_case(case_id="C-2", rows=rows, case_root="", actor="", received={}, places={}, runs=[], snapshot=lambda *_: {})
    assert [case["case_id"] for case in intake.list_cases()] == ["C-1"]


@pytest.mark.parametrize("damage", ["unknown_id", "duplicate_id", "other_evidence"])
def test_a_transferred_run_cannot_lose_or_swap_its_snapshot(intake: CaseIntake, tmp_path: Path, damage: str) -> None:
    from rapidtriage.core.case_db.intake import RunOfCase

    citation = _add_evidence(intake, tmp_path)
    saved = {"run_id": "original", "evidence_citation_id": citation, "snapshot_json": '{"forced_link":{"reason":"checked"}}'}
    rows = {**intake.case_rows("C-1"), "runs": [saved]}
    if damage == "duplicate_id":
        rows["runs"].append({**saved, "snapshot_json": "{}"})
    elif damage == "other_evidence":
        saved["evidence_citation_id"] = "different"
    linked = RunOfCase("here", "unknown" if damage == "unknown_id" else "original", citation, [])
    with pytest.raises(CaseDatabaseError, match="처리 작업"):
        intake.receive_case(
            case_id="C-2", rows=rows, case_root="", actor="", received={}, places={}, runs=[linked], snapshot=lambda *args: args[-1],
        )
    assert [case["case_id"] for case in intake.list_cases()] == ["C-1"]
