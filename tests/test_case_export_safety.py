from pathlib import Path

import pytest

from rapidtriage.core.case_export import CaseExportError, resolve_case_uco_output


def test_database_and_companions_reserved_before_first_write(tmp_path: Path):
    database = tmp_path / "export.receipt.json"
    database.touch()
    alias = tmp_path / "alias"
    alias.hardlink_to(database)
    for name in ("export", "alias", *(database.name + suffix for suffix in ("", "-wal", "-shm", "-journal"))):
        with pytest.raises(CaseExportError):
            resolve_case_uco_output(database, "case", tmp_path / name)


def test_case_spelling_is_checked_on_reads_writes_and_exports(tmp_path: Path):
    from rapidtriage.core.case_db import CaseDatabase, CaseDatabaseError
    from rapidtriage.core.case_export import export_case_uco_jsonld

    db = CaseDatabase(tmp_path / "cases.db")
    db.initialize()
    record = db.create_case(case_id="group/A")
    assert db.get_case("group/A") == db.get_case(record.case_id)
    for operation in (
        lambda: db.search_case(case_id="group#A", keywords="review"),
        lambda: db.mark_reviews_batch(case_id="group#A", targets=[]),
        lambda: db.export_reviewed_items(case_id="group#A"),
        lambda: export_case_uco_jsonld(db, case_id="group#A"),
    ):
        with pytest.raises(CaseDatabaseError, match="group/A"):
            operation()
