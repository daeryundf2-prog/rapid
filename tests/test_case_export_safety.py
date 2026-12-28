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
