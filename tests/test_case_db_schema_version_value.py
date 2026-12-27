"""A case DB whose stored schema version is not a plain number is refused as unsupported, unchanged."""
from __future__ import annotations

import contextlib
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.case_db.base import CaseDatabaseError
from rapidtriage.core.case_db.database import CaseDatabase
from rapidtriage.core.case_db.schema import assert_supported_existing_schema_version


class StoredSchemaVersionTests(unittest.TestCase):
    def test_a_version_rapid_never_writes_is_refused_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "case.db"
            CaseDatabase(path).initialize()
            for stored in ("v2", " 2", "+2", "", "٢"):
                with self.subTest(stored=stored):
                    with contextlib.closing(sqlite3.connect(path)) as connection:
                        connection.execute("UPDATE schema_info SET value = ? WHERE key = 'schema_version'", (stored,))
                        connection.commit()
                    before = hashlib.sha256(path.read_bytes()).hexdigest()
                    with self.assertRaisesRegex(CaseDatabaseError, "unsupported case DB schema version"):
                        assert_supported_existing_schema_version(path)
                    with self.assertRaisesRegex(CaseDatabaseError, "unsupported case DB schema version"):
                        with CaseDatabase(path).connect():
                            pass
                    self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main()
