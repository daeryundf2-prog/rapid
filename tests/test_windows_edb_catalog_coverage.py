"""Windows.edb catalog probe: a catalog page past the read limit or the file end is a gap, not an empty catalog.

Layout: libesedb "Extensible Storage Engine (ESE) Database File (EDB) format": a branch page entry holds the child page number.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.search_index.inventory import (
    build_edb_inventory_record,
    probe_edb_native_catalog,
)
from tests.test_d19_formats import ESE_PAGE, ese_catalog_entry, ese_page
from tests.windows_artifact_fixtures import _minimal_ese_database_with_catalog

ROOT, LEAF = 1, 2


class CatalogCoverageTests(unittest.TestCase):
    def database(self) -> Path:
        """Windows.edb: catalog root (page 4) with the leaves 5 (SystemIndex_Gthr) and 6 (SystemIndex_PropertyStore)."""
        leaves = [
            ese_page(LEAF, [ese_catalog_entry({1: 2, 2: 1, 3: 2, 4: 20}, "SystemIndex_Gthr")]),
            ese_page(LEAF, [ese_catalog_entry({1: 3, 2: 1, 3: 3, 4: 21}, "SystemIndex_PropertyStore")]),
        ]
        root = ese_page(ROOT, [bytes(2) + struct.pack("<I", child) for child in (5, 6)])
        data = _minimal_ese_database_with_catalog()[: 5 * ESE_PAGE] + root + b"".join(leaves)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "Windows.edb"
        path.write_bytes(data)
        return path

    def probe(self, *, pages_read: int) -> dict[str, object]:
        return probe_edb_native_catalog(self.database(), max_bytes=pages_read * ESE_PAGE)

    def test_a_decoded_catalog_is_not_decoded_rows(self) -> None:
        details = build_edb_inventory_record(self.database()).details
        for claims in (details["validation_checks"], details["native_validation"]):
            self.assertEqual((claims["ese_catalog_decoded"], claims["row_level_decoding_available"]), (True, False))
        self.assertNotIn(
            "row-level-decoding-available", details["search_index_report_grade_assessment"]["validated_strengths"]
        )

    def test_whole_catalog_is_decoded(self) -> None:
        profile = self.probe(pages_read=8)
        self.assertEqual([table["name"] for table in profile["tables"]], ["SystemIndex_Gthr", "SystemIndex_PropertyStore"])  # type: ignore[index, union-attr]
        self.assertEqual((profile["catalog_status"], profile["catalog_decoded"], profile["read_truncated"]), ("complete", True, False))

    def test_catalog_page_past_the_read_limit_makes_it_incomplete(self) -> None:
        profile = self.probe(pages_read=7)
        self.assertEqual([table["name"] for table in profile["tables"]], ["SystemIndex_Gthr"])  # type: ignore[index, union-attr]
        self.assertEqual((profile["catalog_status"], profile["catalog_decoded"]), ("incomplete", False))
        self.assertEqual((profile["catalog_unreadable_pages"], profile["read_truncated"]), ([6], True))
        self.assertEqual((profile["read_bytes"], profile["file_size"]), (7 * ESE_PAGE, 8 * ESE_PAGE))


if __name__ == "__main__":
    unittest.main()
