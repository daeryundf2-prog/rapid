import unittest
from unittest import mock


class EvidenceTests(unittest.TestCase):

    def test_multiple_casefold_expansions(self):
        from rapidtriage.core.case_db.search.documents import index_spellings

        self.assertTrue({"großstraße", "grossstraße", "großstrasse"} <= set(index_spellings("GROSSSTRASSE")))

    def test_short_ligature_alternative_needs_scan(self):
        from rapidtriage.core.case_db.search.documents import (
            _needs_scan,
            index_spellings,
        )

        self.assertTrue(_needs_scan(index_spellings("ffi"), True))
        self.assertFalse(_needs_scan(index_spellings("office"), True))

    def test_scan_finds_both_cases_of_a_letter_that_folds_to_several(self):
        import sqlite3

        from rapidtriage.core.case_db.search.documents import (
            _document_substring_matches,
        )

        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.row_factory = sqlite3.Row
        connection.execute("CREATE TABLE indexed_document (id INTEGER PRIMARY KEY, case_id, citation_id, field_name, title, body)")
        for body in ("ßd", "ẞD", "Ssd", "없음"):
            connection.execute("INSERT INTO indexed_document (case_id, citation_id, field_name, title, body) VALUES ('A', '', 'txt', '', ?)", (body,))
        # WHY: the SQLite index finds a term of three letters as typed; the scan adds the letters that fold to several.
        for trigram, expected in ((True, ["ßd", "ẞD"]), (False, ["ßd", "ẞD", "Ssd"])):
            with mock.patch("rapidtriage.core.case_db.search.documents.document_trigram_available", return_value=trigram):
                found = _document_substring_matches(connection, "A", ["ssd"], ["ssd"], 0)
            self.assertEqual([row["preview"] for row in found], expected)
