import unittest


class EvidenceTests(unittest.TestCase):

    def test_multiple_casefold_expansions(self):
        from rapidtriage.core.case_db.search.documents import index_spellings

        self.assertTrue({"großstraße", "grossstraße", "großstrasse"} <= set(index_spellings("GROSSSTRASSE")))

    def test_short_ligature_alternative_needs_scan(self):
        from rapidtriage.core.case_db.search.documents import (
            _needs_scan,
            index_spellings,
        )

        self.assertTrue(_needs_scan(index_spellings("ffi")))
        self.assertFalse(_needs_scan(index_spellings("office")))
