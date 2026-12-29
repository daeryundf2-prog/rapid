import unittest


class EvidenceTests(unittest.TestCase):

    def test_multiple_casefold_expansions(self):
        from rapidtriage.core.case_db.search.documents import index_spellings

        self.assertTrue({"großstraße", "grossstraße", "großstrasse"} <= set(index_spellings("GROSSSTRASSE")))
