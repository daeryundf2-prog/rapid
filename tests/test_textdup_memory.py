"""Allocation bounds for the Python near-duplicate text comparator."""

import unittest
from unittest.mock import patch

from rapidtriage.core import files


class TextComparisonMemoryTests(unittest.TestCase):
    def test_token_and_length_filters_allocate_no_character_tables(self):
        texts = ["alpha beta gamma", "gamma beta alpha", "z" * 256]
        with patch.object(files, "Counter", side_effect=AssertionError("allocated character table")):
            result = files.python_near_duplicate_pairs(
                texts, [set(text.split()) for text in texts], min_similarity=0.82, ratio_char_budget=1000,
            )
        self.assertEqual(result.pairs, [(0, 1)])
        self.assertEqual((result.ratio_pairs, result.budget_skipped_pairs), (0, 0))
