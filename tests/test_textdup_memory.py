"""Allocation bounds for the Python near-duplicate text comparator."""

import unittest
from unittest.mock import patch
from weakref import WeakSet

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

    def test_right_indexes_stay_bounded_for_skipped_and_completed_ratios(self):
        live = WeakSet()
        peak = 0

        class TrackedMatcher(files._WorkLimitedMatcher):
            def __init__(self, *args, **kwargs):
                nonlocal peak
                super().__init__(*args, **kwargs)
                live.add(self)
                peak = max(peak, len(live))

        # Distinct right texts share nearly all characters, but no full token.
        texts = [f"abcdefghijklmnop{digit:02}" for digit in range(16)]
        tokens = [set(text.split()) for text in texts]
        pair_count = len(texts) * (len(texts) - 1) // 2
        for limit, expected_completed in ((len(texts[0]), 0), (10000, pair_count)):
            with self.subTest(limit=limit), patch.object(files, "_WorkLimitedMatcher", TrackedMatcher):
                peak = 0
                result = files.python_near_duplicate_pairs(
                    texts, tokens, min_similarity=0.82, ratio_char_budget=10000, ratio_pair_work_limit=limit,
                )
                self.assertEqual(result.ratio_pairs, expected_completed)
                self.assertEqual(result.pair_work_skipped_pairs, pair_count - expected_completed)
                self.assertLessEqual(peak, 4)
