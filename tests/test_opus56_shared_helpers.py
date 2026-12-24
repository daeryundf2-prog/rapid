"""Participant lists (synthetic inputs only)."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.mobile import helpers


class MobileHelperTests(unittest.TestCase):
    def test_participant_names_with_commas_stay_whole(self) -> None:
        self.assertEqual(helpers.split_participants("Kim, Minsu; Lee, Young"), ["Kim, Minsu", "Lee, Young"])
        self.assertEqual(helpers.split_participants("a,b"), ["a", "b"])


if __name__ == "__main__":
    unittest.main()
