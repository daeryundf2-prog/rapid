"""Shortcuts of the residue scans give the matches of the regular expressions they stand in for."""

from __future__ import annotations

import random
import re
import unittest

from rapidtriage.artifacts.memory.constants import MEMORY_SUSPICIOUS_TERMS
from rapidtriage.artifacts.memory.pivot_values import (
    first_non_environment_index,
    fold_case,
    is_environment_block_value,
)


class ResidueScanShortcutTests(unittest.TestCase):
    def test_case_folding_equals_ignorecase_for_the_searched_terms(self) -> None:
        letters = "".join(map(chr, range(0x10000)))
        for term in MEMORY_SUSPICIOUS_TERMS:
            self.assertEqual(term, term.lower())
            self.assertTrue(term.isascii())
        folded = fold_case(letters)
        self.assertEqual(len(folded), len(letters))
        for letter in sorted(set("".join(MEMORY_SUSPICIOUS_TERMS))):
            expected = {match.start() for match in re.finditer(re.escape(letter), letters, re.IGNORECASE)}
            self.assertEqual({index for index, value in enumerate(folded) if value == letter}, expected, letter)

    def test_first_index_outside_an_environment_block(self) -> None:
        rng = random.Random(7)
        for _ in range(4000):
            text = "".join(
                rng.choice(["procdump", "PROCDUM", "procdumprocdump", "ComSpec=", "\x00", " ", "x", "\u0130", "a=b", "=", "\u212a"])
                for _ in range(rng.randrange(1, 12))
            )
            start, end = sorted((rng.randrange(len(text) + 1), rng.randrange(len(text) + 1)))
            expected = next(
                (
                    match.start() for match in re.finditer("procdump", text, re.IGNORECASE)
                    if start <= match.start() < end and not is_environment_block_value(text, match.start())
                ),
                -1,
            )
            self.assertEqual(first_non_environment_index("procdump", text, fold_case(text), start, end), expected, text)


if __name__ == "__main__":
    unittest.main()
