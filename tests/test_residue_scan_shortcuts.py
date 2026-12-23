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
from rapidtriage.core.kakaotalk import PK_PATTERN, _pk_matches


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
                rng.choice(["cmd.exe", "CMD.EXE", "ComSpec=", "\x00", " ", "x", "\u0130", "a=b", "=", "\u212a"])
                for _ in range(rng.randrange(1, 12))
            )
            expected = next(
                (
                    match.start() for match in re.finditer(r"cmd\.exe", text, re.IGNORECASE)
                    if not is_environment_block_value(text, match.start())
                ),
                -1,
            )
            self.assertEqual(first_non_environment_index("cmd.exe", text, fold_case(text)), expected, text)

    def test_pk_search_equals_the_pattern(self) -> None:
        rng = random.Random(11)
        found = 0
        for _ in range(4000):
            data = b"".join(
                rng.choice([b"A" * 86, b"A" * 86 + b"==123", b"A" * 85, b"A", b"==", b"=", b"4", b"+", b" ", b"9" * 20])
                for _ in range(rng.randrange(1, 14))
            )
            expected = [(match.span(), match.groups()) for match in PK_PATTERN.finditer(data)]
            self.assertEqual([(match.span(), match.groups()) for match in _pk_matches(data)], expected, data)
            found += len(expected)
        self.assertGreater(found, 100)


if __name__ == "__main__":
    unittest.main()
