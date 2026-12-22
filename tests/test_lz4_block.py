"""LZ4 blocks. Source: lz4_Block_format.md of the LZ4 project (its length examples are 48, 280 and 15)."""

from __future__ import annotations

import importlib
import random
import unittest

from rapidtriage.artifacts._lz4 import Lz4Error, decode_lz4_block
from tests.unified_trace_fixture import lz4_block


class Lz4BlockTests(unittest.TestCase):
    def test_literal_lengths_of_the_specification(self) -> None:
        for length, head in ((48, b"\xf0\x21"), (280, b"\xf0\xff\x0a"), (15, b"\xf0\x00"), (3, b"\x30"), (0, b"\x00")):
            text = bytes(index % 251 for index in range(length))
            self.assertEqual(decode_lz4_block(head + text, length), text)

    def test_matches(self) -> None:
        self.assertEqual(decode_lz4_block(b"\x1f\x61\x01\x00\x00\x50bcdef", 25), b"a" * 20 + b"bcdef")
        self.assertEqual(decode_lz4_block(b"\x32abc\x03\x00\x50vwxyz", 14), b"abcabcabcvwxyz")
        self.assertEqual(decode_lz4_block(b"\x00\x04\x00\x10!", 5, b"0123"), b"0123!")

    def test_damaged_blocks(self) -> None:
        for data, size in ((b"", 0), (b"\xf0", 20), (b"\x30ab", 3), (b"\x10a\x00\x00\x00", 9), (b"\x10a\x02\x00\x00", 9),
                           (b"\x30abc", 2), (b"\x30abc", 4), (b"\x1fa\x01\x00\xff\xff\x00\x10b", 30)):  # fmt: skip
            with self.assertRaises(Lz4Error):
                decode_lz4_block(data, size)

    def test_against_dissect(self) -> None:
        try:
            reference = importlib.import_module("dissect.util.compression.lz4")
        except ImportError:
            self.skipTest("dissect.util is not installed")
        rng = random.Random(5)
        for _ in range(40):
            words = [bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40))) for _ in range(6)]
            data = b"".join(rng.choice(words) for _ in range(rng.randrange(120)))
            block = lz4_block(data)
            self.assertEqual(decode_lz4_block(block, len(data)), data)
            self.assertEqual(bytes(reference.decompress(block, len(data))), data)


if __name__ == "__main__":
    unittest.main()
