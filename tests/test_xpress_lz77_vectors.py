"""Plain LZ77 decompression against the [MS-XCA] "LZ77" example vectors and hand-built §2.4.4 streams."""

from __future__ import annotations

import struct
import unittest

from rapidtriage.artifacts.windows.xpress_lz77 import (
    MAX_OUTPUT_BYTES,
    XpressLz77Error,
    decompress,
)

ALL_LITERALS = 0x00000000


def token(offset: int, length_code: int) -> bytes:
    """[MS-XCA] §2.4.4 match token: offset - 1 in the high 13 bits, length code in the low 3."""
    return struct.pack("<H", ((offset - 1) << 3) | length_code)


def flags(*bits: int) -> bytes:
    """32 flags, most significant bit first; the unused ones are set as in the published vectors."""
    text = "".join(str(bit) for bit in bits).ljust(32, "1")
    return struct.pack("<I", int(text, 2))


class PublishedVectorTests(unittest.TestCase):
    """[MS-XCA] protocol examples, "LZ77": the two Plain LZ77 streams, byte for byte."""

    def test_alphabet_example_is_all_literals(self) -> None:
        stream = bytes.fromhex("3f000000 6162636465666768696a6b6c6d6e6f707172737475767778797a")
        self.assertEqual(decompress(stream, 26), b"abcdefghijklmnopqrstuvwxyz")

    def test_300_byte_example_uses_the_extended_length(self) -> None:
        stream = bytes.fromhex("ffffff1f 616263 1700 0f ff 2601")
        self.assertEqual(decompress(stream, 300), b"abc" * 100)


class MatchLengthTests(unittest.TestCase):
    """Each length encoding of the [MS-XCA] §2.4.4 pseudo-code, encoded by hand."""

    def test_short_length_and_two_byte_offset(self) -> None:
        # WHY: "ABCDE" then offset 4 (-> "BCDE"), length code 1 -> 4 bytes.
        self.assertEqual(decompress(flags(0, 0, 0, 0, 0, 1) + b"ABCDE" + token(4, 1), 9), b"ABCDEBCDE")

    def test_two_nibble_lengths_share_one_byte(self) -> None:
        # WHY: Lengths 3+7+2 = 12 and 3+7+5 = 15: the low nibble (2) is read first, the high one (5) by the next match,
        # with a literal between them that must not be taken for a length byte.
        stream = flags(0, 0, 1, 0, 1) + b"xy" + token(2, 7) + b"\x52" + b"z" + token(1, 7)
        self.assertEqual(decompress(stream, 2 + 12 + 1 + 15), b"xy" + b"xy" * 6 + b"z" + b"z" * 15)

    def test_third_nibble_length_reads_a_new_byte(self) -> None:
        stream = flags(0, 1, 1, 1) + b"a" + token(1, 7) + b"\x10" + token(1, 7) + token(1, 7) + b"\x03"
        self.assertEqual(decompress(stream, 1 + 10 + 11 + 13), b"a" * 35)

    def test_byte_length_extension(self) -> None:
        # WHY: Nibble 15, byte 40 -> 40 + 15 + 7 + 3 = 65.
        self.assertEqual(decompress(flags(0, 1, 0) + b"a" + token(1, 7) + b"\x0f\x28" + b"b", 67), b"a" * 66 + b"b")

    def test_32_bit_length_follows_a_zero_16_bit_length(self) -> None:
        # WHY: The format stores length - 3.
        length = 70_000
        stream = flags(0, 1, 0) + b"a" + token(1, 7) + b"\x0f\xff\x00\x00" + struct.pack("<I", length - 3) + b"b"
        self.assertEqual(decompress(stream, length + 2), b"a" * (length + 1) + b"b")

    def test_flag_word_is_reloaded_after_32_flags(self) -> None:
        first = bytes(range(0x40, 0x60))
        self.assertEqual(decompress(struct.pack("<I", ALL_LITERALS) + first + flags(0, 1) + b"!" + token(33, 0), 36), first + b"!" + first[:3])


class DamagedStreamTests(unittest.TestCase):
    """A damaged stream is refused, never completed with invented bytes."""

    def test_every_truncation_of_the_published_vector_is_refused(self) -> None:
        stream = bytes.fromhex("ffffff1f 616263 1700 0f ff 2601")
        for cut in range(len(stream)):
            with self.subTest(cut=cut), self.assertRaises(XpressLz77Error):
                decompress(stream[:cut], 300)

    def test_match_before_the_start_of_the_output_is_refused(self) -> None:
        # WHY: The literal bytes after the match would fill the output if the bad match were let through.
        with self.assertRaises(XpressLz77Error):
            decompress(flags(0, 1, 0, 0) + b"a" + token(2, 0) + b"zz", 4)

    def test_16_bit_length_below_the_nibble_and_byte_range_is_refused(self) -> None:
        # WHY: §2.4.4: "If MatchLength < 15 + 7 return error"; 22 is the first valid value (25 bytes).
        head = flags(0, 1) + b"a" + token(1, 7) + b"\x0f\xff"
        with self.assertRaises(XpressLz77Error):
            decompress(head + struct.pack("<H", 21), 25)
        self.assertEqual(decompress(head + struct.pack("<H", 22), 26), b"a" * 26)

    def test_declared_size_bounds_the_output(self) -> None:
        stream = flags(0, 1) + b"a" + token(1, 7) + b"\x0f\xff\x00\x00\xff\xff\xff\xff"
        self.assertEqual(decompress(stream, 100), b"a" * 100)
        for size in (-1, MAX_OUTPUT_BYTES + 1):
            with self.subTest(size=size), self.assertRaises(XpressLz77Error):
                decompress(stream, size)


if __name__ == "__main__":
    unittest.main()
