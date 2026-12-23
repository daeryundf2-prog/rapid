"""Printable runs found by the regular expressions against a character-by-character reading of the bytes."""

from __future__ import annotations

import random
import unittest
from unittest import mock

from rapidtriage.artifacts.windows.ese import iter_utf16le_runs
from rapidtriage.artifacts.windows.filesystem.values import (
    extract_ascii_strings,
    extract_utf16_strings,
)
from rapidtriage.core import text_runs


def slow_runs(blob: bytes, *, unit: int, min_chars: int, start: int = 0, characters: str = text_runs.PRINTABLE):
    runs, offset, text = [], start, ""
    for index in range(start, len(blob) - unit + 1, unit):
        value = int.from_bytes(blob[index : index + unit], "little")
        if value < 0x80 and chr(value) in characters:
            offset, text = (offset if text else index), text + chr(value)
            continue
        if len(text) >= min_chars:
            runs.append((offset, text))
        text = ""
    return [*runs, (offset, text)] if len(text) >= min_chars else runs


def random_blob(rng: random.Random) -> bytes:
    pieces = []
    for _ in range(rng.randrange(1, 14)):
        text = "".join(rng.choice("ab ~\t\r\n") for _ in range(rng.randrange(0, 9)))
        pieces.append(rng.choice([
            text.encode(), text.encode("utf-16-le"), bytes(rng.randrange(4)), rng.randbytes(rng.randrange(6)),
            "\ud83d\ude00".encode("utf-16-le", "surrogatepass"), b"\xd8", "한글".encode("utf-16-le"),
        ]))
    return b"".join(pieces)


class TextRunTests(unittest.TestCase):
    def test_runs_match_a_character_by_character_reading(self) -> None:
        rng = random.Random(20261223)
        for window in (4, 10, 1 << 20):
            with mock.patch.object(text_runs, "_WINDOW_BYTES", window):
                for _ in range(1500):
                    blob = random_blob(rng)
                    self.assertEqual(
                        list(text_runs.ascii_runs(blob, min_chars=3)), slow_runs(blob, unit=1, min_chars=3), blob
                    )
                    for start in (0, 1):
                        self.assertEqual(
                            list(text_runs.utf16le_runs(blob, min_chars=2, start=start)),
                            slow_runs(blob, unit=2, min_chars=2, start=start),
                            (window, start, blob),
                        )
                    self.assertEqual(
                        list(iter_utf16le_runs(blob, min_chars=2)),
                        [
                            (offset, text.strip()) for offset, text in
                            slow_runs(blob, unit=2, min_chars=2, characters=text_runs.PRINTABLE_AND_LINES)
                        ],
                        blob,
                    )

    def test_distinct_strings_keep_first_order_and_stop_at_the_limit(self) -> None:
        blob = b"\x00".join([b"first", b" first ", b"     ", b"second", b"first", b"third"])
        self.assertEqual(extract_ascii_strings(blob), ["first", "second", "third"])
        self.assertEqual(extract_ascii_strings(blob, limit=2), ["first", "second"])
        self.assertEqual(extract_utf16_strings("one1\x00two2\x00one1".encode("utf-16-le")), ["one1", "two2"])


if __name__ == "__main__":
    unittest.main()
