"""Runs of printable ASCII characters in bytes, stored one byte or two bytes (UTF-16LE) per character."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterator

PRINTABLE = "".join(map(chr, range(0x20, 0x7F)))
PRINTABLE_AND_LINES = "\t\n\r" + PRINTABLE
_WINDOW_BYTES = 1 << 20
# High bytes 0xD8-0xDF (surrogates) move to the private-use page 0xE0, so that every two bytes decode
# to exactly one character; no printable character has such a high byte.
UTF16_SURROGATE_HIGH_BYTES = bytes.maketrans(bytes(range(0xD8, 0xE0)), b"\xe0" * 8)


@functools.lru_cache(maxsize=32)
def _text_run(characters: str, min_chars: int) -> re.Pattern[str]:
    return re.compile(f"[{re.escape(characters)}]{{{max(1, min_chars)},}}")


@functools.lru_cache(maxsize=32)
def _byte_run(min_chars: int) -> re.Pattern[bytes]:
    return re.compile(rb"[\x20-\x7e]{%d,}" % max(1, min_chars))


def ascii_runs(blob: bytes, *, min_chars: int) -> Iterator[tuple[int, str]]:
    """``(offset, text)`` of every longest run of at least ``min_chars`` bytes 0x20-0x7E."""
    for match in _byte_run(min_chars).finditer(blob):
        yield match.start(), match.group().decode("ascii")


def utf16le_runs(
    blob: bytes, *, min_chars: int, start: int = 0, characters: str = PRINTABLE
) -> Iterator[tuple[int, str]]:
    """``(offset, text)`` of every longest run of ``characters`` in the two-byte units from ``start`` on.

    The units are decoded one window at a time; a run that reaches the end of a window starts the next one.
    """
    pattern = _text_run(characters, min_chars)
    window = _WINDOW_BYTES
    end = start + (len(blob) - start) // 2 * 2
    while start < end:
        units = bytearray(blob[start : min(end, start + window)])
        units[1::2] = units[1::2].translate(UTF16_SURROGATE_HIGH_BYTES)
        text = units.decode("utf-16-le")
        if start + len(units) < end:
            text = text.rstrip(characters)
            if not text:
                window *= 2
                continue
        for match in pattern.finditer(text):
            yield start + 2 * match.start(), match.group()
        # The last window has no text left behind it, also when it ends in a run.
        start = start + 2 * len(text) if start + len(units) < end else end
        window = _WINDOW_BYTES
