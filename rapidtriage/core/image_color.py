"""Coarse colour check beside the pHash (media-image ``details.color_signature``).

The pHash (``artifacts.media.average_hash``) is brightness-only: a blue and a red copy of one
gradient share it. ``color_signature`` is the mean R, G, B of the image's 2×2 quadrants as 24 hex
digits (``rgb-mean-2x2``, written by media-image-v6); two images only count as the same picture
when every component is within ``COLOR_MATCH_TOLERANCE``. Rows parsed before v6 have none, and
their pHash matches stay "유사(검증 필요)".
"""

from __future__ import annotations

COLOR_SIGNATURE_LENGTH = 24
# Largest per-component difference (0–255) that still reads as the same colours (re-encodes,
# resizes and mild colour correction stay well inside it; a hue swap does not).
COLOR_MATCH_TOLERANCE = 48
_HEX = frozenset("0123456789abcdef")


def parse_color_signature(value: object) -> str:
    """The signature in lower case, or "" when absent or malformed."""
    text = value.strip().lower() if isinstance(value, str) else ""
    if len(text) != COLOR_SIGNATURE_LENGTH or not set(text) <= _HEX:
        return ""
    return text


def colors_agree(a: str, b: str) -> bool | None:
    """Same coarse colours; None when either signature is unknown."""
    if not a or not b:
        return None
    return all(
        abs(int(a[i : i + 2], 16) - int(b[i : i + 2], 16)) <= COLOR_MATCH_TOLERANCE
        for i in range(0, COLOR_SIGNATURE_LENGTH, 2)
    )
