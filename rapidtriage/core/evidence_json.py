"""JSON of evidence files, whose numbers can be longer than Python converts."""

from __future__ import annotations

import json


def _whole_number(digits: str) -> int | str:
    try:
        return int(digits)
    except ValueError:
        return digits


def decimal_number(text: str) -> int | None:
    """The number that evidence text of nothing but digits writes; None for other text and for one too long to convert."""
    try:
        return int(text) if text.isdigit() else None
    except ValueError:
        return None


# WHY: the JSON format has no length limit for numbers; Python refuses to convert one of more than 4,300 digits, and one
# such value must not cost the rest of the evidence record. It stays as the digits that the file holds.
_DECODER = json.JSONDecoder()
_LONG_NUMBER_DECODER = json.JSONDecoder(parse_int=_whole_number)


def evidence_json(text: str | bytes) -> object:
    """``json.loads(text)`` where an integer that Python does not convert is its text.

    Raises ``JSONDecodeError`` or ``UnicodeDecodeError`` (both ``ValueError``) and ``RecursionError``."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise
    except ValueError:
        return json.loads(text, parse_int=_whole_number)


def evidence_json_value(text: str, position: int = 0) -> tuple[object, int]:
    """The JSON value that starts at ``position`` and the position behind it, numbers as in :func:`evidence_json`."""
    try:
        return _DECODER.raw_decode(text, position)
    except json.JSONDecodeError:
        raise
    except ValueError:
        return _LONG_NUMBER_DECODER.raw_decode(text, position)
