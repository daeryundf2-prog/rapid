"""Read the whole records that stand before the break of a cut or damaged JSON export."""

from __future__ import annotations

import json
import re

# WHY: marks every object that a cut JSON evidence file left open; no row may be made of such a half record.
CUT_MARK = "\0cut"
_EVENT_RE = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*(?:"|\\?\Z)|[\[\]{},]', re.DOTALL)


def json_until_break(text: str, errors: list[str]) -> object | None:
    """The document ``text``; a damaged one adds its reason to ``errors`` and gives what can be read before it.

    Objects that the break left open hold the member ``CUT_MARK``. Blank text is no damage and gives None.
    """
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        if text.strip():
            errors.append(f"json: {exc}")
        readable = text[: exc.pos]
    except RecursionError:
        errors.append("json: nested too deeply")
        return None
    except ValueError as exc:
        # WHY: the JSON format has no length limit for numbers; Python refuses one of more than 4,300 digits.
        errors.append(f"json: {exc}")
        return None
    try:
        return _closed_prefix(readable)
    except (RecursionError, ValueError):
        return None


def _closed_prefix(text: str) -> object | None:
    """``text``, the readable start of a document, up to its last whole member or element, with every bracket closed."""
    opened: list[str] = []
    end = 0
    for match in _EVENT_RE.finditer(text):
        event = match[0]
        if event in ("[", "{"):
            opened.append(event)
            end = match.end()
        elif event in ("]", "}"):
            opened.pop()
            end = match.end()
        elif event == ",":
            end = match.start()
    if not end:
        return None
    closing = []
    fresh = text[end - 1] == "{"
    for bracket in reversed(opened):
        closing.append("]" if bracket == "[" else ("" if fresh else ",") + json.dumps(CUT_MARK) + ":true}")
        fresh = False
    return json.loads(text[:end] + "".join(closing))
