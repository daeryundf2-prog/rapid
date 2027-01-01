"""Where a tag of stored HTML ends."""

from __future__ import annotations

import re

# WHY: evidence: mail programs also write an opening quote without its end. The text up to the next quote is then text of the
# mail, so a quoted value counts only when it holds no "<" and a space, "/" or ">" follows it.
_QUOTED = r"""\s*(?:"[^"<]*"|'[^'<]*')(?=[\s/>])"""
TAG_REST = rf"(?:[^>\"']*>|[^>=]*(?:=(?:{_QUOTED}|(?!{_QUOTED}))[^>=]*){{0,64}}>|[^>]*>)"
"""Pattern of the rest of a tag, up to the ">" that ends it: not one inside a quoted attribute (``title="5 > 1"``)."""


def replace_tags(pattern: re.Pattern[str], shown: str, text: str) -> str:
    """``text`` with ``shown`` for each tag of ``pattern``, which ends with :data:`TAG_REST`."""
    # WHY: format: a tag ends with ">", so none starts behind the last one; looking for its end there reads the rest of a damaged
    # mail again for every "<".
    end = text.rfind(">") + 1
    return pattern.sub(shown, text[:end]) + text[end:]
