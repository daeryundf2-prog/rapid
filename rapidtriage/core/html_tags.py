"""Where a tag of stored HTML ends."""

from __future__ import annotations

# WHY: evidence: mail programs also write an opening quote without its end. The text up to the next quote is then text of the
# mail, so a quoted value counts only when it holds no "<" and a space, "/" or ">" follows it.
_QUOTED = r"""\s*(?:"[^"<]*"|'[^'<]*')(?=[\s/>])"""
TAG_REST = rf"(?:[^>\"']*>|[^>=]*(?:=(?:{_QUOTED}|(?!{_QUOTED}))[^>=]*){{0,64}}>|[^>]*>)"
"""Pattern of the rest of a tag, up to the ">" that ends it: not one inside a quoted attribute (``title="5 > 1"``)."""
