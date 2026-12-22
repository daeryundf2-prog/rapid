"""Remove HTML/XML tags without losing text between angle brackets."""

from __future__ import annotations

import re

# WHY: the HTML specification (13.2.5.6, tag open state) starts a tag only at a letter, "/", "!" or "?"; any other "<" is text.
_HTML_TAG_RE = re.compile(r"<(?=[A-Za-z/!?])[^>]+>")
_TAG_RE = re.compile(
    r"<!--(?:(?!<!--).)*?-->|<!doctype\b[^<>]*>|<\?xml\b[^<>]*>"
    r"|<(?P<close>/?)(?P<name>[A-Za-z][\w:.-]*)"
    r"(?P<attributes>(?:\s+[\w:.-]+(?:\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'<>=]+))?){0,64})\s*(?P<empty>/?)>",
    re.IGNORECASE | re.DOTALL,
)
_ATTRIBUTE_RE = re.compile(r"([\w:.-]+)(\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s\"'<>=]+))?")
_LONE_TAGS = frozenset(
    {
        "body", "br", "col", "div", "head", "hr", "html", "img", "li", "link", "meta", "ol", "span", "table",
        "tbody", "td", "th", "thead", "tr", "ul", "wbr",
    }
)
_FLAG_ATTRIBUTES = frozenset({"allowfullscreen", "autoplay", "checked", "controls", "disabled", "hidden", "itemscope", "loop", "muted"})


def strip_html_tags(text: str) -> str:
    """``text`` that is known to be HTML, with each tag replaced by a space."""
    return _HTML_TAG_RE.sub(" ", text)


def strip_certain_tags(text: str) -> tuple[str, bool]:
    """``(text, whether it held a tag)`` for a source that does not say whether it is markup or plain text.

    A tag is replaced by a space when it is certain: it has a quoted attribute, it is self-closing, the text
    holds both its start and its end tag, or it is one of ``_LONE_TAGS`` (tags that need no end tag, or that a
    cut fragment often holds without one). Everything else stays verbatim: ``a < 5 and b > 3``, ``<b and c>``,
    an address in angle brackets, Slack's ``<https://host|label>`` and ``<@U123>``.
    """
    if "<" not in text or ">" not in text:
        return text, False
    opened: set[str] = set()
    closed: set[str] = set()
    for match in _TAG_RE.finditer(text):
        if match["name"]:
            (closed if match["close"] else opened).add(match["name"].lower())
    certain = _LONE_TAGS | (opened & closed)
    found = False

    def replace(match: re.Match[str]) -> str:
        nonlocal found
        if match["name"]:
            attributes = match["attributes"]
            if any(not value and key.lower() not in _FLAG_ATTRIBUTES for key, value in _ATTRIBUTE_RE.findall(attributes)):
                return match[0]
            if not match["empty"] and '"' not in attributes and "'" not in attributes and match["name"].lower() not in certain:
                return match[0]
        found = True
        return " "

    return _TAG_RE.sub(replace, text), found
