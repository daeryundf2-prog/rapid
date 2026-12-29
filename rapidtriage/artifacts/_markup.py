"""Remove HTML/XML tags without losing text between angle brackets."""

from __future__ import annotations

import html
import re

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


_INLINE_TAGS = frozenset(
    ["a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "del", "em", "font", "i", "ins", "kbd", "mark", "s", "small", "span", "strike", "strong", "sub", "sup", "u", "var", "wbr"]
)
# WHY: the HTML specification (13.2.5.6, tag open state) starts a tag only at a letter, "/", "!" or "?"; any other "<" is
# text of the evidence, and so is an address in angle brackets, whose "@" no tag name holds.
_TAG_START = re.compile(r"<(?:(?P<close>/?)(?P<name>[A-Za-z][\w:.-]*)(?=[\s/>\"'])|[/!?])")
# WHY: the HTML specification (13.2.5.36, attribute value state) ends no tag inside a quoted value. A quote that does not end
# before a space, "/" or ">" is a slip of the writer, and reading on to the next one would lose the text of the evidence between.
_TAG_END = re.compile(r">|=\s*(?:\"[^\"]*\"|'[^']*')(?=[\s/>])")
_COMMENT_END = re.compile(r"--!?>")
_RAW_END = {name: re.compile(rf"</{name}\b[^<>]*>", re.IGNORECASE) for name in ("script", "style")}


def _tag_end(text: str, position: int) -> int:
    """The end of the tag whose name ends at ``position``; the caller knows that a ``>`` follows."""
    search = position
    while found := _TAG_END.search(text, search):
        search = found.end()
        if found[0] == ">":
            return search
    return text.index(">", position) + 1


def strip_html_tags(text: str) -> str:
    """The text a page of HTML shows, character references (``&#50504;``, ``&nbsp;``) read: a space for each tag, script
    and style sheet, and nothing for a comment or an inline tag, which do not break a word."""
    kept: list[str] = []
    position = 0
    last = text.rfind(">")
    endless: set[str] = set()
    while (tag := _TAG_START.search(text, position)) and tag.start() < last:
        name = (tag["name"] or "").lower()
        comment = text.startswith("<!--", tag.start()) and "!--" not in endless
        if comment and (end := _COMMENT_END.search(text, tag.start() + 2)):
            after = end.end()
        else:
            if comment:
                endless.add("!--")
            after = _tag_end(text, tag.end())
            comment = False
        if name in _RAW_END and not tag["close"] and text[after - 2] != "/" and name not in endless:
            if end := _RAW_END[name].search(text, after):
                after = end.end()
            else:
                endless.add(name)
        kept.append(text[position : tag.start()])
        if not comment and name not in _INLINE_TAGS:
            kept.append(" ")
        position = after
    kept.append(text[position:])
    return html.unescape("".join(kept))


def strip_certain_tags(text: str) -> tuple[str, bool]:
    """``(text, whether it held a tag)`` for a source that does not say whether it is markup or plain text.

    A tag is replaced by a space when it is certain: it has a quoted attribute, it is self-closing, the text
    holds both its start and its end tag, or it is one of ``_LONE_TAGS`` (tags that need no end tag, or that a
    cut fragment often holds without one). Everything else stays verbatim: ``a < 5 and b > 3``, ``<b and c>``,
    an address in angle brackets, Slack's ``<https://host|label>`` and ``<@U123>``.

    A link keeps its target in Slack's form: ``<a href="https://host">label</a>`` becomes ``<https://host|label>``,
    and ``<https://host>`` when the label is the target itself.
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
    pieces: list[str] = []
    target, label_start = "", 0
    position = 0

    def end_link() -> None:
        nonlocal target
        if target:
            label = " ".join("".join(pieces[label_start:]).split())
            del pieces[label_start:]
            same = not label or html.unescape(label) == html.unescape(target)
            pieces.append(f"<{target}>" if same else f"<{target}|{label}>")
            target = ""

    for match in _TAG_RE.finditer(text):
        name = (match["name"] or "").lower()
        attributes = _ATTRIBUTE_RE.findall(match["attributes"] or "")
        if name:
            if any(not value and key.lower() not in _FLAG_ATTRIBUTES for key, value in attributes):
                continue
            quoted = '"' in match["attributes"] or "'" in match["attributes"]
            if not match["empty"] and not quoted and name not in certain:
                continue
        found = True
        pieces.append(text[position : match.start()])
        position = match.end()
        if name != "a":
            pieces.append(" ")
            continue
        end_link()
        if not match["close"]:
            values = (value.split("=", 1)[1].strip().strip("\"'").strip() for key, value in attributes if key.lower() == "href" and value)
            target = " ".join(next(values, "").split())
            label_start = len(pieces)
    if target:
        # WHY: a link that evidence cut before its end tag has no label; the text behind it may be the rest of the message.
        pieces.insert(label_start, f"<{target}> ")
    pieces.append(text[position:])
    return "".join(pieces), found
