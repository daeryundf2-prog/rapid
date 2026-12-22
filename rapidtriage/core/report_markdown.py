"""Markdown encoding of evidence values for the case reports.

The report markdown is the single source of the HTML, DOCX and PDF exports, so
a value taken from evidence (a file name, a path, a note) must survive it
verbatim: two names that differ by one backtick or asterisk must print
differently in every format. Values are therefore encoded, never pasted:

* :func:`markdown_code` writes a CommonMark code span whose backtick fence is
  longer than any backtick run inside the value (padded with a space when the
  value starts or ends with a backtick or a space), so its content is literal.
* :func:`markdown_text` backslash-escapes the inline markup characters of
  plain text (CommonMark backslash escapes).
* :func:`markdown_line` does the same for a one-line field, so a line break in
  the value cannot start a heading or a list entry of its own.
* :func:`markdown_note` keeps the lines of an analyst note and escapes what
  would make one of them a heading, a list entry or a quote.

:func:`inline_segments` is the matching reader the exporters use.
"""

from __future__ import annotations

import re
import string

from .evidence_text import INVALID_UNICODE_FIELD, is_invalid_unicode, plain_text

ASCII_PUNCTUATION = frozenset(string.punctuation)
# Code spans are one line; control characters are shown as Unicode control
# pictures (U+2400 block) instead of breaking the line or vanishing.
# WHY: a character is escaped only where CommonMark (https://spec.commonmark.org/0.31.2/) gives it a meaning, so
# ordinary evidence text stays readable in the .md file. "_" and "~" mean emphasis only at a word edge or doubled.
_INLINE_MARKUP = re.compile(
    r"[`*]|\\(?=[!-/:-@\[-`{-~]|\n|\Z)|<(?=[A-Za-z/!?])|&(?=#?[A-Za-z0-9]+;)"
    r"|_(?![^\W_])|(?<![^\W_])_|~(?=~)|(?<=~)~"
)
_LINK_CLOSE = re.compile(r"\][(\[:]")
_BLOCK_MARKUP = re.compile(r"(\n[ \t]*\d*)([#>|=~.)+-])")
CONTROL_PICTURES = {code: 0x2400 + code for code in range(0x20)} | {0x7F: 0x2421}


def markdown_code(value: object) -> str:
    text = str(value).translate(CONTROL_PICTURES)
    if not text:
        return ""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = ""
    mark = f" ({INVALID_UNICODE_FIELD})" if is_invalid_unicode(text) else ""
    text = plain_text(text)
    if text.startswith("`") or text.endswith("`") or (text.startswith(" ") and text.endswith(" ") and text.strip(" ")):
        pad = " "
    return f"{fence}{pad}{text}{pad}{fence}{mark}"


def markdown_text(value: object) -> str:
    text = _INLINE_MARKUP.sub(r"\\\g<0>", str(value))
    return text.replace("[", "\\[") if _LINK_CLOSE.search(text) else text


def markdown_line(value: object) -> str:
    """:func:`markdown_text` for a value that must stay on its line: control characters show as pictures."""
    return markdown_text(str(value).translate(CONTROL_PICTURES))


def markdown_note(value: object) -> str:
    """:func:`markdown_text` of a text that keeps its lines; none of them starts a heading, list or quote."""
    return _BLOCK_MARKUP.sub(r"\1\\\2", markdown_text(value))


def inline_segments(value: str) -> list[tuple[str, str]]:
    """``(kind, text)`` runs of one markdown line: ``text``, ``code`` or ``strong``.

    Code spans follow CommonMark (a fence closes only on a run of the same
    length; one surrounding space is stripped when both are present), backslash
    escapes apply outside code spans, and ``**...**`` marks strong text.
    """
    segments: list[tuple[str, str]] = []
    buffer: list[str] = []

    def flush() -> None:
        if buffer:
            segments.append(("text", "".join(buffer)))
            buffer.clear()

    length = len(value)
    index = 0
    while index < length:
        char = value[index]
        if char == "\\" and index + 1 < length and value[index + 1] in ASCII_PUNCTUATION:
            buffer.append(value[index + 1])
            index += 2
            continue
        if char == "`":
            run_end = index
            while run_end < length and value[run_end] == "`":
                run_end += 1
            close = find_closing_fence(value, run_end, run_end - index)
            if close is None:
                buffer.append(value[index:run_end])
                index = run_end
                continue
            content = value[run_end:close]
            if len(content) >= 2 and content[0] == " " and content[-1] == " " and content.strip(" "):
                content = content[1:-1]
            flush()
            segments.append(("code", content))
            index = close + (run_end - index)
            continue
        if value.startswith("**", index):
            close = find_strong_close(value, index + 2)
            if close is not None:
                flush()
                segments.append(("strong", unescape(value[index + 2 : close])))
                index = close + 2
                continue
        buffer.append(char)
        index += 1
    flush()
    return segments


def find_closing_fence(value: str, start: int, size: int) -> int | None:
    index = start
    while index < len(value):
        if value[index] != "`":
            index += 1
            continue
        run_end = index
        while run_end < len(value) and value[run_end] == "`":
            run_end += 1
        if run_end - index == size:
            return index
        index = run_end
    return None


def find_strong_close(value: str, start: int) -> int | None:
    index = start
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            index += 2
            continue
        if char == "`":
            return None
        if char == "*":
            return index if value.startswith("**", index) and index > start else None
        index += 1
    return None


def unescape(value: str) -> str:
    return re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", value)
