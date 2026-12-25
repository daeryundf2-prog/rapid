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
* :func:`markdown_lines` keeps the line breaks of a note inside one table cell (``<br>``).
* :func:`markdown_prose` is such a text as a paragraph of its own; it starts no
  heading, list, quote or table.

All of them show a direction control such as U+202E as ``[U+202E]``.

:func:`inline_segments` is the matching reader the exporters use. Tables are written with
:func:`markdown_table` and read back by :func:`markdown_blocks`, so every export lays out the
same rows.
"""

from __future__ import annotations

import io
import re
import string
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .evidence_text import (
    INVALID_UNICODE_FIELD,
    is_invalid_unicode,
    plain_text,
    visible_direction,
)

ASCII_PUNCTUATION = frozenset(string.punctuation)
# WHY: a character is escaped only where CommonMark (https://spec.commonmark.org/0.31.2/) gives it a meaning, so
# ordinary evidence text stays readable in the .md file. "_" and "~" mean emphasis only at a word edge or doubled.
_INLINE_MARKUP = re.compile(
    r"[`*]|\\(?=[!-/:-@\[-`{-~]|\n|\Z)|<(?=[A-Za-z/!?])|&(?=#?[A-Za-z0-9]+;)"
    r"|_(?![^\W_])|(?<![^\W_])_|~(?=~)|(?<=~)~"
)
_LINK_CLOSE = re.compile(r"\][(\[:]")
_BLOCK_START = re.compile(r"\d+(?=[.)])|(?=[#>|+-])")
_LINE_END = re.compile(r"\r\n|\r|\n")
# Code spans are one line; control characters are shown as Unicode control
# pictures (U+2400 block) instead of breaking the line or vanishing.
CONTROL_PICTURES = {code: 0x2400 + code for code in range(0x20)} | {0x7F: 0x2421}


def markdown_code(value: object) -> str:
    text = visible_direction(str(value).translate(CONTROL_PICTURES))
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
    text = _INLINE_MARKUP.sub(r"\\\g<0>", visible_direction(str(value)))
    return text.replace("[", "\\[") if _LINK_CLOSE.search(text) else text


def markdown_line(value: object) -> str:
    """:func:`markdown_text` for a value that must stay on its line: control characters show as pictures."""
    return markdown_text(str(value).translate(CONTROL_PICTURES))


LINE_BREAK = "<br>"


def markdown_lines(value: object) -> str:
    """The lines of ``value`` as one inline text; an empty line at either end is dropped."""
    return LINE_BREAK.join(markdown_text(line) for line in _LINE_END.split(str(value).strip()))


def markdown_prose(value: object) -> str:
    """:func:`markdown_lines` as a paragraph of its own; the text cannot start a heading, a list, a quote or a table."""
    text = markdown_lines(value)
    start = _BLOCK_START.match(text)
    return f"{start[0]}\\{text[start.end():]}" if start else text


def inline_segments(value: str) -> list[tuple[str, str]]:
    """``(kind, text)`` runs of one markdown line: ``text``, ``code``, ``strong`` or ``break``.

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
        if value.startswith(LINE_BREAK, index):
            flush()
            segments.append(("break", "\n"))
            index += len(LINE_BREAK)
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


@dataclass(frozen=True, slots=True)
class MarkdownTable:
    """A pipe table: inline-markdown cells, every row as wide as the widest one."""

    header: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]


def markdown_table(header: Iterable[str], rows: Iterable[Iterable[str]]) -> list[str]:
    """Pipe-table lines of already encoded cells (:func:`markdown_code`, :func:`markdown_text`)."""
    titles = list(header)
    return [_table_row(titles), "|" + "---|" * len(titles), *(_table_row(row) for row in rows)]


def table_cell(encoded: str) -> str:
    """One cell: a pipe is escaped (GFM) and a line break shown as a pilcrow, so the row stays whole."""
    return re.sub(r"\r\n|\r|\n", " ¶ ", encoded).replace("|", "\\|")


def _table_row(cells: Iterable[str]) -> str:
    return "| " + " | ".join(table_cell(cell) for cell in cells) + " |"


_TABLE_RULE = re.compile(r"\|(?:\s*:?-+:?\s*\|)+")
_CELL_BREAK = re.compile(r"(?<!\\)\|")


def markdown_blocks(markdown: str) -> Iterator[str | MarkdownTable]:
    """The lines of a report, each pipe table joined into one :class:`MarkdownTable`.

    Only CR, LF and CRLF delimit lines: a Unicode separator in an evidence filename stays inside
    its field. Lines inside a code fence are never read as a table."""
    lines = [line.rstrip("\n") for line in io.StringIO(markdown, newline=None)]
    index = 0
    fenced = False
    while index < len(lines):
        stripped = lines[index].strip()
        if stripped.startswith("```"):
            fenced = not fenced
        if (
            not fenced
            and _is_table_line(stripped)
            and index + 1 < len(lines)
            and _TABLE_RULE.fullmatch(lines[index + 1].strip())
        ):
            end = index + 2
            while end < len(lines) and _is_table_line(lines[end].strip()):
                end += 1
            yield _parse_table([lines[index], *lines[index + 2 : end]])
            index = end
            continue
        yield lines[index]
        index += 1


def _is_table_line(stripped: str) -> bool:
    return len(stripped) > 1 and stripped.startswith("|") and stripped.endswith("|")


def _parse_table(lines: list[str]) -> MarkdownTable:
    rows = [
        [cell.strip().replace("\\|", "|") for cell in _CELL_BREAK.split(line.strip()[1:-1])]
        for line in lines
    ]
    width = max(len(row) for row in rows)
    header, *body = (tuple(row + [""] * (width - len(row))) for row in rows)
    return MarkdownTable(header, tuple(body))
