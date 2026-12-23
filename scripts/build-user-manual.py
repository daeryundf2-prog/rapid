#!/usr/bin/env python3
"""Build the packaged HTML copy of the Korean user manual.

``docs/rapidtriage-user-guide-ko.md`` is the only source. The output is one file
with its stylesheet inline and no script, image, font or link to another file,
so the app serves it offline at ``/manual`` and it also opens from disk.

Only the Markdown the manual uses is supported: headings, paragraphs, ``-`` and
``1.`` lists, tables, fenced code, ``>`` notes, **bold**, `code` and links to
its own headings. Anything else stops the build instead of being dropped.

Usage:
    python scripts/build-user-manual.py          # write the HTML
    python scripts/build-user-manual.py --check  # exit 1 when it is out of date
"""

from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8")

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE_PATH = REPO_ROOT / "docs" / "rapidtriage-user-guide-ko.md"
MANUAL_PATH = REPO_ROOT / "rapidtriage" / "web" / "static" / "manual-ko.html"

STYLE = """
:root { color-scheme: light dark; --text: #1b1f24; --muted: #57606a; --line: #d0d7de; --soft: #f3f5f7; --page: #ffffff; --link: #0a58ca; }
@media (prefers-color-scheme: dark) { :root { --text: #e6e8eb; --muted: #a0a8b1; --line: #3a424c; --soft: #232930; --page: #15191e; --link: #8ab4ff; } }
body { margin: 0; background: var(--page); color: var(--text); font: 16px/1.7 "Pretendard", "Malgun Gothic", "Apple SD Gothic Neo", sans-serif; word-break: keep-all; overflow-wrap: anywhere; }
main { max-width: 46rem; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
h1 { font-size: 1.8rem; line-height: 1.3; }
h2 { margin-top: 2.6rem; padding-top: .8rem; border-top: 1px solid var(--line); font-size: 1.35rem; }
h3 { margin-top: 1.8rem; font-size: 1.08rem; }
a { color: var(--link); }
nav ol { columns: 2; padding-left: 1.4rem; }
code, pre { font-family: "D2Coding", Consolas, monospace; font-size: .92em; }
code { background: var(--soft); padding: .08em .35em; border-radius: 4px; }
pre { background: var(--soft); padding: .8rem 1rem; border-radius: 6px; white-space: pre-wrap; }
pre code { background: none; padding: 0; }
blockquote { margin: 1rem 0; padding: .3rem 1rem; border-left: 4px solid var(--line); background: var(--soft); }
.table { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: .45rem .6rem; border: 1px solid var(--line); text-align: left; vertical-align: top; }
th { background: var(--soft); }
@media (max-width: 40rem) { nav ol { columns: 1; } }
@media print { nav { display: none; } main { max-width: none; padding: 0; } h2, h3 { break-after: avoid; } }
"""

_HEADING = re.compile(r"(#{1,3}) (.+)")
_BULLET = re.compile(r"- (.+)")
_NUMBERED = re.compile(r"\d+\. (.+)")
_TABLE_RULE = re.compile(r"\|(?:\s*:?-+:?\s*\|)+")
_UNSUPPORTED = re.compile(r"#{4,} |!\[|<[A-Za-z/!]|\*\*\*|(?:\* |\+ )")
_INLINE = re.compile(r"`([^`]+)`|\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)]+)\)")


class ManualError(ValueError):
    """The manual uses Markdown this builder does not render."""


def heading_id(text: str) -> str:
    """The anchor GitHub gives the heading, so one link works in the Markdown and in the HTML."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def render_inline(text: str, anchors: set[str]) -> str:
    out: list[str] = []
    position = 0
    for match in _INLINE.finditer(text):
        out.append(_plain(text[position : match.start()]))
        code, bold, label, target = match.groups()
        if code is not None:
            out.append(f"<code>{html.escape(code)}</code>")
        elif bold is not None:
            out.append(f"<strong>{html.escape(bold)}</strong>")
        else:
            if not target.startswith("#") or target[1:] not in anchors:
                raise ManualError(f"the manual may only link to its own headings: {target}")
            out.append(f'<a href="{html.escape(target)}">{html.escape(label)}</a>')
        position = match.end()
    out.append(_plain(text[position:]))
    return "".join(out)


def _plain(text: str) -> str:
    if "`" in text or "**" in text or "](" in text:
        raise ManualError(f"unclosed Markdown: {text}")
    return html.escape(text)


def _cells(line: str) -> list[str]:
    if not line.endswith("|"):
        raise ManualError(f"table row without a closing bar: {line}")
    return [cell.strip() for cell in line[1:-1].split("|")]


def _table(rows: list[str], anchors: set[str]) -> str:
    if len(rows) < 3 or not _TABLE_RULE.fullmatch(rows[1]):
        raise ManualError(f"table without a header: {rows[0]}")
    header = _cells(rows[0])
    parts = ["".join(f'<th scope="col">{render_inline(cell, anchors)}</th>' for cell in header)]
    for row in rows[2:]:
        cells = _cells(row)
        if len(cells) != len(header):
            raise ManualError(f"table row with {len(cells)} cells, expected {len(header)}: {row}")
        parts.append("".join(f"<td>{render_inline(cell, anchors)}</td>" for cell in cells))
    body = "\n".join(f"<tr>{row}</tr>" for row in parts[1:])
    return f'<div class="table"><table>\n<thead><tr>{parts[0]}</tr></thead>\n<tbody>\n{body}\n</tbody>\n</table></div>'


def render_manual(markdown: str) -> str:
    """The whole HTML page for the manual's Markdown."""
    lines = markdown.replace("\r\n", "\n").split("\n")
    headings = [match.groups() for match in map(_HEADING.fullmatch, _outside_fences(lines)) if match]
    ids = [heading_id(text) for _, text in headings]
    if len(set(ids)) != len(ids):
        raise ManualError("two headings share one anchor")
    if not headings or len(headings[0][0]) != 1 or sum(len(level) == 1 for level, _ in headings) != 1:
        raise ManualError("the manual starts with its one level-1 heading")
    title = headings[0][1]
    anchors = set(ids)
    contents = "\n".join(
        f'<li><a href="#{heading_id(text)}">{html.escape(re.sub(r"^[0-9]+[.] ", "", text))}</a></li>'
        for level, text in headings
        if len(level) == 2
    )
    body = "\n".join(_blocks(lines, anchors))
    nav = f'<nav aria-label="차례">\n<h2 id="contents">차례</h2>\n<ol>\n{contents}\n</ol>\n</nav>'
    first_section = body.index("<h2 ") if "<h2 " in body else len(body)
    return (
        '<!doctype html>\n<html lang="ko">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{html.escape(title)}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>\n"
        f"{body[:first_section]}{nav}\n{body[first_section:]}\n</main>\n</body>\n</html>\n"
    )


def _outside_fences(lines: list[str]) -> list[str]:
    out: list[str] = []
    fenced = False
    for line in lines:
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced:
            out.append(line)
    if fenced:
        raise ManualError("code block without an end")
    return out


def _blocks(lines: list[str], anchors: set[str]) -> list[str]:
    out: list[str] = []
    index = 0

    def take(accepts) -> list[str]:
        nonlocal index
        start = index
        while index < len(lines) and accepts(lines[index]):
            index += 1
        return lines[start:index]

    while index < len(lines):
        line = lines[index]
        if not line.strip():
            index += 1
        elif line.startswith("```"):
            index += 1
            code = take(lambda text: not text.startswith("```"))
            index += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
        elif match := _HEADING.fullmatch(line):
            level, text = len(match.group(1)), match.group(2)
            out.append(f'<h{level} id="{heading_id(text)}">{render_inline(text, anchors)}</h{level}>')
            index += 1
        elif line.startswith("|"):
            out.append(_table(take(lambda text: text.startswith("|")), anchors))
        elif line.startswith("> "):
            note = " ".join(text[2:] for text in take(lambda text: text.startswith("> ")))
            out.append(f"<blockquote><p>{render_inline(note, anchors)}</p></blockquote>")
        elif item := next((p for p in (_BULLET, _NUMBERED) if p.fullmatch(line)), None):
            tag = "ul" if item is _BULLET else "ol"
            entries = [item.fullmatch(text).group(1) for text in take(lambda text: item.fullmatch(text) is not None)]
            rows = "\n".join(f"<li>{render_inline(entry, anchors)}</li>" for entry in entries)
            out.append(f"<{tag}>\n{rows}\n</{tag}>")
        elif _UNSUPPORTED.match(line) or line[0].isspace():
            raise ManualError(f"Markdown the manual builder does not support: {line}")
        else:
            paragraph = " ".join(take(_is_paragraph_line))
            out.append(f"<p>{render_inline(paragraph, anchors)}</p>")
    return out


def _is_paragraph_line(line: str) -> bool:
    return bool(line.strip()) and not line.startswith(("#", "|", "> ", "- ", "```")) and not _NUMBERED.fullmatch(line)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the packaged HTML copy of the Korean user manual")
    parser.add_argument("--check", action="store_true", help="write nothing; exit 1 when the HTML is out of date")
    args = parser.parse_args(argv)
    page = render_manual(SOURCE_PATH.read_text(encoding="utf-8")).encode("utf-8")
    name = MANUAL_PATH.relative_to(REPO_ROOT).as_posix()
    if args.check:
        if MANUAL_PATH.is_file() and MANUAL_PATH.read_bytes() == page:
            return 0
        print(f"{name} is out of date: run python scripts/build-user-manual.py", file=sys.stderr)
        return 1
    MANUAL_PATH.write_bytes(page)
    print(f"wrote {name} ({len(page):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
