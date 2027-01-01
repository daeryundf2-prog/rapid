"""HTML export of a report: one self-contained page that prints on A4 with the report's header and footer."""

from __future__ import annotations

import base64
import html
import re
from collections.abc import Iterable

from .report_document import (
    BLANK_TEXT,
    Block,
    Bullet,
    Heading,
    Image,
    ReportDocument,
    Table,
    plain_text,
    read_report,
)
from .report_markdown import inline_segments

# WHY: Segoe UI before Malgun Gothic, which draws the backslash of an evidence path as a won sign.
_STYLE = """
:root{color-scheme:light}
body{margin:0;background:#fff;color:#1a1f24;font:10.5pt/1.7 Pretendard,"Segoe UI","Malgun Gothic","Apple SD Gothic Neo","Noto Sans KR",sans-serif;word-break:keep-all;overflow-wrap:anywhere}
main{max-width:178mm;margin:14mm auto 24mm;padding:0 6mm}
h1{margin:0 0 5mm;font-size:21pt;line-height:1.3;font-weight:700}
h2{margin:11mm 0 3mm;padding-bottom:1.5mm;border-bottom:1.5px solid #1a1f24;font-size:14pt;line-height:1.35}
h3{margin:7mm 0 2.5mm;font-size:11.5pt}
h4{margin:6mm 0 2mm;font-size:11pt}
h1,h2,h3,h4{break-after:avoid}
p{margin:0 0 2.5mm}
.hint{color:#6a737c}
ul{margin:0 0 3mm;padding-left:5mm}
li{margin:.6mm 0}
table{width:100%;margin:0 0 4mm;border-collapse:collapse;font-size:9.5pt;line-height:1.6}
thead{display:table-header-group}
tr{break-inside:avoid}
th,td{padding:1.4mm 2mm;border-bottom:1px solid #d5dade;text-align:left;vertical-align:top}
thead th{background:#eef1f3;border-bottom:1px solid #9aa4ad;font-weight:600}
.facts{border-top:1px solid #9aa4ad}
.facts th{width:32mm;color:#4b555e;font-weight:600}
.blank{height:1.7em}
.short{white-space:nowrap}
code{font:inherit;unicode-bidi:isolate}
pre{white-space:pre-wrap;font-size:9pt}
figure{margin:0 0 4mm;break-inside:avoid}
figure img{max-width:80mm;max-height:70mm;border:1px solid #d5dade}
figcaption{color:#6a737c;font-size:9pt}
@media print{main{max-width:none;margin:0;padding:0}}
"""

_SHORT_CELL = 20


def report_export_csp() -> str:
    return "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


def render_report_html(markdown: str) -> str:
    report = read_report(markdown)
    return "\n".join(
        [
            *page_head(report.title, _page_rule(report)),
            *_block_lines(report.blocks),
            "</main></body></html>",
            "",
        ]
    )


def page_head(title: str, extra_style: str = "") -> list[str]:
    """The lines before the content of a page that loads nothing and runs nothing; ``</main></body></html>`` closes it."""
    return [
        "<!doctype html>",
        '<html lang="ko">',
        "<head>",
        '<meta charset="utf-8" />',
        '<meta name="viewport" content="width=device-width, initial-scale=1" />',
        '<meta name="referrer" content="no-referrer" />',
        f'<meta http-equiv="Content-Security-Policy" content="{html.escape(report_export_csp(), quote=True)}" />',
        f"<title>{html.escape(title)}</title>",
        f"<style>{_STYLE}{extra_style}</style>",
        "</head>",
        "<body><main>",
    ]


def _page_rule(report: ReportDocument) -> str:
    """Header and footer of the printed page; ``counter(pages)`` needs a browser that draws margin boxes."""
    case = f"사건번호 {report.case_number}" if report.case_number else ""
    number = f"보고서 번호 {report.report_id}" if report.report_id else ""
    font = "font:8pt Pretendard,'Segoe UI','Malgun Gothic',sans-serif;color:#6a737c"
    return (
        "@page{size:A4;margin:22mm 18mm 20mm;"
        f"@top-left{{content:{_css_string(report.title)};{font}}}@top-right{{content:{_css_string(case)};{font}}}"
        f"@bottom-left{{content:{_css_string(number)};{font}}}"
        f'@bottom-right{{content:counter(page) " / " counter(pages);{font}}}}}'
    )


def _css_string(text: str) -> str:
    """``text`` as a CSS string that cannot leave the string, the rule or the ``<style>`` element."""
    return '"' + re.sub(r"[^\w .,()\[\]-]", lambda match: f"\\{ord(match[0]):x} ", text) + '"'


def _block_lines(blocks: Iterable[Block]) -> list[str]:
    lines: list[str] = []
    depth = 0
    for block in blocks:
        wanted = block.depth + 1 if isinstance(block, Bullet) else 0
        while depth < wanted:
            lines.append("<ul>")
            depth += 1
        while depth > wanted:
            lines.append("</ul>")
            depth -= 1
        lines.extend(_lines_of(block))
    lines.extend("</ul>" for _level in range(depth))
    return lines


def _lines_of(block: Block) -> list[str]:
    if isinstance(block, Heading):
        return [f"<h{block.level}>{html.escape(plain_text(block.text))}</h{block.level}>"]
    if isinstance(block, Bullet):
        return [f"<li>{_inline(block.text)}</li>"]
    if isinstance(block, Table):
        return _table_lines(block)
    if isinstance(block, Image):
        data = base64.b64encode(block.jpeg).decode("ascii")
        alt = html.escape(block.alt, quote=True)
        return [f'<figure><img src="data:image/jpeg;base64,{data}" alt="{alt}" /><figcaption>{alt}</figcaption></figure>']
    if block.kind == "code":
        return [f"<pre><code>{html.escape(block.text)}</code></pre>"]
    return [f"<p>{_inline(block.text)}</p>" if block.kind == "body" else f'<p class="hint">{_inline(block.text)}</p>']


def _table_lines(table: Table) -> list[str]:
    if table.is_facts:
        return [
            '<table class="facts"><tbody>',
            *(f'<tr><th scope="row">{_inline(label)}</th>{_value_cell(value)}</tr>' for label, value in table.rows),
            "</tbody></table>",
        ]
    head = "".join(f'<th scope="col" class="short">{_inline(cell)}</th>' for cell in table.header)
    return [
        f"<table><thead><tr>{head}</tr></thead><tbody>",
        *("<tr>" + "".join(_value_cell(cell) for cell in row) + "</tr>" for row in table.rows),
        "</tbody></table>",
    ]


def _value_cell(value: str) -> str:
    text = plain_text(value)
    if text == BLANK_TEXT:
        return '<td class="blank"></td>'
    return f'<td class="short">{_inline(value)}</td>' if len(text) <= _SHORT_CELL else f"<td>{_inline(value)}</td>"


def _inline(value: str) -> str:
    return "".join(
        "<br />" if kind == "break" else html.escape(text) if kind == "text" else f"<{kind}>{html.escape(text)}</{kind}>"
        for kind, text in inline_segments(value)
    )
