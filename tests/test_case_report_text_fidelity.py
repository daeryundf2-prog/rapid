"""Evidence text in the case report: one field stays one field, and reads back verbatim as CommonMark."""

from __future__ import annotations

import pytest

from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.report_html import render_report_html
from rapidtriage.core.report_markdown import (
    inline_segments,
    markdown_line,
    markdown_text,
)
from rapidtriage.core.report_number_check import check_report_numbers

MarkdownIt = pytest.importorskip("markdown_it").MarkdownIt

FORGED = "memo\n## 7. 결론 및 의견\n\n- 검토 항목 수: 99\n1. forged\n> quote"


def _report(**values: str) -> tuple[str, dict[str, object]]:
    item = {
        "bookmark_id": "B-1", "summary": values.get("summary", "s"), "tags": [values.get("tag", "t")], "note": values.get("note", ""),
        "review": {"status": "relevant", "include_in_report": True}, "reference": {"command": "indicators"},
        "snapshot": {"timestamp": values.get("timestamp", "2026-01-01T00:00:00Z")},
        "evidence": {"name": "a", "path": "C:/a", "size": 1, "hashes": {"sha256": "ab"}},
    }
    case = {"case_id": "C-1", "bookmarks": [item], "summary": {"bookmark_count": 1, "report_item_count": 1}}
    manifest = {"items": [item], "summary": {"hashed_item_count": 1, "skipped_count": 0}, "skipped": [{"path": "p", "reason": values.get("reason", "r")}]}
    return build_case_report_markdown(run_summary={}, case_payload=case, submission_manifest=manifest), {"case": case, "manifest": manifest}


def _headings(markdown: str) -> list[str]:
    tokens = MarkdownIt("commonmark").parse(markdown)
    return [tokens[index + 1].content for index, token in enumerate(tokens) if token.type == "heading_open"]


@pytest.mark.parametrize("field", ["summary", "tag", "note", "timestamp", "reason"])
def test_evidence_text_adds_no_heading_and_no_count(field: str) -> None:
    clean, _ = _report()
    forged, records = _report(**{field: FORGED})

    assert len(_headings(forged)) == len(_headings(clean))
    assert render_report_html(forged).count("<h2>") == render_report_html(clean).count("<h2>")
    assert "99" in forged
    assert check_report_numbers(forged, {**records, "run_summary": {}})["verdict"] == "passed"


@pytest.mark.parametrize(
    "value",
    ["<img src=x>.jpg", "a <!-- b --> c", "R&amp;D &lt; &#65;", "[link](http://x/)", "![i](u) [a][b]", "__init__.py", "_a_ b_c_d", "~~x~~", "a*b`c\\d", "x < y & z", "https://a.b/?q=1&copy=2"],
)
def test_text_survives_a_commonmark_reader(value: str) -> None:
    [paragraph] = [token for token in MarkdownIt("gfm-like", {"linkify": False}).parse(f"- 항목: {markdown_text(value)}") if token.type == "inline"]

    assert {child.type for child in paragraph.children} <= {"text", "text_special"}
    assert "".join(child.content for child in paragraph.children) == f"항목: {value}"
    assert "".join(text for _, text in inline_segments(markdown_text(value))) == value


def test_line_breaks_of_a_one_line_field_stay_visible() -> None:
    assert markdown_line("a\r\nb\x00") == "a␍␊b␀"


def test_number_check_counts_lines_as_the_report_writes_them() -> None:
    markdown, records = _report(summary="a\u2028b\x85c")
    records["case"]["summary"]["report_item_count"] = 2

    result = check_report_numbers(markdown + "\n- 보고서 포함 후보 수: 7", {**records, "run_summary": {}})

    assert f"line {markdown.count(chr(10)) + 2}: 보고서 포함 후보 수 says 7" in result["mismatches"][-1]
