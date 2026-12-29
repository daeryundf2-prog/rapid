"""Evidence text in the case report: one field stays one field, and reads back verbatim as CommonMark."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from rapidtriage.core.bundle.reviewer_html import render_reviewer_html
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.report_document import read_report
from rapidtriage.core.report_docx import write_report_docx
from rapidtriage.core.report_html import render_report_html
from rapidtriage.core.report_markdown import (
    inline_segments,
    markdown_code,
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


@pytest.mark.parametrize("start", ["\r", "\r\n", "\n\u3000", "\n\xa0", "\n\x0b", "\r\u3000 "])
def test_note_lines_after_any_line_end_or_space_stay_text(start: str) -> None:
    clean, forged = (render_report_html(_report(note=note)[0]) for note in ("memo", f"memo{start}- SHA256: FORGED{start}## 7. 결론"))

    assert "FORGED" in forged
    assert (forged.count("<li>"), forged.count("<h2>")) == (clean.count("<li>"), clean.count("<h2>"))


@pytest.mark.parametrize("write", [markdown_code, markdown_text, markdown_line])
def test_direction_controls_are_shown_instead_of_reordering_the_line(write) -> None:
    shown = "".join(text for _, text in inline_segments(write("invoice\u202efdp.exe \u2066a\u2069")))

    assert shown == "invoice[U+202E]fdp.exe [U+2066]a[U+2069]"


def test_hash_beside_a_name_with_a_direction_control_keeps_its_order(tmp_path: Path) -> None:
    name = "C:/invoice\u202efdp.exe"
    item = {"summary": name, "path": name, "note": name, "tags": [name], "evidence": {"name": name, "path": name, "hashes": {"sha256": "2d71" * 16}}}
    markdown = build_case_report_markdown(
        run_summary={}, case_payload={}, submission_manifest={"items": [item]}, metadata={"case_number": name, "title": name}
    )
    html = render_report_html(markdown)
    write_report_docx(markdown, tmp_path / "report.docx")
    with zipfile.ZipFile(tmp_path / "report.docx") as archive:
        word = "".join(archive.read(member).decode("utf-8") for member in archive.namelist() if member.endswith(".xml"))

    assert f"<code>C:/invoice[U+202E]fdp.exe</code><br />크기 기록 없음<br />SHA-256 <code>{'2d71' * 16}</code>" in html
    assert "unicode-bidi:isolate" in html
    assert "<title>C:/invoice[U+202E]fdp.exe</title>" in html
    for written in (markdown, html, word, render_reviewer_html({"items": [item]}, {})):
        assert "invoice[U+202E]fdp.exe" in written
        assert "\u202e" not in written
    assert read_report(markdown).case_number == "C:/invoice[U+202E]fdp.exe"
    assert item["path"] == name


def test_evidence_rule_is_distinct_from_a_form_blank(tmp_path: Path) -> None:
    value = "_" * 24
    markdown, _ = _report(note=value)
    html = render_report_html(markdown)
    assert f'>{value}</td>' in html
    assert '<td class="blank"></td>' in html
    write_report_docx(markdown, tmp_path / "report.docx")
    with zipfile.ZipFile(tmp_path / "report.docx") as archive:
        assert value in archive.read("word/document.xml").decode()


def test_standalone_excerpt_table_keeps_underscores() -> None:
    from rapidtriage.core.report_document import meta_line
    from rapidtriage.core.report_sections import fact_table

    value = "_" * 24
    lines = [meta_line(title="T", case_number="", report_id=""), ""] + fact_table([("본문 일부", markdown_text(value)), ("분석관 메모", markdown_text(value))])
    assert render_report_html("\n".join(lines)).count(value) == 2


def test_blank_rows_of_a_report_written_before_they_were_named_stay_blank() -> None:
    from rapidtriage.core.report_document import BLANK

    old = f'<!-- rapid-report {{"title": "T"}} -->\n\n| 항목 | 내용 |\n| --- | --- |\n| 감정인 | {BLANK} |\n'
    assert '<td class="blank"></td>' in render_report_html(old)
