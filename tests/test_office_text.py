from pathlib import Path
from zipfile import ZipFile

import pytest

from rapidtriage.core.docs import (
    extract_document_text,
    extract_redacted_text,
    run_docs_search,
)
from rapidtriage.core.document_look import document_look, document_pane


def test_word_tracks_deletion_of_the_whole_row_outside_its_paragraphs(tmp_path: Path) -> None:
    path = tmp_path / "결재.docx"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:tbl>'
            '<w:tr><w:trPr><w:del w:id="2" w:author="Synthetic"/></w:trPr><w:tc>'
            '<w:p><w:r><w:t>승</w:t></w:r><w:r><w:t>인</w:t></w:r></w:p>'
            '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>지급</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
            '</w:tc></w:tr><w:tr><w:tc><w:p><w:r><w:t>보류</w:t></w:r></w:p></w:tc></w:tr>'
            '</w:tbl></w:body></w:document>',
        )
    assert extract_document_text(path, "docx").text == "보류\n\n승인\n\n지급"
    assert extract_redacted_text(path, "docx", include_layout=True) == ("[추적 삭제: 승인]\n[추적 삭제: 지급]\n보류", False)
    assert document_look(path, rows=4, columns=3)["lines"] == ["보류"]
    pane = document_pane(path, sheet=None, rows=4, columns=3)
    assert len(pane["blocks"][0]["rows"]) == 1
    assert "지운 글자" in pane["note"]
    assert run_docs_search(tmp_path, ["승인", "지급", "보류"], manifest={})["results"][0]["matched_keywords"] == ["승인", "지급", "보류"]


def test_powerpoint_search_reads_the_listed_parts_in_presentation_order(tmp_path: Path) -> None:
    path = tmp_path / "일정.pptx"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "ppt/presentation.xml",
            '<p:presentation xmlns:p="urn:p" xmlns:r="urn:r"><p:sldIdLst>'
            '<p:sldId id="260" r:id="r2"/><p:sldId id="258" r:id="r3"/><p:sldId id="256" r:id="r1"/>'
            '</p:sldIdLst></p:presentation>',
        )
        archive.writestr(
            "ppt/_rels/presentation.xml.rels",
            '<Relationships><Relationship Id="r1" Type="urn:r/slide" Target="slides/slide1.xml"/>'
            '<Relationship Id="r2" Type="urn:r/slide" Target="/ppt/slides/표지.xml"/>'
            '<Relationship Id="r3" Type="urn:r/slide" Target="slides/slide2.xml"/></Relationships>',
        )
        for name, text in (("slide1", "종료"), ("slide2", "진행"), ("표지", "시작")):
            archive.writestr(
                f"ppt/slides/{name}.xml",
                f'<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:sld>',
            )
    assert extract_document_text(path, "pptx").text == "시작\n\n진행\n\n종료"
    assert extract_redacted_text(path, "pptx", include_layout=True)[0].splitlines()[::3] == ["표지.xml", "slide2.xml", "slide1.xml"]
    assert document_look(path, rows=4, columns=3)["lines"] == ["시작"]
    assert run_docs_search(tmp_path, ["시작 진행 종료", "종료 진행"], manifest={})["results"][0]["matched_keywords"] == ["시작 진행 종료"]


def test_shared_cell_does_not_disappear_between_other_values(tmp_path: Path) -> None:
    from rapidtriage.core.search_index.build import extract_document_body

    path = tmp_path / "지급.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "xl/sharedStrings.xml",
            "<sst><si><t>갑</t></si><si><r><t>미</t></r><r><t>승인</t></r></si><si><t>을</t></si><si><t>지급</t></si></sst>",
        )
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>'
            '<row r="2"><c r="A2" t="s"><v>2</v></c><c r="B2" t="s"><v>1</v></c><c r="C2" t="s"><v>3</v></c></row>'
            '</sheetData></worksheet>',
        )
    result = run_docs_search(tmp_path, ["을 지급", "을 미승인 지급"], manifest={})
    assert result["results"][0]["matched_keywords"] == ["을 미승인 지급"]
    assert extract_document_body(str(path), "xlsx") == ("갑 미승인 을 미승인 지급", False)
    assert "B2: 미승인" in extract_redacted_text(path, "xlsx", include_layout=True)[0]


def test_workbook_leaves_a_gap_if_repeated_text_would_crowd_out_later_cells(tmp_path: Path) -> None:
    from rapidtriage.core.docs import extract_text

    path = tmp_path / "정산.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{'가' * 1000}</t></si></sst>")
        rows = "".join(
            f'<row><c><v>{i}</v></c><c t="s"><v>0</v></c><c t="inlineStr"><is><t>끝{i}</t></is></c></row>'
            for i in range(1, 11)
        )
        archive.writestr("xl/worksheets/sheet1.xml", f"<worksheet><sheetData>{rows}</sheetData></worksheet>")
    text = extract_text(path, "xlsx", max_archive_total_bytes=4100)
    assert text.startswith("1 " + "가" * 1000)
    assert text.endswith("10 … 끝10")
    assert len(text) <= 4100


@pytest.mark.parametrize("separator", ["", "</row><row>"])
def test_search_keeps_a_status_repeated_between_other_cells(tmp_path: Path, separator: str) -> None:
    from rapidtriage.core.search_index.build import extract_document_body

    path = tmp_path / "상태.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", "<sst><si><t>미승인</t></si><si><t>담당</t></si><si><t>지급</t></si></sst>")
        cells = separator.join(f'<c t="s"><v>{index}</v></c>' for index in [0, 1, 0, 2])
        archive.writestr("xl/worksheets/sheet1.xml", f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>")
    result = run_docs_search(tmp_path, ["담당 지급", "담당 미승인 지급"], manifest={})
    assert result["results"][0]["matched_keywords"] == ["담당 미승인 지급"]
    assert extract_document_body(str(path), "xlsx") == ("미승인 담당 미승인 지급", False)


def test_mixed_rows_keep_the_final_value_inside_the_search_index_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from rapidtriage.core.docs import office_text
    from rapidtriage.core.search_index import build_inputs

    path = tmp_path / "목록.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{'가' * 1000}</t></si></sst>")
        rows = "".join(f'<row><c><v>{i}</v></c><c t="s"><v>0</v></c></row>' for i in range(12))
        tail = '<row><c t="inlineStr"><is><t>마지막</t></is></c></row>'
        archive.writestr("xl/worksheets/sheet1.xml", f"<worksheet><sheetData>{rows}{tail}</sheetData></worksheet>")
    monkeypatch.setattr(build_inputs, "DOCUMENT_TEXT_MAX_CHARS", 5000)
    monkeypatch.setattr(office_text, "DOCUMENT_TEXT_MAX_CHARS", 5000)
    body, cut = build_inputs.extract_document_body(str(path), "xlsx")
    assert not cut
    assert body.startswith("0 " + "가" * 1000)
    assert body.endswith("11 … 마지막")
    assert body.count("가" * 1000) == 1


def test_index_recovers_a_previously_empty_presentation_with_a_named_slide(tmp_path: Path) -> None:
    import json
    import sqlite3
    from contextlib import closing

    from rapidtriage.core.search_index.build import build_search_index
    from rapidtriage.core.search_index.schema import INDEX_FILE_NAME

    path = tmp_path / "일정.pptx"
    with ZipFile(path, "w") as archive:
        archive.writestr("ppt/presentation.xml", '<presentation xmlns:r="urn:r"><sldIdLst><sldId r:id="r1"/></sldIdLst></presentation>')
        archive.writestr("ppt/_rels/presentation.xml.rels", '<Relationships><Relationship Id="r1" Type="urn:r/slide" Target="slides/표지.xml"/></Relationships>')
        archive.writestr("ppt/slides/표지.xml", "<sld><p><r><t>오전회의</t></r></p></sld>")
    docs = tmp_path / "docs.json"
    docs.write_text(json.dumps({"candidates": [{"path": str(path), "kind": "pptx", "text_status": "no-text"}]}), encoding="utf-8")
    build_search_index(tmp_path, {"root": str(tmp_path), "outputs": {"docs": str(docs)}})
    with closing(sqlite3.connect(tmp_path / INDEX_FILE_NAME)) as db:
        assert db.execute("SELECT count(*) FROM search_doc WHERE collection='docs' AND text LIKE '%오전회의%'").fetchone() == (1,)


def test_number_formats_cannot_interrupt_the_search_of_later_cells_or_files(tmp_path: Path) -> None:
    path = tmp_path / "금액.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/styles.xml", '<styleSheet><numFmts><numFmt numFmtId="166" formatCode="#,##0.00000000000000000000"/>'
                        '</numFmts><cellXfs><xf numFmtId="166"/></cellXfs></styleSheet>')
        archive.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c><v>1234567890</v></c><c><v>1E+9999999</v></c>'
                        '<c t="inlineStr"><is><t>완료</t></is></c></row></sheetData></worksheet>')
    (tmp_path / "확인.txt").write_text("완료", encoding="utf-8")
    assert len(run_docs_search(tmp_path, ["완료"], manifest={})["results"]) == 2
    assert "1,234,567,890.00000000000000000000 1E+9999999 완료" in extract_document_text(path, "xlsx").text


def _worksheet(value: str) -> str:
    return f'<worksheet><sheetData><row><c r="A1" t="inlineStr"><is><t>{value}</t></is></c></row></sheetData></worksheet>'


@pytest.mark.parametrize("damaged", ["부속", "sheet2"])
def test_a_damaged_worksheet_preserves_other_sheets_regardless_of_part_name(tmp_path: Path, damaged: str) -> None:
    path = tmp_path / "정산.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", _worksheet("첫째"))
        archive.writestr(f"xl/worksheets/{damaged}.xml", "<worksheet")
        archive.writestr("xl/worksheets/정산.xml", _worksheet("둘째"))
    row = run_docs_search(tmp_path, ["첫째", "둘째"], manifest={})["candidates"][0]
    assert row["matched_keywords"] == ["첫째", "둘째"]
    assert "읽지 못한" in row["text_reason"]
    assert "A1: 둘째" in extract_redacted_text(path, "xlsx", include_layout=True)[0]


def test_duplicate_sheet_names_do_not_replace_the_earlier_sheet(tmp_path: Path) -> None:
    path = tmp_path / "내역.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", '<workbook xmlns:r="urn:r"><sheets><sheet name="합계" r:id="r1"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="r1" Type="r/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        archive.writestr("xl/worksheets/sheet1.xml", _worksheet("선행"))
        with pytest.warns(UserWarning, match="Duplicate"):
            archive.writestr("xl/worksheets/sheet1.xml", _worksheet("후행"))
    result = extract_document_text(path, "xlsx")
    assert result.text.split() == ["선행", "후행"]
    assert "중복" in result.reason
    for number, text in enumerate(("선행", "후행")):
        pane = document_pane(path, sheet=number, rows=2, columns=2)
        assert "중복" in pane["sheet"]
        assert pane["rows"][0]["cells"][0] == text


@pytest.mark.parametrize("kind", ["odt", "ods", "odp"])
def test_open_document_keeps_words_after_inline_formatting(tmp_path: Path, kind: str) -> None:
    path = tmp_path / f"안내.{kind}"
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "content.xml",
            '<o:document-content xmlns:o="urn:o" xmlns:t="urn:t"><o:body><o:text>'
            '<t:p>계좌<t:span>이<t:span>체</t:span></t:span> 취소<t:tab/>미승인</t:p>'
            '<t:p>정산<t:s/>완료</t:p></o:text></o:body></o:document-content>',
        )
    assert extract_document_text(path, kind).text == "계좌이체 취소 미승인 정산 완료"


def test_blank_shared_cells_have_no_reference_and_keep_uncached_formulas(tmp_path: Path) -> None:
    path = tmp_path / "내역.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/workbook.xml", '<workbook xmlns:r="urn:r"><sheets><sheet name="합계" r:id="r1"/></sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", '<Relationships><Relationship Id="r1" Type="r/worksheet" Target="worksheets/sheet1.xml"/></Relationships>')
        archive.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c t="s"/><c t="s"><f>TEXT(3,"0")</f></c>'
                         '<c t="s"><v>77</v></c></row></sheetData></worksheet>')
    assert extract_document_text(path, "xlsx").text == '=TEXT(3,"0") …'
    pane = document_pane(path, sheet=0, rows=1, columns=3)
    assert pane["rows"][0]["cells"] == ["", '=TEXT(3,"0")', "…"]


def test_unresolved_shared_string_cannot_create_a_false_phrase(tmp_path: Path) -> None:
    path = tmp_path / "상태.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", "<sst><si><t>담당</t></si><si><t>지급</t></si></sst>")
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            '<worksheet><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>77</v></c><c t="s"><v>1</v></c></row></sheetData></worksheet>',
        )
    row = run_docs_search(tmp_path, ["담당 지급", "지급"], manifest={})["candidates"][0]
    assert row["matched_keywords"] == ["지급"]
    assert "공유 문자열" in row["text_reason"]
    assert extract_document_text(path, "xlsx").text == "담당 … 지급"
