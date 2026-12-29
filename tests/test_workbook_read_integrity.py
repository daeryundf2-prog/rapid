from pathlib import Path
from zipfile import ZipFile

import pytest

from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
)
from rapidtriage.core.docs import extract_document_text, run_docs_search
from rapidtriage.core.docs.extraction import extract_redacted_text


def workbook(path: Path, first: str, *, second: bool = True) -> None:
    with ZipFile(path, "w") as archive:
        archive.writestr(
            "xl/workbook.xml",
            '<workbook xmlns:r="urn:r"><sheets><sheet name="Top" r:id="a"/><sheet name="Next" r:id="b"/></sheets></workbook>',
        )
        archive.writestr(
            "xl/_rels/workbook.xml.rels",
            '<Relationships><Relationship Id="a" Type="r/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="b" Type="r/worksheet" Target="/xl/worksheets/data.xml"/></Relationships>',
        )
        archive.writestr("xl/worksheets/sheet1.xml", sheet(first + '<c r="B1" t="inlineStr"><is><t>TAIL</t></is></c>'))
        if second:
            archive.writestr("xl/worksheets/data.xml", sheet('<c r="A1" t="inlineStr"><is><t>SECOND</t></is></c>'))


def sheet(cells: str) -> str:
    return f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>"


@pytest.mark.parametrize("part", ["other.xml", "sheet3.xml"])
def test_damaged_part_keeps_both_readable_sheets(tmp_path: Path, part: str) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="inlineStr"><is><t>MINT</t></is></c>')
    with ZipFile(path, "a") as archive:
        archive.writestr("xl/worksheets/" + part, "<worksheet><sheetData>")
    result = extract_document_text(path, "xlsx")
    assert result.text == "MINT TAIL\n\nSECOND"
    assert result.warnings and part in result.reason
    assert "SECOND" in extract_redacted_text(path, "xlsx", include_layout=True)[0]
    search = run_docs_search(tmp_path, ["SECOND"], manifest={})
    assert search["summary"]["match_count"] == 1
    assert part in search["candidates"][0]["text_reason"]


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_duplicate_sheet_is_unresolved_without_losing_other_sheets(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="inlineStr"><is><t>MINT</t></is></c>')
    with ZipFile(path, "a") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", sheet('<c r="A1" t="inlineStr"><is><t>LATE</t></is></c>'))
    result = extract_document_text(path, "xlsx")
    preview = extract_redacted_text(path, "xlsx", include_layout=True)[0]
    assert all(value in text for value in ("MINT", "LATE", "SECOND") for text in (result.text, preview))
    assert "중복" in result.reason and "sheet1.xml" in result.reason
    assert "sheet1.xml) [같은 이름의 부품 1/2, 원본 미확정]" in preview


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_repeated_shared_strings_keep_the_values_of_both_tables(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="s"><v>0</v></c>')
    with ZipFile(path, "a") as archive:
        for value in ("EARLY", "LATE"):
            archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{value}</t></si></sst>")
    result = extract_document_text(path, "xlsx")
    assert "EARLY" in result.text and "LATE" in result.text and "sharedStrings.xml" in result.reason


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_equal_copies_and_unread_parts_are_no_conflict(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    cell = '<c r="A1" t="inlineStr"><is><t>MINT</t></is></c>'
    workbook(path, cell)
    with ZipFile(path, "a") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", sheet(cell + '<c r="B1" t="inlineStr"><is><t>TAIL</t></is></c>'))
        archive.writestr("xl/theme/theme1.xml", "<a/>")
        archive.writestr("xl/theme/theme1.xml", "<b/>")
    result = extract_document_text(path, "xlsx")
    assert (result.text, result.reason) == ("MINT TAIL\n\nSECOND", "")


def test_workbook_without_a_readable_part_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    with ZipFile(path, "w") as archive:
        archive.writestr("xl/worksheets/sheet1.xml", "<worksheet><sheetData>")
    result = extract_document_text(path, "xlsx")
    assert result.status == "error" and "sheet1.xml" in result.reason
    assert "sheet1.xml" in extract_redacted_text(path, "xlsx", include_layout=True)[0]


def test_missing_internal_sheet_names_the_unread_part(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, "", second=False)
    result = extract_document_text(path, "xlsx")
    assert result.text == "TAIL"
    for value in (result.reason, extract_redacted_text(path, "xlsx", include_layout=True)[0]):
        assert "Next" in value and "xl/worksheets/data.xml" in value


@pytest.mark.parametrize("table", [False, True])
def test_missing_shared_values_report_cells_and_keep_formula(tmp_path: Path, table: bool) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="s"><v>7</v></c><c r="C1" t="s"><f>F()</f><v>-1</v></c>')
    if table:
        with ZipFile(path, "a") as archive:
            archive.writestr("xl/sharedStrings.xml", "<sst><si><t>prior</t></si></sst>")
    result = extract_document_text(path, "xlsx")
    assert all(text in result.text for text in ("TAIL", "SECOND", "=F()"))
    for value in (result.reason, extract_redacted_text(path, "xlsx", include_layout=True)[0]):
        assert all(text in value for text in ("Top", "2개", "A1", "'7'", "C1", "'-1'"))


def test_exported_cell_literals_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    rows = [{"name": value} for value in ("A\rB", "_x0041_", "_x005F_")]
    build_artifact_export_workbook(path, cover={}, type_sources=[ArtifactTypeSource("file", iter(rows), len(rows), [("name", "name")])])
    preview = extract_redacted_text(path, "xlsx", include_layout=True)[0]
    assert "A\rB" in preview and "_x0041_" in preview and "_x005F_" in preview


def test_xstring_decoding_respects_run_boundaries(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="s"><v>0</v></c>')
    with ZipFile(path, "a") as archive:
        archive.writestr("xl/sharedStrings.xml", "<sst><si><r><t>_x0041__x005F_x0042_</t></r><r><t>_x00</t></r><r><t>43_</t></r></si></sst>")
    assert "A_x0042__x0043_" in extract_document_text(path, "xlsx").text
