from pathlib import Path
from zipfile import ZipFile

import pytest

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


def test_duplicate_sheet_is_unresolved_without_losing_other_sheets(tmp_path: Path) -> None:
    path = tmp_path / "book.xlsx"
    workbook(path, '<c r="A1" t="inlineStr"><is><t>MINT</t></is></c>')
    with ZipFile(path, "a") as archive, pytest.warns(UserWarning):
        archive.writestr("xl/worksheets/sheet1.xml", sheet('<c r="A1" t="inlineStr"><is><t>LATE</t></is></c>'))
    result = extract_document_text(path, "xlsx")
    preview = extract_redacted_text(path, "xlsx", include_layout=True)[0]
    assert "SECOND" in result.text and "SECOND" in preview
    assert "중복" in result.reason and "sheet1.xml" in result.reason
    assert "미확정" in preview and "A1: LATE" not in preview
