"""A document is drawn as its program shows it, nothing in it is run or fetched, and what cannot be drawn says why."""

from __future__ import annotations

import datetime as dt
import io
import json
import struct
import zipfile
from collections.abc import Iterator
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from rapidtriage.api.app import create_app
from rapidtriage.core.docs.cell_formats import _format_of
from rapidtriage.core.document_look import document_look, document_pane
from rapidtriage.core.document_look.xls import _rk
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_parser_quality_core import biff, build_ole

TOKEN = "rapidtriage-test-token"


def _look(path: Path, rows: int = 5, columns: int = 4) -> dict:
    return document_look(path, rows=rows, columns=columns)


def _ledger(path: Path) -> Path:
    book = openpyxl.Workbook()
    sheet = book.active
    sheet.title = "거래"
    sheet.append(["날짜", "거래처", "금액", "숨긴 칸", "비율"])
    for day in range(1, 9):
        sheet.append([dt.date(2025, 3, day), f"상사{day}", 1_250_000 * day, "x", 0.125])
    for row in sheet.iter_rows(min_row=2):
        row[2].number_format, row[4].number_format = "#,##0", "0.0%"
    sheet["B9"] = '=WEBSERVICE("http://example.invalid/x")'
    sheet.row_dimensions[3].hidden = True
    sheet.column_dimensions["D"].hidden = True
    book.create_sheet("장부2").sheet_state = "hidden"
    book.save(path)
    return path


def test_a_workbook_is_drawn_as_excel_shows_it(tmp_path: Path) -> None:
    look = _look(_ledger(tmp_path / "a.xlsx"))

    assert (look["shape"], look["sheet"], look["columns"], look["mismatch"]) == ("sheet", "거래", ["A", "B", "C", "E"], False)
    assert [row["number"] for row in look["rows"]] == [1, 2, 4, 5, 6]
    assert look["rows"][1]["cells"] == ["2025-03-01", "상사1", "1,250,000", "12.5%"]
    assert look["note"] == "숨긴 시트 1개, 그린 곳까지 숨긴 줄 1개, 그린 곳까지 숨긴 칸 1개"


def test_a_formula_is_not_calculated_and_its_address_not_opened(tmp_path: Path) -> None:
    assert _look(_ledger(tmp_path / "a.xlsx"), rows=9)["rows"][7]["cells"][1].startswith("=WEBSERVICE(")


def test_a_very_large_workbook_costs_what_its_first_rows_cost(tmp_path: Path) -> None:
    path = _ledger(tmp_path / "a.xlsx")
    big = tmp_path / "big.xlsx"
    with zipfile.ZipFile(path) as old, zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as new:
        for info in old.infolist():
            data = old.read(info)
            if info.filename == "xl/worksheets/sheet1.xml":
                start, end = data.split(b"</sheetData>")
                with new.open(info.filename, "w", force_zip64=True) as part:
                    part.write(start)
                    row = b"".join(b'<row r="%d"><c r="A%d"><v>1</v></c></row>' % (at, at) for at in range(10, 40_010))
                    for _ in range(80):
                        part.write(row)
                    part.write(b"</sheetData>" + end)
            else:
                new.writestr(info, data)
    with zipfile.ZipFile(big) as archive:
        assert archive.getinfo("xl/worksheets/sheet1.xml").file_size > 100_000_000
    assert _look(big)["rows"] == _look(path)["rows"]


def test_a_name_that_says_another_format_is_told(tmp_path: Path) -> None:
    path = tmp_path / "photo.pdf"
    path.write_bytes(_ledger(tmp_path / "a.xlsx").read_bytes())
    look = _look(path)
    assert (look["shape"], look["kind"], look["named"], look["mismatch"]) == ("sheet", "xlsx", "pdf", True)


def test_what_cannot_be_drawn_says_why(tmp_path: Path) -> None:
    broken = tmp_path / "cut.xlsx"
    broken.write_bytes(_ledger(tmp_path / "a.xlsx").read_bytes()[:2_000])
    look = _look(broken)
    assert (look["shape"], look["reason"]) == ("none", "파일이 깨졌거나 읽을 수 없는 형식")

    bomb = tmp_path / "bomb.xlsx"
    with zipfile.ZipFile(tmp_path / "a.xlsx") as old, zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as new:
        for info in old.infolist():
            if info.filename == "xl/worksheets/sheet1.xml":
                with new.open(info.filename, "w") as part:
                    for _ in range(70):
                        part.write(b" " * 1024 * 1024)
            else:
                new.writestr(info, old.read(info))
    assert _look(bomb)["reason"] == "파일이 너무 큼"


def test_a_page_is_drawn_from_its_first_lines_and_the_stored_picture_is_named(tmp_path: Path) -> None:
    path = tmp_path / "a.docx"
    picture = io.BytesIO()
    Image.new("RGB", (40, 60), "red").save(picture, "PNG")
    body = "".join(f"<w:p><w:r><w:t>줄 {at}</w:t></w:r></w:p>" for at in range(200))
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>')
        archive.writestr("docProps/thumbnail.png", picture.getvalue())
    look = _look(path)
    assert (look["shape"], look["picture"], look["lines"][:2], len(look["lines"])) == ("page", True, ["줄 0", "줄 1"], 48)


def test_the_first_slide_is_that_of_the_presentation_not_of_the_part_names(tmp_path: Path) -> None:
    path = tmp_path / "a.pptx"
    space = 'xmlns:p="urn:p" xmlns:a="urn:a" xmlns:r="urn:r"'

    def slide(title: str, show: str = "1") -> str:
        shape = '<p:sp><p:nvSpPr><p:nvPr>{}</p:nvPr></p:nvSpPr><p:txBody><a:p><a:r><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>'
        twice = f'<m:AlternateContent xmlns:m="urn:m"><m:Choice>{shape.format("", "본문")}</m:Choice><m:Fallback>{shape.format("", "본문")}</m:Fallback></m:AlternateContent>'
        shapes = shape.format('<p:ph type="title"/>', title) + twice
        return f'<p:sld {space} show="{show}"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>'

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("ppt/slides/slide1.xml", slide("둘째"))
        archive.writestr("ppt/slides/slide2.xml", slide("첫째", show="0"))
        archive.writestr("ppt/presentation.xml", f'<p:presentation {space}><p:sldIdLst><p:sldId r:id="r2"/><p:sldId r:id="r1"/></p:sldIdLst></p:presentation>')
        archive.writestr("ppt/_rels/presentation.xml.rels", '<R><Relationship Id="r1" Target="slides/slide1.xml"/><Relationship Id="r2" Target="/ppt/slides/slide2.xml"/></R>')
    look = _look(path)
    assert (look["shape"], look["title"], look["lines"], look["note"]) == ("slide", "첫째", ["본문"], "첫 장이 발표 때 숨긴 장임")


@pytest.mark.parametrize(
    ("packed", "value"),
    [((100 << 2) | 2, 100.0), (((-5 & 0x3FFFFFFF) << 2) | 2, -5.0), ((1234 << 2) | 3, 12.34), (struct.unpack("<I", struct.pack("<d", 1.5)[4:])[0], 1.5)],
)
def test_packed_numbers_of_old_workbooks(packed: int, value: float) -> None:
    assert _rk(packed) == value


def _old_workbook(path: Path) -> Path:
    def text(value: str) -> bytes:
        return struct.pack("<HB", len(value), 1) + value.encode("utf-16le")

    def named(name: str, start: int, state: int) -> bytes:
        return biff(0x0085, struct.pack("<IBB", start, state, 0) + bytes([len(name), 1]) + name.encode("utf-16le"))

    bof = biff(0x0809, struct.pack("<HHHHII", 0x0600, 5, 0, 0, 0, 0))
    styles = biff(0x041E, struct.pack("<H", 164) + text("#,##0")) + biff(0x00E0, bytes(20)) + biff(0x00E0, struct.pack("<HH", 0, 164) + bytes(16)) + biff(0x00E0, struct.pack("<HH", 0, 14) + bytes(16))
    shared = biff(0x00FC, struct.pack("<II", 2, 2) + text("거래처") + text("한빛"))

    def book(start: int) -> bytes:
        return bof + named("숨김", 0, 1) + named("장부", start, 0) + styles + shared + biff(0x000A, b"")

    cells = (
        biff(0x007D, struct.pack("<6H", 1, 1, 0, 0, 1, 0)) + biff(0x0208, struct.pack("<8H", 1, 0, 0, 0, 0, 0, 0x20, 0))
        + biff(0x00FD, struct.pack("<3HI", 0, 0, 0, 0)) + biff(0x0203, struct.pack("<3Hd", 0, 2, 1, 1_234_567.0))
        + biff(0x00FD, struct.pack("<3HI", 1, 0, 0, 1)) + biff(0x027E, struct.pack("<3HI", 2, 0, 2, (45_717 << 2) | 2))
        + biff(0x0006, struct.pack("<3H", 2, 2, 0) + b"\x00\x00\x00\x00\x00\x00\xff\xff" + bytes(8)) + biff(0x0207, text("계산 결과"))
        + biff(0x00BD, struct.pack("<2H", 3, 2) + struct.pack("<HIHI", 0, (7 << 2) | 2, 1, (9_000 << 2) | 2) + struct.pack("<H", 3))
        + biff(0x0205, struct.pack("<3HBB", 4, 0, 0, 0x07, 1))
    )
    stream = book(len(book(0))) + bof + cells + biff(0x000A, b"")
    path.write_bytes(build_ole({"Workbook": stream}))
    return path


def test_a_workbook_of_excel_2003_is_drawn_the_same_way(tmp_path: Path) -> None:
    look = _look(_old_workbook(tmp_path / "a.xls"), columns=3)
    assert (look["sheet"], look["columns"], look["note"]) == ("장부", ["A", "C", "D"], "숨긴 시트 1개, 첫 시트를 숨겨 두어 그 다음 시트를 그림, 그린 곳까지 숨긴 줄 1개, 그린 곳까지 숨긴 칸 1개")
    assert [(row["number"], row["cells"]) for row in look["rows"]] == [
        (1, ["거래처", "1,234,567", ""]), (3, ["2025-03-01", "계산 결과", ""]), (4, ["", "7", "9,000"]), (5, ["#DIV/0!", "", ""]),
    ]


def test_an_old_workbook_written_column_by_column_has_all_its_columns(tmp_path: Path) -> None:
    bof = biff(0x0809, struct.pack("<HHHHII", 0x0600, 5, 0, 0, 0, 0))
    name = struct.pack("<IBB", 0, 0, 0) + bytes([1, 0]) + b"S"
    cells = b"".join(biff(0x0203, struct.pack("<3Hd", row, column, 0, 9_001_011_234_567.0 + row)) for column in range(2) for row in range(60))
    start = len(bof + biff(0x0085, name) + biff(0x000A, b""))
    book = bof + biff(0x0085, struct.pack("<I", start) + name[4:]) + biff(0x000A, b"")
    path = tmp_path / "a.xls"
    path.write_bytes(build_ole({"Workbook": book + bof + cells + biff(0x000A, b"")}))
    assert _look(path, rows=1, columns=2)["rows"][0]["cells"] == ["9001011234567"] * 2

    path.write_bytes(build_ole({"Workbook": book + bof + biff(0x0205, bytes(6)) + biff(0x000A, b"")}))
    assert _look(path)["reason"] == "파일이 깨졌거나 읽을 수 없는 형식"


@pytest.mark.parametrize(
    ("text", "rows"),
    [
        ("이름,말,금액\r김,\"그가 \"\"네, 좋아요\"\" 라고 함\",100\r", [["이름", "말", "금액"], ["김", '그가 "네, 좋아요" 라고 함', "100"]]),
        ("날짜;값\n2025;1,5\n", [["날짜", "값", ""], ["2025", "1,5", ""]]),
        ("김\t1,000\t2,000\n박\t3,000\t4,000\n", [["김", "1,000", "2,000"], ["박", "3,000", "4,000"]]),
        ("시각,브라우저\n1,Win; x64; A\n2,Win; x64; B\n", [["시각", "브라우저", ""], ["1", "Win; x64; A", ""]]),
        ("2025-03-01,10.0.0.1,Win; x64; A\n2025-03-02,10.0.0.2,Win; x64; B\n", [["2025-03-01", "10.0.0.1", "Win; x64; A"], ["2025-03-02", "10.0.0.2", "Win; x64; B"]]),
        ("김;1,000;2,000\n박;3,000;4,000\n", [["김", "1,000", "2,000"], ["박", "3,000", "4,000"]]),
        ("sep=|\n이름|금액, 원\n김|1,000\n", [["이름", "금액, 원", ""], ["김", "1,000", ""]]),
        ('1,"a",2\n3,"b",4\n' + '"' * 4_000 + "x\n", [["1", "a", "2"], ["3", "b", "4"]]),
    ],
)
def test_a_table_of_text_is_parted_where_its_program_parts_it(tmp_path: Path, text: str, rows: list[list[str]]) -> None:
    path = tmp_path / "a.csv"
    path.write_bytes(text.encode())
    assert [row["cells"] for row in _look(path, rows=2, columns=3)["rows"]] == rows


def _sheet_of(path: Path, sheet: str, head: str = "") -> Path:
    _ledger(path)
    with zipfile.ZipFile(path) as archive:
        parts = {name: archive.read(name) for name in archive.namelist()}
    space = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    parts["xl/worksheets/sheet1.xml"] = f"{head}<worksheet {space}>{sheet}</worksheet>".encode()
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in parts.items():
            archive.writestr(name, data)
    return path


def test_a_sheet_that_hides_billions_of_columns_is_read_at_once(tmp_path: Path) -> None:
    hidden = "".join(f'<col min="{at + 3}" max="{4_000_000_000 + at}" hidden="1"/>' for at in range(300))
    row = '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>東京</t><rPh sb="0" eb="2"><t>トウキョウ</t></rPh></is></c><c r="B1"><v>8801234567890</v></c></row></sheetData>'
    look = _look(_sheet_of(tmp_path / "a.xlsx", f"<cols>{hidden}</cols>{row}"))
    assert (look["columns"], look["rows"][0]["cells"]) == (["A", "B"], ["東京", "8801234567890"])

    fraction = _look(_sheet_of(tmp_path / "c.xlsx", '<sheetData><row r="1"><c r="A1"><v>1234567890.55</v></c><c r="B1"><v>0.30000000000000004</v></c><c r="C1"><v>4111111111111111</v></c></row></sheetData>'))
    assert fraction["rows"][0]["cells"][:3] == ["1234567890.55", "0.3", "4111111111111111"]

    unknown = _sheet_of(tmp_path / "b.xlsx", row, head='<?xml version="1.0" encoding="foo-1"?>')
    assert _look(unknown)["reason"] == "파일이 깨졌거나 읽을 수 없는 형식"


def _record(kind: int, payload: bytes, instance: int = 0, holds: bool = False) -> bytes:
    return struct.pack("<HHI", instance << 4 | (0xF if holds else 0), kind, len(payload)) + payload


def test_an_old_presentation_is_drawn_as_it_was_saved_last(tmp_path: Path) -> None:
    def said(kind: int, text: str) -> bytes:
        return _record(0x0F9F, struct.pack("<I", kind)) + _record(0x0FA0, text.encode("utf-16le"))

    def saved(data: bytes, title: str, box: str, before: int) -> tuple[bytes, int]:
        """The records of one save after ``data``: the document (1), its second and first slide (2, 3), the places of all, and the edit."""
        listed = _record(0x03F3, struct.pack("<I", 3) + bytes(16)) + said(0, title) + _record(0x03F3, struct.pack("<I", 2) + bytes(16)) + said(0, "다음 장")
        masters = _record(0x0FF0, _record(0x03F3, struct.pack("<I", 9) + bytes(16)) + said(0, "마스터 제목"), 1, holds=True)
        places = []
        for held in (_record(0x03E8, masters + _record(0x0FF0, listed, holds=True), holds=True), _record(0x03EE, said(4, "다음 상자") + _record(0x03F9, bytes(10) + b"\x04\0" + bytes(4)), holds=True), _record(0x03EE, said(4, box), holds=True)):
            places.append(len(data))
            data += held
        directory = len(data)
        data += _record(0x1772, struct.pack("<4I", 3 << 20 | 1, *places))
        return data + _record(0x0FF5, struct.pack("<7I", 0, 0, before, directory, 1, 0, 0)), len(data)

    first, edit = saved(b"", "옛 제목", "옛 상자", 0)
    both, last = saved(first, "새 제목", "새 상자", edit)
    path = tmp_path / "a.ppt"
    path.write_bytes(build_ole({"PowerPoint Document": both, "Current User": struct.pack("<HHIIII", 0, 0x0FF6, 20, 20, 0xE391C05F, last)}))
    look = _look(path)
    assert (look["shape"], look["title"], look["lines"]) == ("slide", "새 제목", ["새 상자"])
    slides = document_pane(path, sheet=None, rows=1, columns=1)["slides"]
    assert [(slide["title"], slide["lines"], slide["hidden"]) for slide in slides] == [("새 제목", ["새 상자"], False), ("다음 장", ["다음 상자"], True)]


def test_what_was_deleted_in_a_document_is_not_on_its_page(tmp_path: Path) -> None:
    run = "<w:r><w:t>{}</w:t></w:r>"
    body = f'{run.format("금액 100만원")}<w:del><w:r><w:delText>별도 500만원</w:delText></w:r></w:del><w:r><w:instrText>HYPERLINK</w:instrText></w:r>'
    _docx(tmp_path / "a.docx", body)
    assert _look(tmp_path / "a.docx")["lines"] == ["금액 100만원"]


def _docx(path: Path, body: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", f'<w:document xmlns:w="urn:w"><w:body><w:p>{body}</w:p></w:body></w:document>')
        picture = io.BytesIO()
        Image.new("RGB", (20, 30)).save(picture, "PNG")
        archive.writestr("docProps/thumbnail.png", picture.getvalue())


def test_hidden_and_moved_words_are_not_on_the_page_and_the_hidden_ones_are_told(tmp_path: Path) -> None:
    run = "<w:r>{}<w:t>{}</w:t></w:r>"
    _docx(tmp_path / "a.docx", run.format("", "보이는 말") + run.format("<w:rPr><w:vanish/></w:rPr>", "숨긴 말") + f'<w:moveFrom>{run.format("", "옮긴 말")}</w:moveFrom>')
    look = _look(tmp_path / "a.docx")
    assert (look["lines"], look["note"]) == (["보이는 말"], "숨긴 글자가 있음")


def _open_document(path: Path, body: str) -> dict:
    space = 'xmlns:o="urn:o" xmlns:t="urn:t" xmlns:d="urn:d" xmlns:p="urn:p"'
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", {".odt": "application/vnd.oasis.opendocument.text", ".odp": "application/vnd.oasis.opendocument.presentation"}[path.suffix])
        archive.writestr("content.xml", f"<o:document-content {space}><o:body>{body}</o:body></o:document-content>")
    return _look(path)


def test_open_documents_are_drawn_by_paragraph_and_by_slide(tmp_path: Path) -> None:
    text = '<o:text><t:tracked-changes><t:p>지운 문장</t:p></t:tracked-changes><t:h>제목</t:h><t:p>앞<t:s/>말 <t:span>굵게</t:span> 뒤</t:p></o:text>'
    assert _open_document(tmp_path / "a.odt", text)["lines"] == ["제목", "앞 말 굵게 뒤"]

    parted = f"<o:text><t:p>-----BEGIN RSA PRI<t:span>VATE KEY-----</t:span> {'MIIE' * 16}</t:p></o:text>"
    assert "비밀값" in _open_document(tmp_path / "b.odt", parted)["reason"]

    frame = '<d:frame p:class="{}"><d:text-box><t:p>{}</t:p></d:text-box></d:frame>'
    slides = "".join(f'<d:page>{frame.format("title", name)}{frame.format("subtitle", "본문 " + name)}</d:page>' for name in ("첫째", "둘째"))
    look = _open_document(tmp_path / "a.odp", f"<o:presentation>{slides}</o:presentation>")
    assert (look["shape"], look["title"], look["lines"]) == ("slide", "첫째", ["본문 첫째"])


def test_a_small_hostile_file_is_not_read_for_minutes(tmp_path: Path) -> None:
    """WHY: evidence: the nesting and the format code each took time that grows with their square; at these sizes that is minutes."""
    space = 'xmlns:p="urn:p" xmlns:a="urn:a"'
    nested = "<a:tbl>" * 60_000 + "<a:p><a:r><a:t>칸</a:t></a:r></a:p>" + "</a:tbl>" * 60_000
    with zipfile.ZipFile(tmp_path / "a.pptx", "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("ppt/slides/slide1.xml", f"<p:sld {space}>{nested}</p:sld>")
    assert _look(tmp_path / "a.pptx")["lines"] == ["칸"]
    assert _format_of("[" * 5_000_000) is None


def test_a_workbook_of_an_old_hancom_program_is_drawn_as_cells(tmp_path: Path) -> None:
    look = _look(_old_workbook(tmp_path / "a.cell"), columns=3)
    assert (look["shape"], look["columns"], look["rows"][0]["cells"]) == ("sheet", ["A", "C", "D"], ["거래처", "1,234,567", ""])


def test_the_stored_picture_of_a_document_with_a_secret_is_not_given(run: tuple[TestClient, str, Path]) -> None:
    client, run_id, root = run
    _docx(root / "key.docx", "<w:r><w:t>-----BEGIN RSA PRIVATE KEY----- MIIE -----END RSA PRIVATE KEY-----</w:t></w:r>")
    asked = {"params": {"path": str(root / "key.docx")}}
    assert "비밀값" in client.get(f"/api/runs/{run_id}/source-document-look", **asked).json()["reason"]
    assert client.get(f"/api/runs/{run_id}/source-document-picture", **asked).status_code == 404


def test_secrets_are_not_drawn(tmp_path: Path) -> None:
    path = tmp_path / "wallet.csv"
    path.write_text(f"name,key\nmine,-----BEGIN RSA PRIVATE KEY-----\n{'MIIE' * 16}\n", encoding="utf-8")
    assert "비밀값" in _look(path)["reason"]


@pytest.fixture
def run(tmp_path: Path) -> Iterator[tuple[TestClient, str, Path]]:
    root, output = tmp_path / "evidence", tmp_path / "run"
    root.mkdir()
    output.mkdir()
    summary = output / "rapidtriage-run-summary.json"
    summary.write_text(json.dumps({
        "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(root), "output_dir": str(output),
        "source": {"type": "folder", "source_path": str(root), "analysis_root": str(root)}, "outputs": {"summary": str(summary)},
    }), encoding="utf-8")
    store = RunJobStore()
    with TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}) as client:
        yield client, store.import_completed_run(output).run_id, root
    store._executor.shutdown()


def test_the_evidence_is_not_changed_by_looking_at_it(run: tuple[TestClient, str, Path]) -> None:
    client, run_id, root = run
    path = _ledger(root / "a.xlsx")
    before, data = path.stat(), path.read_bytes()

    look = client.get(f"/api/runs/{run_id}/source-document-look", params={"path": str(path), "rows": 3, "columns": 2})
    assert (look.status_code, look.json()["columns"], look.json()["size"]) == (200, ["A", "B"], len(data))
    after = path.stat()
    assert (after.st_mtime_ns, after.st_size, path.read_bytes()) == (before.st_mtime_ns, before.st_size, data)
    assert [found.name for found in root.iterdir()] == ["a.xlsx"]

    path.write_text("이제 글입니다", encoding="utf-8")
    assert client.get(f"/api/runs/{run_id}/source-document-look", params={"path": str(path), "rows": 3, "columns": 2}).json()["shape"] == "page"


def test_the_stored_picture_is_given_as_a_jpeg_and_only_from_the_evidence(run: tuple[TestClient, str, Path], tmp_path: Path) -> None:
    client, run_id, root = run
    test_a_page_is_drawn_from_its_first_lines_and_the_stored_picture_is_named(root)
    picture = client.get(f"/api/runs/{run_id}/source-document-picture", params={"path": str(root / "a.docx"), "size": 32})
    with Image.open(io.BytesIO(picture.content)) as image:
        assert (image.format, image.size) == ("JPEG", (21, 32))
    outside = _ledger(tmp_path / "b.xlsx")
    for route in ("source-document-look", "source-document-picture"):
        assert client.get(f"/api/runs/{run_id}/{route}", params={"path": str(outside)}).status_code in (403, 404)
