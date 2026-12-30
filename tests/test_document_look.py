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
from rapidtriage.core.document_look import document_look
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
        shapes = shape.format('<p:ph type="title"/>', title) + shape.format("", "본문")
        return f'<p:sld {space} show="{show}"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>'

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("ppt/slides/slide1.xml", slide("둘째"))
        archive.writestr("ppt/slides/slide2.xml", slide("첫째", show="0"))
        archive.writestr("ppt/presentation.xml", f'<p:presentation {space}><p:sldIdLst><p:sldId r:id="r2"/><p:sldId r:id="r1"/></p:sldIdLst></p:presentation>')
        archive.writestr("ppt/_rels/presentation.xml.rels", '<R><Relationship Id="r1" Target="slides/slide1.xml"/><Relationship Id="r2" Target="slides/slide2.xml"/></R>')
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


def test_secrets_are_not_drawn(tmp_path: Path) -> None:
    path = tmp_path / "wallet.csv"
    path.write_text("name,key\nmine,-----BEGIN RSA PRIVATE KEY-----\n", encoding="utf-8")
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
