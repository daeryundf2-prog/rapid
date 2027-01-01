"""Beside its text a document is drawn with the formatting that its file states, up to where the pane says, and nothing else."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

import openpyxl
import pytest
from fastapi.testclient import TestClient

from rapidtriage.core.doc_text.hwp import hwp_para_text
from rapidtriage.core.document_look import document_pane, hancom_layout
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir
from tests.test_document_look import (  # noqa: F401 - the run fixture
    _ledger,
    _old_workbook,
    run,
)
from tests.test_parser_quality_core import build_ole

WORD = 'xmlns:w="w"'


def _pane(path: Path, sheet: int | None = None, rows: int = 5) -> dict:
    return document_pane(path, sheet=sheet, rows=rows, columns=4)


def _zip(path: Path, parts: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    return path


def _lines(blocks: list[dict]) -> list:
    """A paragraph as its alignment, heading and runs; a table as its rows of (columns, rows, paragraphs)."""
    return [
        [[(cell["colspan"], cell["rowspan"], _lines(cell["blocks"])) for cell in row] for row in block["rows"]]
        if "rows" in block
        else (block["align"], block["heading"], [tuple(part) for part in block["runs"]])
        for block in blocks
    ]


def _docx(path: Path, body: str, styles: str = "") -> Path:
    return _zip(path, {
        "[Content_Types].xml": "<Types/>",
        "word/document.xml": f"<w:document {WORD}><w:body>{body}</w:body></w:document>",
        "word/styles.xml": f"<w:styles {WORD}>{styles}</w:styles>",
    })  # fmt: skip


def test_a_word_page_has_the_formatting_of_its_styles_and_runs(tmp_path: Path) -> None:
    look = _pane(_docx(
        tmp_path / "a.docx",
        '<w:p><w:pPr><w:pStyle w:val="T"/></w:pPr><w:r><w:t>계약서</w:t></w:r><w:r><w:rPr><w:b w:val="0"/></w:rPr><w:t> 사본</w:t></w:r></w:p>'
        '<w:p><w:pPr><w:jc w:val="right"/><w:numPr/></w:pPr><w:r><w:rPr><w:i/><w:u w:val="single"/></w:rPr><w:t>갑</w:t></w:r><w:r><w:drawing/></w:r></w:p>'
        '<w:p><w:del><w:r><w:delText>지움</w:delText></w:r></w:del><w:r><w:rPr><w:vanish/></w:rPr><w:t>숨김</w:t></w:r><w:r><w:footnoteReference/><w:t>끝</w:t></w:r></w:p>'
        '<w:tbl><w:tr><w:tc><w:tcPr><w:gridSpan w:val="2"/></w:tcPr><w:p><w:r><w:t>가</w:t></w:r></w:p></w:tc></w:tr>'
        '<w:tr><w:tc><w:tcPr><w:vMerge w:val="restart"/></w:tcPr><w:p><w:r><w:t>나</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>다</w:t></w:r></w:p></w:tc></w:tr>'
        '<w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc><w:tc><w:p><w:r><w:t>라</w:t></w:r></w:p></w:tc></w:tr></w:tbl>',
        '<w:style w:type="paragraph" w:styleId="B"><w:pPr><w:jc w:val="center"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="T"><w:basedOn w:val="B"/></w:style>',
    ))  # fmt: skip

    def cell(text: str, across: int = 1, down: int = 1) -> tuple:
        return (across, down, [("", 0, [(text, "")])])

    assert _lines(look["blocks"]) == [
        ("center", 1, [("계약서", "b"), (" 사본", "")]),
        ("right", 0, [("갑", "iu"), ("그림 있음", "g")]),
        ("", 0, [("끝", "")]),
        [[cell("가", across=2)], [cell("나", down=2), cell("다")], [cell("라")]],
    ]
    assert (look["shape"], look["more"]) == ("page", False)
    assert set(look["note"].split(", ")) >= {"숨긴 글자가 있음", "변경 추적으로 지운 글자는 그리지 않음", "목록의 번호와 글머리표는 그리지 않음"}


def test_a_long_document_is_drawn_up_to_a_limit_and_says_so(tmp_path: Path) -> None:
    many = _pane(_docx(tmp_path / "a.docx", "<w:p><w:r><w:t>줄</w:t></w:r></w:p>" * 9_000))
    long = _pane(_docx(tmp_path / "b.docx", f"<w:p><w:r><w:t>{'가' * 90_000}</w:t></w:r></w:p>"))
    assert (len(many["blocks"]), many["more"]) == (1_500, True)
    assert (len(long["blocks"][0]["runs"][0][0]), long["more"]) == (12_000, True)


def test_a_file_that_nests_thousands_of_elements_is_not_drawn(tmp_path: Path) -> None:
    look = _pane(_docx(tmp_path / "a.docx", "<w:sdt>" * 20_000 + "<w:p><w:r><w:t>칸</w:t></w:r></w:p>" + "</w:sdt>" * 20_000))
    assert (look["shape"], look["reason"]) == ("none", "파일이 깨졌거나 읽을 수 없는 형식")


def test_an_open_document_has_the_formatting_of_its_styles(tmp_path: Path) -> None:
    look = _pane(_zip(tmp_path / "a.odt", {
        "mimetype": "application/vnd.oasis.opendocument.text",
        "styles.xml": '<d xmlns:s="s" xmlns:f="f"><o:styles xmlns:o="o"><s:style s:name="Base" s:family="paragraph"><s:paragraph-properties f:text-align="end"/></s:style></o:styles></d>',
        "content.xml": (
            '<o:document-content xmlns:o="o" xmlns:t="t" xmlns:s="s" xmlns:f="f" xmlns:b="b" xmlns:d="d"><o:automatic-styles>'
            '<s:style s:name="P1" s:family="paragraph" s:parent-style-name="Base"/>'
            '<s:style s:name="T1" s:family="text"><s:text-properties f:font-weight="bold"/></s:style></o:automatic-styles><o:body><o:text>'
            '<t:h t:outline-level="2">제목</t:h><t:p t:style-name="P1">앞<t:span t:style-name="T1">굵게</t:span><t:s t:c="2"/>뒤</t:p>'
            '<b:table><b:table-row><b:table-cell b:number-columns-spanned="2"><t:p>칸</t:p></b:table-cell><b:covered-table-cell/></b:table-row></b:table>'
            '<t:p><d:frame><d:image/></d:frame></t:p></o:text></o:body></o:document-content>'
        ),
    }))  # fmt: skip
    assert _lines(look["blocks"]) == [
        ("", 2, [("제목", "")]),
        ("right", 0, [("앞", ""), ("굵게", "b"), ("  뒤", "")]),
        [[(2, 1, [("", 0, [("칸", "")])])]],
        ("", 0, [("그림 있음", "g")]),
    ]


def test_a_hwpx_page_has_its_shapes_and_leaves_out_what_was_deleted(tmp_path: Path) -> None:
    look = _pane(_zip(tmp_path / "a.hwpx", {
        "mimetype": "application/hwp+zip",
        "Contents/header.xml": '<h:head xmlns:h="h"><h:charPr id="7"><h:bold/><h:underline type="NONE"/></h:charPr><h:paraPr id="3"><h:align horizontal="CENTER"/></h:paraPr></h:head>',
        "Contents/section0.xml": (
            '<s:sec xmlns:s="s" xmlns:p="p"><p:p paraPrIDRef="3"><p:run charPrIDRef="7"><p:t>합의서</p:t></p:run><p:run><p:pic/></p:run></p:p>'
            '<p:p><p:run><p:t>앞<p:deleteBegin Id="1"/>지움<p:deleteEnd Id="1"/>뒤</p:t></p:run><p:run><p:ctrl><p:footNote><p:subList><p:p><p:run><p:t>각주</p:t></p:run></p:p>'
            '</p:subList></p:footNote></p:ctrl></p:run></p:p>'
            '<p:p><p:run><p:tbl><p:tr><p:tc><p:subList><p:p><p:run><p:t>칸</p:t></p:run></p:p></p:subList><p:cellSpan colSpan="2" rowSpan="3"/></p:tc></p:tr></p:tbl></p:run></p:p></s:sec>'
        ),
    }))  # fmt: skip
    assert _lines(look["blocks"]) == [
        ("center", 0, [("합의서", "b"), ("그림 있음", "g")]),
        ("", 0, [("앞뒤", "")]),
        ("", 0, []),
        [[(2, 3, [("", 0, [("칸", "")])])]],
    ]
    assert look["note"] == "변경 추적으로 지운 글자는 그리지 않음, 머리말, 꼬리말, 각주는 그리지 않음"


def _hwp(path: Path, flags: int = 0, first: str = "이면계약 사본\r", looks: tuple[tuple[int, int], ...] = ((0, 1), (4, 0))) -> Path:
    def record(tag: int, level: int, data: bytes) -> bytes:
        return struct.pack("<I", 0x10 + tag | level << 10 | len(data) << 20) + data

    def paragraph(level: int, text: str, shape: int = 0, looks: tuple[tuple[int, int], ...] = ((0, 0),)) -> bytes:
        data = text.encode("utf-16le", "surrogatepass")
        return (
            record(50, level, struct.pack("<IIHBB", len(data) // 2, 0, shape, 0, 0) + bytes(10)) + record(51, level + 1, data)
            + record(52, level + 1, b"".join(struct.pack("<II", *look) for look in looks))
        )  # fmt: skip

    shapes = b"".join(record(5, 0, bytes(46) + struct.pack("<I", look) + bytes(18)) for look in (0, 2))
    shapes += b"".join(record(9, 0, struct.pack("<I", align << 2) + bytes(38)) for align in (0, 3))
    table = record(55, 1, b" lbt" + bytes(20)) + record(61, 2, struct.pack("<IHH", 0, 2, 2))
    for column, row, across, text in ((0, 0, 2, "가"), (0, 1, 1, "나"), (1, 1, 1, "다")):
        table += record(56, 2, struct.pack("<HIH4H", 1, 0, 0, column, row, across, 1)) + paragraph(2, text)
    footnote = record(55, 1, b"  nf" + bytes(4)) + record(56, 2, bytes(16)) + paragraph(2, "각주")
    body = paragraph(0, first, 1, looks) + paragraph(0, "표\r") + table + footnote + paragraph(0, "끝\r")
    header = b"HWP Document File".ljust(32, b"\0") + struct.pack("<II", 0x05000300, flags)
    path.write_bytes(build_ole({"FileHeader": header.ljust(256, b"\0"), "DocInfo": shapes, "BodyText/Section0": body}))
    return path


def test_a_hwp_page_has_its_shapes_and_tables(tmp_path: Path) -> None:
    look = _pane(_hwp(tmp_path / "a.hwp"))
    assert _lines(look["blocks"]) == [
        ("center", 0, [("이면계약", "b"), (" 사본", "")]),
        ("", 0, [("표", "")]),
        [[(2, 1, [("", 0, [("가", "")])])], [(1, 1, [("", 0, [("나", "")])]), (1, 1, [("", 0, [("다", "")])])]],
        ("", 0, [("끝", "")]),
    ]
    assert (look["kind"], look["note"]) == ("hwp", "머리말, 꼬리말, 각주는 그리지 않음")
    assert _pane(_hwp(tmp_path / "b.hwp", flags=2))["reason"] == "암호가 걸린 문서"


def test_an_rtf_page_has_its_paragraphs_tables_and_pictures(tmp_path: Path) -> None:
    path = tmp_path / "a.rtf"
    path.write_bytes(
        rb"{\rtf1\ansi\ansicpg949{\fonttbl{\f0 Arial;}}\pard\qc{\b\'b0\'e8\'be\'e0} one\par\pard two\u-10179?\u-8704?{\v no}\line x\par"
        rb"{\pict\wmetafile8 0102}\par\trowd\pard\intbl A\cell B\cell\row\pard end\par}"
    )
    look = _pane(path)
    assert _lines(look["blocks"]) == [
        ("center", 0, [("계약", "b"), (" one ", "")]),
        ("", 0, [("two\U0001f600 \nx ", "")]),
        ("", 0, [("그림 있음", "g"), (" ", "")]),
        [[(1, 1, [("", 0, [("A ", "")])]), (1, 1, [("", 0, [("B ", "")])])]],
        ("", 0, [("end ", "")]),
    ]
    assert look["note"] == "숨긴 글자가 있음"


def _pptx(path: Path, slides: list[tuple[str, str]]) -> Path:
    space = 'xmlns:a="a" xmlns:p="p" xmlns:r="r"'
    ids = "".join(f'<p:sldId id="{at}" r:id="r{at}"/>' for at in range(len(slides)))
    relations = "".join(f'<Relationship Id="r{at}" Target="slides/slide{len(slides) - at}.xml"/>' for at in range(len(slides)))
    return _zip(path, {
        "[Content_Types].xml": "<Types/>", "ppt/presentation.xml": f"<p:presentation {space}><p:sldIdLst>{ids}</p:sldIdLst></p:presentation>",
        "ppt/_rels/presentation.xml.rels": f"<Relationships>{relations}</Relationships>",
        **{
            f"ppt/slides/slide{len(slides) - at}.xml": f'<p:sld {space} {attribute}><p:sp><p:nvSpPr><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>'
            f"<p:txBody><a:p><a:r><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp><p:pic/></p:sld>"
            for at, (title, attribute) in enumerate(slides)
        },
    })  # fmt: skip


def test_every_slide_is_given_in_the_order_of_the_show_and_a_hidden_one_is_marked(tmp_path: Path) -> None:
    look = _pane(_pptx(tmp_path / "a.pptx", [("첫 장", ""), ("숨긴 장", 'show="0"'), ("끝 장", "")]))
    assert [(slide["title"], slide["hidden"], slide["picture"]) for slide in look["slides"]] == [("첫 장", False, True), ("숨긴 장", True, True), ("끝 장", False, True)]
    assert (look["shape"], look["count"], look["more"]) == ("slides", 3, False)


def test_a_secret_on_any_slide_or_sheet_that_is_asked_for_keeps_it_from_being_drawn(tmp_path: Path) -> None:
    secret = "-----BEGIN RSA PRIVATE KEY----- MIIE -----END RSA PRIVATE KEY-----"
    assert "비밀값" in _pane(_pptx(tmp_path / "a.pptx", [("첫 장", ""), (secret, 'show="0"')]))["reason"]
    book = openpyxl.Workbook()
    book.active.append(["거래"])
    book.create_sheet("열쇠").append([secret])
    book.save(tmp_path / "a.xlsx")
    assert _pane(tmp_path / "a.xlsx")["shape"] == "sheet"
    assert "비밀값" in _pane(tmp_path / "a.xlsx", sheet=1)["reason"]


@pytest.mark.parametrize("old", [False, True])
def test_any_sheet_can_be_asked_for_and_the_hidden_ones_are_named(tmp_path: Path, old: bool) -> None:
    path = _old_workbook(tmp_path / "a.xls") if old else _ledger(tmp_path / "a.xlsx")
    first = _pane(path, rows=2)
    names = [(sheet["name"], sheet["hidden"]) for sheet in first["sheets"]]
    assert first["sheet"] == names[first["at"]][0]
    hidden = next(at for at, (_name, state) in enumerate(names) if state)
    chosen = _pane(path, sheet=hidden)
    assert (chosen["shape"], chosen["at"], chosen["sheet"]) == ("sheet", hidden, names[hidden][0])
    assert _pane(path, sheet=99)["shape"] == "none"
    if not old:
        assert ([row["number"] for row in first["rows"]], first["more"]) == ([1, 2], True)
        assert _pane(path, rows=8)["more"] is False


def test_the_pane_is_given_only_for_the_evidence_and_leaves_it_as_it_is(run: tuple[TestClient, str, Path], tmp_path: Path) -> None:  # noqa: F811
    client, run_id, root = run
    path = _ledger(root / "a.xlsx")
    data = path.read_bytes()
    asked = client.get(f"/api/runs/{run_id}/source-document-pane", params={"path": str(path), "sheet": 1})
    assert (asked.status_code, asked.json()["sheet"], asked.json()["sheets"][1]["hidden"]) == (200, "장부2", True)
    assert (path.read_bytes(), [found.name for found in root.iterdir()]) == (data, ["a.xlsx"])
    outside = _ledger(tmp_path / "b.xlsx")
    assert client.get(f"/api/runs/{run_id}/source-document-pane", params={"path": str(outside)}).status_code in (403, 404)


def test_words_inside_content_controls_and_fields_are_drawn_and_what_is_left_out_is_said(tmp_path: Path) -> None:
    cell = "<w:tc><w:p><w:r><w:t>{}</w:t></w:r></w:p></w:tc>".format
    look = _pane(_docx(
        tmp_path / "a.docx",
        f'<w:tbl><w:tr>{cell("가")}<w:sdt><w:sdtContent>{cell("나")}</w:sdtContent></w:sdt></w:tr><w:sdt><w:sdtContent><w:tr>{cell("다")}</w:tr></w:sdtContent></w:sdt>'
        f'<w:tr><w:trPr><w:del/></w:trPr>{cell("지운 줄")}</w:tr></w:tbl><w:p><w:bdo><w:r><w:t>끝</w:t></w:r></w:bdo></w:p><w:sectPr><w:headerReference/></w:sectPr>',
    ))  # fmt: skip
    assert [[blocks for _across, _down, blocks in row] for row in _lines(look["blocks"])[0]] == [[[("", 0, [("가", "")])], [("", 0, [("나", "")])]], [[("", 0, [("다", "")])]]]
    assert _lines(look["blocks"])[1] == ("", 0, [("끝", "")])
    assert look["note"] == "머리말, 꼬리말, 각주는 그리지 않음, 변경 추적으로 지운 글자는 그리지 않음"

    space = 'xmlns:o="o" xmlns:t="t" xmlns:b="b" xmlns:d="d"'
    inner = "<b:table><b:table-row><b:table-cell><t:p>안쪽</t:p></b:table-cell></b:table-row></b:table>"
    odt = _pane(_zip(tmp_path / "a.odt", {"mimetype": "application/vnd.oasis.opendocument.text", "content.xml": (
        f'<o:document-content {space}><o:body><o:text><t:p>합계 <t:user-field-get>5,000</t:user-field-get>원<o:annotation><t:p>메모</t:p></o:annotation></t:p>'
        f'<t:section t:display="none"><t:p>숨김</t:p></t:section><b:table><b:table-row><b:table-cell>{inner}</b:table-cell></b:table-row></b:table>'
        '<t:section t:display="condition" t:condition="x"><d:rect><t:p>상자</t:p></d:rect></t:section>'
        '<t:p>안 보임<t:hidden-paragraph t:is-hidden="true"/></t:p><t:section t:display="condition" t:is-hidden="true"><t:p>숨김</t:p></t:section></o:text></o:body></o:document-content>'
    )}))  # fmt: skip
    nested = [[(1, 1, [[[(1, 1, [("", 0, [("안쪽", "")])])]]])]]
    assert _lines(odt["blocks"]) == [("", 0, [("합계 5,000원", "")]), nested, ("", 0, [("상자", "")])]
    assert odt["note"] == "메모나 숨은 설명이 있음, 숨긴 글자가 있음"


def test_rtf_leaves_out_what_was_deleted_and_joins_merged_cells(tmp_path: Path) -> None:
    path = tmp_path / "a.rtf"
    path.write_bytes(
        rb"{\rtf1{\qc A\par}B{\deleted C}\sect D\par{\header H\par}"
        rb"\trowd\clvmgf\cellx1\clmgf\cellx2\clmrg\cellx3\pard\intbl 1\cell 2\cell\cell\row\trowd\clvmrg\cellx1\cellx2\cellx3\pard\intbl\cell 3\cell 4\cell\row}"
    )
    look = _pane(path)
    blocks = _lines(look["blocks"])
    assert [(line[0], "".join(text for text, _marks in line[2]).strip()) for line in blocks[:3]] == [("center", "A"), ("", "B"), ("", "D")]
    assert [[cell[:2] for cell in row] for row in blocks[3]] == [[(1, 2), (2, 1)], [(1, 1), (1, 1)]]
    assert look["note"] == "변경 추적으로 지운 글자는 그리지 않음, 머리말, 꼬리말, 각주는 그리지 않음"

    path.write_bytes(
        rb"{\rtf1\trowd\clvmgf\clmgf\cellx1\clvmrg\clmrg\cellx2\cellx3\pard\intbl BIG\cell\cell r1\cell\row"
        rb"\trowd\clvmrg\clmgf\cellx1\clvmrg\clmrg\cellx2\cellx3\pard\intbl\cell\cell r2\cell\row}"
    )
    assert _lines(_pane(path)["blocks"]) == [[[(2, 2, [("", 0, [("BIG ", "")])]), (1, 1, [("", 0, [("r1 ", "")])])], [(1, 1, [("", 0, [("r2 ", "")])])]]]


def test_a_hwpx_memo_is_told_and_a_deletion_without_its_end_behind_it_deletes_nothing(tmp_path: Path) -> None:
    look = _pane(_zip(tmp_path / "a.hwpx", {
        "mimetype": "application/hwp+zip",
        "Contents/section0.xml": (
            '<s:sec xmlns:s="s" xmlns:p="p"><p:p><p:run><p:ctrl><p:fieldBegin type="MEMO"><p:subList><p:p><p:run><p:t>메모</p:t></p:run></p:p></p:subList></p:fieldBegin></p:ctrl>'
            '<p:t>앞<p:deleteEnd Id="1"/>가운데<p:deleteBegin Id="1"/>뒤</p:t></p:run></p:p></s:sec>'
        ),
    }))  # fmt: skip
    assert (_lines(look["blocks"]), look["note"]) == ([("", 0, [("앞가운데뒤", "")])], "메모나 숨은 설명이 있음")


@pytest.mark.parametrize("body", ["<w:tbl/>", "<w:tbl><w:tr/></w:tbl>", "<w:sdt/>"])
def test_a_file_of_elements_that_draw_nothing_ends_soon(tmp_path: Path, body: str) -> None:
    look = _pane(_docx(tmp_path / "a.docx", "<w:p><w:r><w:t>앞</w:t></w:r></w:p>" + body * 100_000))
    assert look["shape"] == "none" or len(look["blocks"]) <= 1_500


def test_a_hwp_record_that_goes_back_does_not_have_its_text_read_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    read: list[int] = []
    monkeypatch.setattr(hancom_layout, "hwp_para_text", lambda data: read.append(len(data)) or hwp_para_text(data))
    look = _pane(_hwp(tmp_path / "a.hwp", first="가" * 300 + "\udc00\r", looks=((0, 0), (250, 1)) * 200))
    assert sum(read) <= 3 * 302 * 2
    assert _lines(look["blocks"])[0][2] == [("가" * 250, ""), ("가" * 50 + "\ufffd", "b")]


def test_a_secret_that_the_end_of_the_drawing_cuts_in_two_is_not_drawn(tmp_path: Path) -> None:
    key = "".join(f"<w:r><w:t>{part}</w:t></w:r>" for part in ("-----BEGIN RSA PRI", "VATE KEY----- " + "MIIE" * 16))
    look = _pane(_docx(tmp_path / "a.docx", f"<w:p><w:r><w:t>{'가' * 11_990}</w:t></w:r></w:p><w:p>{key}</w:p>"))
    assert "비밀값" in look["reason"]
    groups = "\n".join(f"{at},,{group}," for at, group in enumerate(["123453", "234564", "345675", "456786", "567897", "111111", "222222", "333333"]))
    (tmp_path / "a.csv").write_text(groups, encoding="utf-8")
    assert "비밀값" in _pane(tmp_path / "a.csv", rows=9)["reason"]
    assert "비밀값" in _pane(tmp_path / "a.csv", rows=5)["reason"]


def test_a_table_of_text_says_when_it_was_not_read_to_its_end(tmp_path: Path) -> None:
    path = tmp_path / "a.csv"
    path.write_text("".join(f"{at},{'가' * 3_000}\n" for at in range(100)), encoding="utf-8")
    look = _pane(path, rows=60)
    assert (len(look["rows"]) < 60, look["more"]) == (True, True)
    assert look["rows"][0]["cells"][1] == "가" * 400 + "…"
    assert "앞 400자만" in look["note"]


def test_a_workbook_that_hides_every_sheet_shows_the_first_as_hidden(tmp_path: Path) -> None:
    path = _ledger(tmp_path / "a.xlsx")
    with zipfile.ZipFile(path) as old, zipfile.ZipFile(tmp_path / "b.xlsx", "w") as new:
        for name in old.namelist():
            data = old.read(name)
            new.writestr(name, data.replace(b'state="visible"', b'state="hidden"') if name == "xl/workbook.xml" else data)
    look = _pane(tmp_path / "b.xlsx")
    assert (look["shape"], look["at"], look["sheets"][0]["hidden"]) == ("sheet", 0, True)


def test_a_page_of_deeply_nested_tables_is_given(run: tuple[TestClient, str, Path]) -> None:  # noqa: F811
    client, run_id, root = run
    path = _docx(root / "a.docx", "<w:tbl><w:tr><w:tc>" * 40 + "<w:p><w:r><w:t>속</w:t></w:r></w:p>" + "</w:tc></w:tr></w:tbl>" * 40)
    asked = client.get(f"/api/runs/{run_id}/source-document-pane", params={"path": str(path)})
    assert (asked.status_code, "속" in asked.text) == (200, True)
