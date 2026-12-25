"""Word export of a report: real styles, a repeated header row, page numbers as fields.

An examiner edits this file, so headings, bullets, tables and remarks are paragraph and table styles, not
direct formatting: changing a style in Word changes the whole report.
"""

from __future__ import annotations

import zipfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from xml.sax.saxutils import escape

from .report_document import (
    BLANK_TEXT,
    Block,
    Bullet,
    Heading,
    Image,
    ReportDocument,
    Table,
    fitted_widths,
    plain_text,
    read_report,
)
from .report_markdown import CONTROL_PICTURES, inline_segments

# WHY: XML 1.0 forbids C0 controls other than tab, LF and CR, and Word refuses a document.xml that carries
# one. Evidence names keep them visible as control pictures, as markdown_code does, instead of dropping them.
# It also forbids U+FFFE and U+FFFF, which NTFS names can hold: shown like a lone surrogate (evidence_text.plain_text).
_CONTROLS: dict[int, int | str] = {
    code: picture for code, picture in CONTROL_PICTURES.items() if code < 0x20 and code not in (0x09, 0x0A, 0x0D)
} | {0xFFFE: "%ufffe", 0xFFFF: "%uffff"}
_FONT = "맑은 고딕"
_INK = "1A1F24"
_GREY = "6A737C"
_RULE = "D5DADE"
_TEXT_WIDTH = 9860
_LABEL_WIDTH = 2050
_EMU_PER_TWIP = 635
_PICTURE_WIDTH = 4200
_PICTURE_HEIGHT = 3000
_KEEP = "<w:keepNext/>"
_KEPT_ROWS = 25
_NAMESPACES = (
    'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
)
_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
_RELATION = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_WORD_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml"


def write_report_docx(markdown: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    report = read_report(markdown)
    pictures = [block.jpeg for block in report.blocks if isinstance(block, Image)]
    members: list[tuple[str, str | bytes]] = [
        ("[Content_Types].xml", _content_types()),
        ("_rels/.rels", _package_relations()),
        ("docProps/core.xml", _core_properties(report)),
        ("docProps/app.xml", _APP_PROPERTIES),
        ("word/document.xml", document_xml(report)),
        ("word/styles.xml", _styles()),
        ("word/numbering.xml", _NUMBERING),
        ("word/settings.xml", f'{_HEAD}<w:settings {_NAMESPACES}><w:defaultTabStop w:val="800"/></w:settings>'),
        ("word/header1.xml", _header(report)),
        ("word/footer1.xml", _footer(report)),
        ("word/_rels/document.xml.rels", _document_relations(len(pictures))),
        *((f"word/media/image{number}.jpeg", jpeg) for number, jpeg in enumerate(pictures, start=1)),
    ]
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members:
            # WHY: a missing export can be restored without changing its recorded SHA-256 only
            # if DOCX member metadata does not depend on the time or platform of the re-export.
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            archive.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)


def document_xml(report: ReportDocument) -> str:
    return (
        f"{_HEAD}<w:document {_NAMESPACES} "
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>'
        + "".join(_block_xml(report.blocks))
        + '<w:sectPr><w:headerReference w:type="default" r:id="rId3"/><w:footerReference w:type="default" r:id="rId4"/>'
        '<w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1360" w:right="1020" w:bottom="1130" w:left="1020" w:header="620" w:footer="560" w:gutter="0"/>'
        "</w:sectPr></w:body></w:document>"
    )


def _block_xml(blocks: Sequence[Block]) -> Iterable[str]:
    picture = 0
    for block, following in zip(blocks, (*blocks[1:], None), strict=True):
        if isinstance(block, Heading):
            yield _paragraph(block.text, "Title" if block.level == 1 else f"Heading{block.level - 1}")
        elif isinstance(block, Bullet):
            yield _paragraph(block.text, "ListBullet", f'<w:numPr><w:ilvl w:val="{min(block.depth, 2)}"/><w:numId w:val="1"/></w:numPr>')
        elif isinstance(block, Table):
            yield _table(block, keep=isinstance(following, Image) and len(block.rows) <= _KEPT_ROWS)
        elif isinstance(block, Image):
            picture += 1
            yield _picture(block, picture)
        else:
            keep = _KEEP if isinstance(following, (Table, Bullet)) else ""
            yield _paragraph(block.text, {"hint": "Remark", "code": "Code"}.get(block.kind, "Normal"), keep, literal=block.kind == "code")


def _paragraph(text: str, style: str, properties: str = "", *, literal: bool = False) -> str:
    return f'<w:p><w:pPr><w:pStyle w:val="{style}"/>{properties}</w:pPr>{_runs(text, literal=literal)}</w:p>'


_RUN_STYLES = {"strong": "<w:rPr><w:b/></w:rPr>", "code": '<w:rPr><w:rStyle w:val="Literal"/></w:rPr>'}


def _runs(text: str, *, literal: bool = False) -> str:
    segments = [("text", text)] if literal else inline_segments(text)
    return "".join(
        "<w:r><w:br/></w:r>"
        if kind == "break"
        else f'<w:r>{_RUN_STYLES.get(kind, "")}'
        f'<w:t xml:space="preserve">{escape(run.translate(_CONTROLS))}</w:t></w:r>'
        for kind, run in segments
    )


def _table(table: Table, *, keep: bool) -> str:
    widths = [_LABEL_WIDTH, _TEXT_WIDTH - _LABEL_WIDTH] if table.is_facts else _column_widths(table)
    look = 'w:firstRow="0" w:firstColumn="1"' if table.is_facts else 'w:firstRow="1" w:firstColumn="0"'
    header = "" if table.is_facts else _row(table.header, widths, "<w:cantSplit/><w:tblHeader/>")
    return (
        f'<w:tbl><w:tblPr><w:tblStyle w:val="{"ReportFacts" if table.is_facts else "ReportTable"}"/>'
        f'<w:tblW w:w="{sum(widths)}" w:type="dxa"/><w:tblLayout w:type="fixed"/>'
        f'<w:tblLook w:val="04A0" {look} w:lastRow="0" w:lastColumn="0" w:noHBand="1" w:noVBand="1"/></w:tblPr><w:tblGrid>'
        + "".join(f'<w:gridCol w:w="{width}"/>' for width in widths)
        + f"</w:tblGrid>{header}"
        # WHY: a row taller than a page (a long evidence note) must be able to continue on the next one.
        + "".join(_row(cells, widths, "<w:cantSplit/>" if sum(map(len, cells)) < 1500 else "", keep=keep) for cells in table.rows)
        + f'</w:tbl><w:p><w:pPr><w:pStyle w:val="TableGap"/>{_KEEP if keep else ""}</w:pPr></w:p>'
    )


def _column_widths(table: Table) -> list[int]:
    natural = [
        max(sum(175 if ord(char) > 0x7E else 105 for char in line) + 260 for cell in column for line in plain_text(cell).split("\n"))
        for column in zip(table.header, *table.rows, strict=True)
    ]
    return [int(width) for width in fitted_widths(natural, _TEXT_WIDTH)]


def _row(cells: Sequence[str], widths: Sequence[int], properties: str, *, keep: bool = False) -> str:
    return (
        f'<w:tr>{f"<w:trPr>{properties}</w:trPr>" if properties else ""}'
        + "".join(
            f'<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/></w:tcPr>'
            f'{_paragraph("" if plain_text(cell) == BLANK_TEXT else cell, "TableText", _KEEP if keep else "")}</w:tc>'
            for cell, width in zip(cells, widths, strict=True)
        )
        + "</w:tr>"
    )


def _picture(image: Image, number: int) -> str:
    scale = min(_PICTURE_WIDTH / image.width, _PICTURE_HEIGHT / image.height)
    size = f'cx="{int(image.width * scale) * _EMU_PER_TWIP}" cy="{int(image.height * scale) * _EMU_PER_TWIP}"'
    alt = escape(image.alt, {'"': "&quot;"})
    return (
        '<w:p><w:pPr><w:pStyle w:val="Picture"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
        f'<wp:extent {size}/><wp:docPr id="{number}" name="그림 {number}" descr="{alt}"/>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic>'
        f'<pic:nvPicPr><pic:cNvPr id="{number}" name="image{number}.jpeg"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="rIdImage{number}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext {size}/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        "</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
        + _paragraph(escape_markdown(image.alt), "Caption")
    )


def escape_markdown(text: str) -> str:
    return text.replace("\\", "\\\\").replace("*", "\\*").replace("`", "\\`")


def _header(report: ReportDocument) -> str:
    case = f"사건번호 {report.case_number}" if report.case_number else ""
    return f'{_HEAD}<w:hdr {_NAMESPACES}>{_edge("Header", report.title, _text_run(case))}</w:hdr>'


def _footer(report: ReportDocument) -> str:
    number = f"보고서 번호 {report.report_id}" if report.report_id else ""
    return f'{_HEAD}<w:ftr {_NAMESPACES}>{_edge("Footer", number, _field("PAGE") + _text_run(" / ") + _field("NUMPAGES"))}</w:ftr>'


def _edge(style: str, left: str, right: str) -> str:
    return f'<w:p><w:pPr><w:pStyle w:val="{style}"/></w:pPr>{_text_run(left)}<w:r><w:tab/></w:r>{right}</w:p>'


def _text_run(text: str) -> str:
    return f'<w:r><w:t xml:space="preserve">{escape(text.translate(_CONTROLS))}</w:t></w:r>'


def _field(name: str) -> str:
    return f'<w:fldSimple w:instr=" {name} "><w:r><w:t>1</w:t></w:r></w:fldSimple>'


def _styles() -> str:
    def style(
        name: str, title: str, *, size: float = 10, color: str = _INK, bold: bool = False, before: int = 0, after: int = 100,
        paragraph: str = "", based: str = "Normal", following: str = "Normal", quick: bool = True, outline: int | None = None,
    ) -> str:
        default = 'w:default="1" ' if name == "Normal" else ""
        ink = f'<w:color w:val="{color}"/>' if color != _INK else ""
        return (
            f'<w:style w:type="paragraph" {default}w:styleId="{name}">'
            f'<w:name w:val="{title}"/>'
            + ("" if name == "Normal" else f'<w:basedOn w:val="{based}"/><w:next w:val="{following}"/>')
            + ("<w:qFormat/>" if quick else "")
            + f'<w:pPr>{paragraph}<w:spacing w:before="{before}" w:after="{after}" w:line="264" w:lineRule="auto"/>'
            + (f'<w:outlineLvl w:val="{outline}"/>' if outline is not None else "")
            + f'</w:pPr><w:rPr>{"<w:b/>" if bold else ""}{ink}<w:sz w:val="{int(size * 2)}"/></w:rPr></w:style>'
        )

    rule = f'<w:pBdr><w:bottom w:val="single" w:sz="12" w:space="3" w:color="{_INK}"/></w:pBdr>'
    tab = '<w:tabs><w:tab w:val="right" w:pos="9860"/></w:tabs>'

    def table_style(name: str, title: str, conditional: str) -> str:
        return (
            f'<w:style w:type="table" w:styleId="{name}"><w:name w:val="{title}"/><w:qFormat/><w:tblPr><w:tblBorders>'
            f'<w:top w:val="single" w:sz="6" w:space="0" w:color="9AA4AD"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="{_RULE}"/>'
            f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{_RULE}"/></w:tblBorders>'
            '<w:tblCellMar><w:top w:w="50" w:type="dxa"/><w:left w:w="110" w:type="dxa"/><w:bottom w:w="50" w:type="dxa"/>'
            f'<w:right w:w="110" w:type="dxa"/></w:tblCellMar></w:tblPr>{conditional}</w:style>'
        )

    first_row = '<w:tblStylePr w:type="firstRow"><w:rPr><w:b/></w:rPr><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="EEF1F3"/></w:tcPr></w:tblStylePr>'
    first_column = '<w:tblStylePr w:type="firstCol"><w:rPr><w:b/><w:color w:val="4B555E"/></w:rPr></w:tblStylePr>'
    return (
        f"{_HEAD}<w:styles {_NAMESPACES}><w:docDefaults><w:rPrDefault><w:rPr>"
        f'<w:rFonts w:ascii="{_FONT}" w:eastAsia="{_FONT}" w:hAnsi="{_FONT}" w:cs="{_FONT}"/><w:color w:val="{_INK}"/><w:sz w:val="20"/>'
        '<w:lang w:val="en-US" w:eastAsia="ko-KR"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:autoSpaceDE w:val="0"/><w:autoSpaceDN w:val="0"/></w:pPr></w:pPrDefault></w:docDefaults>'
        + style("Normal", "Normal")
        + style("Title", "Title", size=20, bold=True, after=220)
        + style("Heading1", "heading 1", size=14, bold=True, before=460, after=160, paragraph=f"<w:keepNext/>{rule}", outline=0)
        + style("Heading2", "heading 2", size=11.5, bold=True, before=280, after=110, paragraph="<w:keepNext/>", outline=1)
        + style("Heading3", "heading 3", size=11, bold=True, before=240, after=90, paragraph="<w:keepNext/>", outline=2)
        + style("ListBullet", "List Bullet", after=40, following="ListBullet")
        + style("Remark", "Remark", color=_GREY)
        + style("Code", "Code", size=9)
        + style("TableText", "Table Text", size=9, after=0, following="TableText")
        + style("TableGap", "Table Gap", size=4, after=60, quick=False)
        + style("Picture", "Picture", after=20, paragraph="<w:keepNext/>")
        + style("Caption", "caption", size=9, color=_GREY, after=160)
        + style("Header", "header", size=8, color=_GREY, after=0, paragraph=tab, quick=False)
        + style("Footer", "footer", size=8, color=_GREY, after=0, paragraph=tab, quick=False)
        # WHY: Malgun Gothic draws the backslash of a Windows path as a won sign; an evidence path must read as it is.
        # Word 16 ignored this font while the document language for Latin text was ko-KR.
        + '<w:style w:type="character" w:styleId="Literal"><w:name w:val="Literal"/><w:rPr>'
        '<w:rFonts w:ascii="Segoe UI" w:hAnsi="Segoe UI" w:cs="Segoe UI"/></w:rPr></w:style>'
        + table_style("ReportTable", "Report Table", first_row)
        + table_style("ReportFacts", "Report Facts", first_column)
        + "</w:styles>"
    )


_NUMBERING = (
    f'{_HEAD}<w:numbering {_NAMESPACES}><w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'
    + "".join(
        f'<w:lvl w:ilvl="{level}"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="{mark}"/><w:lvlJc w:val="left"/>'
        f'<w:pPr><w:ind w:left="{340 * (level + 1)}" w:hanging="240"/></w:pPr></w:lvl>'
        for level, mark in enumerate(("•", "-", "·"))
    )
    + '</w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>'
)


def _content_types() -> str:
    parts = (
        ("/word/document.xml", f"{_WORD_TYPE}.document.main+xml"),
        ("/word/styles.xml", f"{_WORD_TYPE}.styles+xml"),
        ("/word/numbering.xml", f"{_WORD_TYPE}.numbering+xml"),
        ("/word/settings.xml", f"{_WORD_TYPE}.settings+xml"),
        ("/word/header1.xml", f"{_WORD_TYPE}.header+xml"),
        ("/word/footer1.xml", f"{_WORD_TYPE}.footer+xml"),
        ("/docProps/core.xml", "application/vnd.openxmlformats-package.core-properties+xml"),
        ("/docProps/app.xml", "application/vnd.openxmlformats-officedocument.extended-properties+xml"),
    )
    return (
        f'{_HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/><Default Extension="jpeg" ContentType="image/jpeg"/>'
        + "".join(f'<Override PartName="{name}" ContentType="{kind}"/>' for name, kind in parts)
        + "</Types>"
    )


def _relations(rows: Iterable[tuple[str, str, str]]) -> str:
    return (
        f'{_HEAD}<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        + "".join(f'<Relationship Id="{name}" Type="{kind}" Target="{target}"/>' for name, kind, target in rows)
        + "</Relationships>"
    )


def _package_relations() -> str:
    return _relations(
        (
            ("rId1", f"{_RELATION}/officeDocument", "word/document.xml"),
            ("rId2", "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties", "docProps/core.xml"),
            ("rId3", f"{_RELATION}/extended-properties", "docProps/app.xml"),
        )
    )


def _document_relations(pictures: int) -> str:
    return _relations(
        (
            ("rId1", f"{_RELATION}/styles", "styles.xml"),
            ("rId2", f"{_RELATION}/numbering", "numbering.xml"),
            ("rId3", f"{_RELATION}/header", "header1.xml"),
            ("rId4", f"{_RELATION}/footer", "footer1.xml"),
            ("rId5", f"{_RELATION}/settings", "settings.xml"),
            *((f"rIdImage{number}", f"{_RELATION}/image", f"media/image{number}.jpeg") for number in range(1, pictures + 1)),
        )
    )


def _core_properties(report: ReportDocument) -> str:
    return (
        f"{_HEAD}<cp:coreProperties "
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>{escape(report.title.translate(_CONTROLS))}</dc:title><dc:creator>Rapid</dc:creator>"
        "<cp:lastModifiedBy>Rapid</cp:lastModifiedBy></cp:coreProperties>"
    )


_APP_PROPERTIES = (
    f'{_HEAD}<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
    "<Application>Rapid</Application></Properties>"
)
