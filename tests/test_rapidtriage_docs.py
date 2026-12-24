from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
import unittest
import warnings
import zipfile
from collections.abc import Callable, Sequence
from dataclasses import asdict
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET

from rapidtriage.cli import main
from rapidtriage.core.docs import (
    MAX_EXTRACT_TEXT_BYTES,
    MAX_ZIP_TEXT_MEMBER_COUNT,
    DocsIndexBuilder,
    TextExtractionTooLarge,
    extract_document_text,
    extract_redacted_text,
    extract_text,
    json_default,
    query_docs_index,
    redact_document_text,
    run_docs_search,
    scan_document_candidates,
    search_docs_index_payload,
    tokenize_index_terms,
    write_result,
)
from rapidtriage.core.models import DocumentCandidate
from rapidtriage.core.safe_xml import UnsafeXmlError


def write_minimal_docx(path: Path, text: str) -> None:
    xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", "")
        archive.writestr("word/document.xml", xml)


def write_minimal_pdf(path: Path, text: str) -> None:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin-1")
    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append(b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n")
    objects.append(f"4 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1") + stream + b"\nendstream endobj\n")
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for item in objects:
        offsets.append(len(output))
        output.extend(item)
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(offsets)}\n".encode("latin-1"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("latin-1"))
    output.extend(
        (
            f"trailer << /Root 1 0 R /Size {len(offsets)} >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("latin-1")
    )
    path.write_bytes(bytes(output))


def write_minimal_xlsx(path: Path, text: str) -> None:
    # WHY: A ZIP with only the shared-strings part checks that search can recover text without any worksheet references.
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{text}</t></si></sst>")


XLSX_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XLSX_RELS_PART = "xl/_rels/workbook.xml.rels"


def damage_zip_member(
    path: Path, member: str, *, method: int | None = None, flags: int | None = None, size: int | None = None, offset: int | None = None,
) -> None:
    """Rewrite ``member``'s compression method, flag bits, uncompressed size or local header offset in the ZIP
    central directory, where zipfile reads them."""
    data = bytearray(path.read_bytes())
    at = data.find(b"PK\x01\x02")
    while at != -1:
        name_length = struct.unpack_from("<H", data, at + 28)[0]
        if data[at + 46 : at + 46 + name_length] == member.encode():
            for field, value, layout in ((10, method, "<H"), (8, flags, "<H"), (24, size, "<I"), (42, offset, "<I")):
                if value is not None:
                    struct.pack_into(layout, data, at + field, value)
        at = data.find(b"PK\x01\x02", at + 4)
    path.write_bytes(bytes(data))


def damage_compressed_member(path: Path, member: str, compress_type: int) -> None:
    """Rewrite ``path`` with ``member`` compressed by ``compress_type`` and the start of its stream invalid, so
    inflating it fails."""
    with zipfile.ZipFile(path) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data, compress_type=compress_type if name == member else zipfile.ZIP_STORED)
        info = archive.getinfo(member)
    raw = bytearray(path.read_bytes())
    # WHY: a ZIP LZMA member's data starts with a 2-byte version and 2-byte size before its 5-byte properties.
    start = info.header_offset + 30 + len(info.filename.encode()) + len(info.extra) + (4 if compress_type == zipfile.ZIP_LZMA else 0)
    raw[start : start + 5] = b"\xff" * 5
    path.write_bytes(bytes(raw))


def damage_local_header(path: Path, member: str) -> None:
    """Overwrite the signature of ``member``'s local file header, which zipfile checks only when it reads the member."""
    with zipfile.ZipFile(path) as archive:
        offset = archive.getinfo(member).header_offset
    raw = bytearray(path.read_bytes())
    raw[offset : offset + 4] = b"XXXX"
    path.write_bytes(bytes(raw))


def write_xlsx_workbook(path: Path, shared: list[str], sheets: list[tuple[str, str, str]]) -> None:
    """Workbook whose sheets (name, rels Target, sheetData XML) resolve through workbook.xml.rels.

    OOXML part names are arbitrary; Excel writes ``sheetN.xml`` but other producers do not.
    """
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "xl/workbook.xml",
            f'<workbook xmlns:r="{XLSX_REL}"><sheets>'
            + "".join(f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>' for i, (name, _, _) in enumerate(sheets, 1))
            + "</sheets></workbook>",
        )
        archive.writestr(
            "xl/_rels/workbook.xml.rels",
            "<Relationships>"
            + "".join(
                f'<Relationship Id="rId{i}" Type="{XLSX_REL}/worksheet" Target="{target}"/>'
                for i, (_, target, _) in enumerate(sheets, 1)
            )
            + "</Relationships>",
        )
        for _, target, data in sheets:
            part = target.lstrip("/") if target.startswith("/") else f"xl/{target}"
            archive.writestr(part, f"<worksheet><sheetData>{data}</sheetData></worksheet>")
        archive.writestr("xl/sharedStrings.xml", "<sst>" + "".join(f"<si><t>{s}</t></si>" for s in shared) + "</sst>")


def write_minimal_xlsx_workbook(path: Path, text: str) -> None:
    write_xlsx_workbook(path, [text], [("Sheet1", "worksheets/data.xml", '<row><c r="A1" t="s"><v>0</v></c></row>')])


# WHY: BitLocker recovery-password format: every 6-digit group is a multiple of 11 and at most 720885, so this key passes the checksum.
RECOVERY_GROUPS = ["000011", "000022", "000033", "000044", "000055", "000066", "000077", "000088"]
RECOVERY_KEY = "-".join(RECOVERY_GROUPS)


def recovery_key(number: int) -> str:
    """A distinct checksum-valid recovery password per ``number`` (see :data:`RECOVERY_GROUPS`)."""
    return "-".join(f"{11 * (8 * number + group + 1):06d}" for group in range(8))


SECRET_NOTICE = "비밀값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함)"
UNMASKED_SECRET_NOTICE = (
    "비밀값으로 보이는 값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함). 그 값이 가려지지 않았을 수 있습니다"
)
# WHY: the evidence extraction before tracked-change and cell labels joined every non-blank XML text node of these parts with a space.
PRE_LAYOUT_PARTS = {"docx": ("word/document.xml",), "pptx": ("ppt/slides/slide",), "xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet")}


def pre_layout_text(path: Path, kind: str) -> str:
    with zipfile.ZipFile(path) as archive:
        names = [name for name in archive.namelist() if name.endswith(".xml") and name.startswith(PRE_LAYOUT_PARTS[kind])]
        return " ".join(
            node.text.strip() for name in names for node in ET.fromstring(archive.read(name)).iter() if node.text and node.text.strip()
        )


def write_docx_body(path: Path, body_xml: str) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body>{body_xml}</w:body></w:document>",
        )
    return path


def write_minimal_pptx(path: Path, text: str) -> None:
    xml = (
        '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        f"<p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("ppt/slides/slide1.xml", xml)


def write_minimal_odt(path: Path, text: str) -> None:
    xml = (
        '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        f"<office:body><office:text><text:p>{text}</text:p></office:text></office:body></office:document-content>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("content.xml", xml)


def write_minimal_msg(path: Path, text: str) -> None:
    path.write_bytes(
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        + b"\x00" * 64
        + "Subject: Outlook Fixture".encode("utf-16le")
        + b"\x00\x00"
        + text.encode("utf-16le")
    )


def write_minimal_mail_container(path: Path, text: str) -> None:
    path.write_bytes(
        b"!BDN"
        + b"\x00" * 128
        + "From: alice@example.test".encode("utf-16le")
        + b"\x00\x00"
        + "Subject: Mailbox Fixture".encode("utf-16le")
        + b"\x00\x00"
        + text.encode("utf-16le")
    )


class RapidTriageDocsTests(unittest.TestCase):
    def test_docx_tracked_deletion_remains_searchable_and_is_labeled_in_preview(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "review.docx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "word/document.xml",
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    '<w:body><w:p><w:r><w:t xml:space="preserve">Before </w:t></w:r>'
                    '<w:del w:id="1" w:author="Synthetic">'
                    '<w:r><w:delText>Invoice</w:delText></w:r>'
                    '<w:r><w:delText>Obsolete</w:delText></w:r></w:del>'
                    '<w:ins w:id="2" w:author="Synthetic"><w:r><w:t xml:space="preserve"> New</w:t></w:r></w:ins>'
                    '</w:p></w:body></w:document>',
                )
            result = run_docs_search(root, ["InvoiceObsolete"])
            self.assertEqual([Path(hit["path"]).name for hit in result["results"]], ["review.docx"])
            preview, _ = extract_redacted_text(path, "docx", include_layout=True)
            self.assertEqual(preview, "Before [추적 삭제: InvoiceObsolete] New")

    def test_docx_search_separates_live_text_and_deleted_spans(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            path = root / "review.docx"
            index = root / "docs-index.json"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "word/document.xml",
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    '<w:body><w:p><w:r><w:t>Inv</w:t></w:r>'
                    '<w:del w:id="1" w:author="Synthetic"><w:r><w:delText>Obso</w:delText></w:r>'
                    '<w:r><w:delText>lete</w:delText></w:r></w:del>'
                    '<w:del w:id="2" w:author="Synthetic"><w:r><w:delText>Archived</w:delText></w:r></w:del>'
                    '<w:r><w:t>oice</w:t></w:r></w:p></w:body></w:document>',
                )
            expected = ["invoice", "obsolete", "archived"]
            fused = ["invobsolete", "obsoletearchived", "archivedoice"]
            keywords = expected + fused
            result = run_docs_search(root, keywords, index_output=index)
            indexed = query_docs_index(index, keywords)

        self.assertEqual([hit["matched_keywords"] for hit in result["results"]], [expected])
        self.assertEqual([hit["path"] for hit in indexed["results"]], [str(path)])
        self.assertEqual(indexed["summary"]["missing_terms"], fused)

    def test_docx_field_instructions_are_searchable_but_not_preview_text(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "field.docx"
            index = root / "docs-index.json"
            with zipfile.ZipFile(source, "w") as archive:
                archive.writestr(
                    "word/document.xml",
                    '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    '<w:body><w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
                    '<w:del w:id="1" w:author="Synthetic">'
                    '<w:r><w:delInstrText xml:space="preserve"> HYPERLINK "https://example.test/Retired</w:delInstrText></w:r>'
                    '<w:r><w:delInstrText>Needle"</w:delInstrText></w:r></w:del>'
                    '<w:r><w:instrText xml:space="preserve"> HYPERLINK "https://example.test/Field</w:instrText></w:r>'
                    '<w:r><w:instrText>Needle"</w:instrText></w:r>'
                    '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
                    '<w:r><w:t>Visible policy</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r>'
                    '</w:p></w:body></w:document>',
                )
            keywords = ["FieldNeedle", "RetiredNeedle"]
            result = run_docs_search(root, keywords, index_output=index)
            indexed = query_docs_index(index, keywords)
            preview, _ = extract_redacted_text(source, "docx", include_layout=True)

        self.assertEqual([hit["matched_keywords"] for hit in result["results"]], [["fieldneedle", "retiredneedle"]])
        self.assertEqual([Path(hit["path"]).name for hit in indexed["results"]], ["field.docx"])
        self.assertEqual(indexed["summary"]["missing_terms"], [])
        self.assertEqual(preview, "Visible policy")

    def test_xlsx_extraction_resolves_cell_references_and_keeps_unused_strings_searchable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "ledger.xlsx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("xl/sharedStrings.xml", "<sst><si><t>Quarter</t></si><si><t>Unused</t></si></sst>")
                archive.writestr(
                    "xl/worksheets/sheet.xml",
                    '<worksheet><sheetData><row r="5"><c r="B5" t="s"><v>0</v></c>'
                    '<c r="C5"><f>SUM(InvoiceTotal)</f><v>42</v></c>'
                    '<c r="D5" t="inlineStr"><is><t>Memo</t></is></c></row></sheetData></worksheet>',
                )

            text = extract_text(path, "xlsx")
            result = run_docs_search(path.parent, ["InvoiceTotal"])
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)

        # WHY: Unreferenced strings can survive earlier edits and still provide evidence for keyword search.
        self.assertEqual(text.split(), ["Quarter", "SUM(InvoiceTotal)", "42", "Memo", "Unused"])
        self.assertEqual([Path(hit["path"]).name for hit in result["results"]], ["ledger.xlsx"])
        self.assertEqual(
            preview.splitlines(),
            [
                "xl/worksheets/sheet.xml",
                "B5: Quarter\tC5: 42\tD5: Memo",
                "",
                "xl/sharedStrings.xml (셀이 참조하지 않는 공유 문자열)",
                "Unused",
            ],
        )

    def test_xlsx_phonetic_annotations_are_searchable_but_not_part_of_cell_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "reading.xlsx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "xl/sharedStrings.xml",
                    '<sst><si><t>漢字</t><rPh sb="0" eb="2"><t>カンジ</t></rPh></si></sst>',
                )
                archive.writestr(
                    "xl/worksheets/sheet.xml",
                    '<worksheet><sheetData><row><c r="A1" t="s"><v>0</v></c>'
                    '<c r="B1" t="inlineStr"><is><r><t>日</t></r><r><t>本</t></r>'
                    '<rPh sb="0" eb="2"><t>ニホン</t></rPh></is></c></row></sheetData></worksheet>',
                )
            text = extract_text(path, "xlsx")
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)
        self.assertEqual(preview.splitlines()[1], "A1: 漢字\tB1: 日本")
        self.assertEqual(text.split(), ["漢字", "日本", "カンジ", "ニホン"])

    def test_xlsx_extraction_finds_worksheets_through_workbook_relationships(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "payments.xlsx"
            write_xlsx_workbook(
                path,
                ["Payee", "ORPHAN-SHARED-STRING", "Archived"],
                [
                    ("Payments", "worksheets/data.xml", '<row><c r="A1" t="s"><v>0</v></c></row>'),
                    ("Old", "/xl/archive/old.xml", '<row><c r="B2" t="s"><v>2</v></c></row>'),
                ],
            )

            text = extract_text(path, "xlsx")
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)

        self.assertEqual(text.split(), ["Payee", "Archived", "ORPHAN-SHARED-STRING"])
        self.assertEqual(
            preview.splitlines(),
            [
                "Payments (xl/worksheets/data.xml)",
                "A1: Payee",
                "",
                "Old (xl/archive/old.xml)",
                "B2: Archived",
                "",
                "xl/sharedStrings.xml (셀이 참조하지 않는 공유 문자열)",
                "ORPHAN-SHARED-STRING",
            ],
        )

    def test_xlsx_text_survives_a_damaged_workbook_index(self) -> None:
        sheet = '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Wire ZEBRA9931</t></is></c></row></sheetData></worksheet>'
        workbook = f'<workbook xmlns:r="{XLSX_REL}"><sheets><sheet name="Ledger" r:id="rId1"/></sheets></workbook>'
        rels = f'<Relationships><Relationship Id="rId1" Type="{XLSX_REL}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'
        dtd = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "b">]>'
        cases: dict[str, tuple[str, str, Callable[[Path], None] | None]] = {
            "malformed relationships": (workbook, "<Relationships><broken", None),
            "malformed workbook": ("<workbook><nope", rels, None),
            "DTD in relationships": (workbook, f"{dtd}<Relationships/>", None),
            "DTD in workbook": (f"{dtd}{workbook}", rels, None),
            "empty relationships": (workbook, "", None),
            "workbook in an unknown encoding": (f'<?xml version="1.0" encoding="x-unknown"?>{workbook}', rels, None),
            # WHY: the stored member is written as given; flipping its bytes after the CRC was recorded corrupts only it.
            "relationships failing their CRC": (
                workbook, rels.replace("rId1", "rIdX"), lambda path: path.write_bytes(path.read_bytes().replace(b"rIdX", b"rId1")),
            ),
            "relationships flagged as encrypted": (workbook, rels, lambda path: damage_zip_member(path, XLSX_RELS_PART, flags=1)),
            "workbook with an unsupported compression method": (
                workbook, rels, lambda path: damage_zip_member(path, "xl/workbook.xml", method=99),
            ),
            "workbook with damaged LZMA properties": (
                workbook, rels, lambda path: damage_compressed_member(path, "xl/workbook.xml", zipfile.ZIP_LZMA),
            ),
            "workbook with a damaged deflate stream": (
                workbook, rels, lambda path: damage_compressed_member(path, "xl/workbook.xml", zipfile.ZIP_DEFLATED),
            ),
            "relationships with a damaged bzip2 stream": (
                workbook, rels, lambda path: damage_compressed_member(path, XLSX_RELS_PART, zipfile.ZIP_BZIP2),
            ),
            # WHY: the first member's local header is the file's ZIP signature, which the document scan checks.
            "relationships with a damaged local header": (workbook, rels, lambda path: damage_local_header(path, XLSX_RELS_PART)),
            "relationships placed past the end of the file": (
                workbook, rels, lambda path: damage_zip_member(path, XLSX_RELS_PART, offset=0x7FFF_FFFF),
            ),
            # WHY: one damaged central-directory byte declares a member of a few hundred bytes past the member size limit.
            "workbook overstating its size": (workbook, rels, lambda path: damage_zip_member(path, "xl/workbook.xml", size=0x0B00_0000)),
            "relationships overstating their size": (
                workbook, rels, lambda path: damage_zip_member(path, XLSX_RELS_PART, size=0x0B00_0000),
            ),
        }
        for name, (workbook_xml, rels_xml, damage) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "ledger.xlsx"
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("xl/workbook.xml", workbook_xml)
                    archive.writestr(XLSX_RELS_PART, rels_xml)
                    archive.writestr("xl/worksheets/sheet1.xml", sheet)
                if damage is not None:
                    damage(path)

                self.assertEqual(extract_text(path, "xlsx"), "Wire ZEBRA9931")
                self.assertEqual(
                    extract_redacted_text(path, "xlsx", include_layout=True), ("xl/worksheets/sheet1.xml\nA1: Wire ZEBRA9931", False),
                )
                result = run_docs_search(Path(temp), ["zebra9931"])
                self.assertEqual([candidate["text_status"] for candidate in result["candidates"]], ["ok"])
                self.assertEqual([hit["matched_keywords"] for hit in result["results"]], [["zebra9931"]])

    def test_xlsx_part_only_the_layout_reads_is_unreadable_keeps_the_flat_text(self) -> None:
        sheet = '<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{}</t></is></c></row></sheetData></worksheet>'
        workbook = f'<workbook xmlns:r="{XLSX_REL}"><sheets><sheet name="Odd" r:id="rId1"/></sheets></workbook>'
        cases: dict[str, tuple[str, str, Callable[[Path], None] | None]] = {
            "malformed worksheet without the sheet prefix": ("worksheets/data.xml", "<worksheet><broken", None),
            "worksheet without the sheet prefix declaring a DTD": (
                "worksheets/data.xml", '<?xml version="1.0"?><!DOCTYPE w [<!ENTITY a "b">]><worksheet/>', None,
            ),
            "worksheet without the sheet prefix in a multi-byte legacy encoding": (
                "worksheets/data.xml", '<?xml version="1.0" encoding="euc-kr"?><worksheet/>', None,
            ),
            "worksheet without the sheet prefix flagged as encrypted": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_zip_member(path, "xl/worksheets/data.xml", flags=1),
            ),
            "worksheet without the sheet prefix with an unsupported compression method": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_zip_member(path, "xl/worksheets/data.xml", method=99),
            ),
            "worksheet without the sheet prefix with damaged LZMA properties": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_compressed_member(path, "xl/worksheets/data.xml", zipfile.ZIP_LZMA),
            ),
            "worksheet without the sheet prefix with a damaged deflate stream": (
                "worksheets/data.xml",
                "<worksheet/>",
                lambda path: damage_compressed_member(path, "xl/worksheets/data.xml", zipfile.ZIP_DEFLATED),
            ),
            "worksheet without the sheet prefix with a damaged bzip2 stream": (
                "worksheets/data.xml",
                "<worksheet/>",
                lambda path: damage_compressed_member(path, "xl/worksheets/data.xml", zipfile.ZIP_BZIP2),
            ),
            "worksheet without the sheet prefix failing its CRC": (
                "worksheets/data.xml",
                "<worksheet><x>QQQX</x></worksheet>",
                lambda path: path.write_bytes(path.read_bytes().replace(b"QQQX", b"QQQY")),
            ),
            "worksheet without the sheet prefix with a damaged local header": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_local_header(path, "xl/worksheets/data.xml"),
            ),
            "worksheet without the sheet prefix placed past the end of the file": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_zip_member(path, "xl/worksheets/data.xml", offset=0x7FFF_FFFF),
            ),
            "worksheet without the sheet prefix overstating its size": (
                "worksheets/data.xml", "<worksheet/>", lambda path: damage_zip_member(path, "xl/worksheets/data.xml", size=0x0B00_0000),
            ),
            "relationship naming a non-XML member": ("media/image1.png", "\x89PNG\r\n\x1a\n\x00\x00", None),
        }
        for name, (target, data, damage) in cases.items():
            for text, masked in (("Wire ZEBRA9931", False), (f"Key {RECOVERY_KEY}", True)):
                with self.subTest(name, masked=masked), tempfile.TemporaryDirectory() as temp:
                    path = Path(temp) / "ledger.xlsx"
                    with zipfile.ZipFile(path, "w") as archive:
                        archive.writestr("xl/workbook.xml", workbook)
                        archive.writestr(
                            XLSX_RELS_PART,
                            f'<Relationships><Relationship Id="rId1" Type="{XLSX_REL}/worksheet" Target="{target}"/></Relationships>',
                        )
                        archive.writestr(f"xl/{target}", data)
                        archive.writestr("xl/worksheets/sheet1.xml", sheet.format(text))
                    if damage is not None:
                        damage(path)
                    flat = redact_document_text(path, pre_layout_text(path, "xlsx"))

                    self.assertEqual(extract_redacted_text(path, "xlsx"), (flat, masked))
                    preview = f"{SECRET_NOTICE}\n\n{flat}" if masked else flat
                    self.assertEqual(extract_redacted_text(path, "xlsx", include_layout=True), (preview, masked))
                    self.assertEqual(extract_document_text(path, "xlsx").status, "ok")
                    if masked:
                        self.assertNotIn(RECOVERY_GROUPS[3], flat)

    def test_xlsx_part_only_the_layout_reads_past_a_limit_keeps_the_text(self) -> None:
        def worksheet(cells: str) -> str:
            return f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>"

        ledger = worksheet('<c r="A1" t="inlineStr"><is><t>Wire ZEBRA9931</t></is></c>')
        odd = worksheet('<c r="A1" t="inlineStr"><is><t>odd part</t></is></c>' * 20)
        rels = (
            f'<Relationships><Relationship Id="rId1" Type="{XLSX_REL}/worksheet" Target="worksheets/sheet1.xml"/>'
            f'<Relationship Id="rId2" Type="{XLSX_REL}/worksheet" Target="{{}}"/></Relationships>'
        )
        workbook = f'<workbook xmlns:r="{XLSX_REL}"><sheets><sheet name="Ledger" r:id="rId1"/><sheet name="Odd" r:id="rId2"/></sheets></workbook>'
        total = len(ledger) + 10
        repeated = {"xl/sharedStrings.xml": f"<sst><si><t>{'A' * 240}</t></si></sst>", "xl/worksheets/sheet1.xml": worksheet('<c t="s"><v>0</v></c>')}
        # WHY: each case: the ZIP parts beside the workbook index, the limits, the part only the layout reads, the preview kept.
        cases: dict[str, tuple[dict[str, str], dict[str, int], str, str | None]] = {
            "worksheet without the sheet prefix past the member count": (
                {"xl/worksheets/sheet1.xml": ledger, "xl/worksheets/data.xml": odd}, {"max_archive_member_count": 1}, "data.xml", None,
            ),
            "worksheet without the sheet prefix past the total size": (
                {"xl/worksheets/sheet1.xml": ledger, "xl/worksheets/data.xml": odd}, {"max_archive_total_bytes": total}, "data.xml", None,
            ),
            "workbook index past the total size": (
                {"xl/worksheets/sheet1.xml": ledger}, {"max_archive_total_bytes": total}, "data.xml", "xl/worksheets/sheet1.xml\nA1: Wire ZEBRA9931",
            ),
            # WHY: the ZIP part main reads alone stays inside the preview's expansion guard; the extra worksheet repeats past it.
            "worksheet without the sheet prefix past the preview's expansion guard": (
                {**repeated, "xl/worksheets/data.xml": worksheet('<c t="s"><v>0</v></c>' * 6)}, {"max_archive_total_bytes": 600}, "data.xml", None,
            ),
        }
        for name, (parts, limits, target, kept) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "ledger.xlsx"
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr("xl/workbook.xml", workbook)
                    archive.writestr(XLSX_RELS_PART, rels.format(f"worksheets/{target}"))
                    for part, data in parts.items():
                        archive.writestr(part, data)
                flat = pre_layout_text(path, "xlsx")

                self.assertEqual(extract_redacted_text(path, "xlsx", include_layout=True, **limits), (kept or flat, False))
                self.assertIn(flat.split()[0], extract_text(path, "xlsx", **limits))

                # WHY: control: the same limit tripped by a ZIP part main reads still fails the document, as in main.
                with zipfile.ZipFile(path, "a") as archive:
                    archive.writestr("xl/worksheets/sheet2.xml", parts.get("xl/worksheets/data.xml", odd))
                with self.assertRaises(TextExtractionTooLarge):
                    extract_redacted_text(path, "xlsx", include_layout=True, **limits)

    def test_xlsx_damaged_part_only_the_layout_reads_does_not_tighten_the_preview_guard(self) -> None:
        def worksheet(cells: str) -> str:
            return f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>"

        shared = ("xl/sharedStrings.xml", f"<sst><si><t>{'A' * 240}</t></si></sst>")
        ledger = worksheet('<c r="A1" t="inlineStr"><is><t>Wire ZEBRA9931</t></is></c>')
        # WHY: main's flat extraction reads a ZIP entry listed twice and a nested worksheet path; the layout reads neither again.
        cases = {
            "worksheet listed twice in the ZIP": [
                shared, ("xl/worksheets/sheet1.xml", worksheet('<c t="s"><v>0</v></c>' * 5)),
                ("xl/worksheets/sheet1.xml", worksheet('<c t="s"><v>0</v></c>' * 5)), ("xl/worksheets/sheet2.xml", ledger),
            ],
            "nested worksheet path": [
                shared, ("xl/worksheets/sheet1.xml", ledger), ("xl/worksheets/sheetx/big.xml", worksheet('<c t="s"><v>0</v></c>' * 10)),
            ],
        }
        for name, parts in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp, warnings.catch_warnings():
                warnings.simplefilter("ignore")
                path = Path(temp) / "ledger.xlsx"
                with zipfile.ZipFile(path, "w") as archive:
                    for part, data in parts:
                        archive.writestr(part, data)
                    archive.writestr("xl/worksheets/data.xml", "<worksheet/>")
                preview, _ = extract_redacted_text(path, "xlsx", include_layout=True, max_archive_total_bytes=2000)
                self.assertIn("ZEBRA9931", preview)
                damage_local_header(path, "xl/worksheets/data.xml")

                self.assertEqual(
                    extract_redacted_text(path, "xlsx", include_layout=True, max_archive_total_bytes=2000), (pre_layout_text(path, "xlsx"), False),
                )

    def test_xlsx_search_guard_does_not_depend_on_worksheet_order(self) -> None:
        def worksheet(cells: str) -> str:
            return f"<worksheet><sheetData><row>{cells}</row></sheetData></worksheet>"

        shared = "<sst>" + "".join(f"<si><t>S{i}</t></si>" for i in range(10)) + "<si><t>Wire ZEBRA9931</t></si></sst>"
        # WHY: the workbook lists one worksheet holding every value; in ZIP part-name order ten long-named parts see each value first.
        parts = [
            ("xl/sharedStrings.xml", shared),
            ("xl/worksheets/sheet999.xml", worksheet("".join(f'<c t="s"><v>{i}</v></c>' for i in range(11)))),
            *((f"xl/worksheets/sheet_{'p' * 200}_{i + 1}.xml", worksheet(f'<c t="s"><v>{i}</v></c>')) for i in range(10)),
        ]
        workbook = f'<workbook xmlns:r="{XLSX_REL}"><sheets><sheet name="All" r:id="rId1"/></sheets></workbook>'
        rels = f'<Relationships><Relationship Id="rId1" Type="{XLSX_REL}/worksheet" Target="worksheets/sheet999.xml"/></Relationships>'
        for name, workbook_xml, data in (
            ("intact", workbook, "<worksheet/>"),
            ("damaged worksheet without the sheet prefix", workbook, "<worksheet"),
            ("damaged workbook", "<workbook", "<worksheet/>"),
        ):
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "ledger.xlsx"
                with zipfile.ZipFile(path, "w") as archive:
                    for part, xml in [("xl/workbook.xml", workbook_xml), (XLSX_RELS_PART, rels), *parts, ("xl/worksheets/data.xml", data)]:
                        archive.writestr(part, xml)

                self.assertIn("ZEBRA9931", extract_text(path, "xlsx", max_archive_total_bytes=1800))

    def test_xlsx_workbook_index_is_not_counted_with_the_text_parts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "wide.xlsx"
            # WHY: the shared strings and these worksheets are exactly the ZIP member count main's extraction reads.
            sheets = [("S1", "worksheets/sheet1.xml", '<row><c r="A1" t="s"><v>0</v></c></row>')]
            sheets += [(f"S{i}", f"worksheets/sheet{i}.xml", "") for i in range(2, MAX_ZIP_TEXT_MEMBER_COUNT)]
            write_xlsx_workbook(path, ["Wire ZEBRA9931"], sheets)

            self.assertEqual(extract_text(path, "xlsx"), "Wire ZEBRA9931")
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)
            self.assertEqual(preview, "S1 (xl/worksheets/sheet1.xml)\nA1: Wire ZEBRA9931")
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr(f"xl/worksheets/sheet{MAX_ZIP_TEXT_MEMBER_COUNT}.xml", "<worksheet/>")
            with self.assertRaisesRegex(TextExtractionTooLarge, "too many text extraction members"):
                extract_text(path, "xlsx")

    def test_office_file_changing_during_collection_is_not_hidden_by_the_layout_fallback(self) -> None:
        from rapidtriage.core.collection_index import ChangedDuringCollectionError

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.xlsx"
            write_xlsx_workbook(path, ["Payee"], [("Ledger", "worksheets/sheet1.xml", '<row><c r="A1" t="s"><v>0</v></c></row>')])
            for target in ("_xlsx_listed_sheets", "_office_layout"):
                with self.subTest(target), patch(f"rapidtriage.core.docs.office_text.{target}", side_effect=ChangedDuringCollectionError(path)):
                    with self.assertRaises(ChangedDuringCollectionError):
                        extract_text(path, "xlsx")

    def test_xlsx_extraction_without_worksheets_searches_shared_strings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "strings.xlsx"
            write_minimal_xlsx(path, "Payee")

            self.assertEqual(extract_text(path, "xlsx"), "Payee")

    def test_xlsx_preview_caps_expansion_from_repeated_shared_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            path = Path(tmp_dir) / "ledger.xlsx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("xl/sharedStrings.xml", f"<sst><si><t>{'A' * 240}</t></si></sst>")
                archive.writestr(
                    "xl/worksheets/sheet1.xml",
                    '<worksheet><sheetData><row>' + '<c t="s"><v>0</v></c>' * 6 + "</row></sheetData></worksheet>",
                )

            with self.assertRaisesRegex(TextExtractionTooLarge, "spreadsheet text"):
                extract_redacted_text(path, "xlsx", include_layout=True, max_archive_total_bytes=600)
            self.assertEqual(extract_text(path, "xlsx", max_archive_total_bytes=600), "A" * 240)

    def test_xlsx_shared_repetition_does_not_hide_later_cells_from_unified_search(self) -> None:
        from rapidtriage.core.search_index.build import extract_document_body

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "ledger.xlsx"
            repeated = "Repeated invoice memo for a settled customer"
            rows = [
                f'<row r="{i}"><c r="A{i}" t="s"><v>0</v></c></row>'
                for i in range(1, 2001)
            ]
            rows.append('<row r="2001"><c r="A2001" t="inlineStr"><is><t>TailNeedle</t></is></c></row>')
            write_xlsx_workbook(path, [repeated], [("Memo", "worksheets/data.xml", "".join(rows))])
            indexed = extract_document_body(str(path), "xlsx")
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)

        self.assertEqual(indexed, (f"{repeated} TailNeedle", False))
        self.assertIn(f"A1: {repeated}\nA2: {repeated}\n", preview)
        self.assertIn("A2001: TailNeedle", preview)

    def assert_flat_and_masked(self, path: Path, kind: str, hidden: Sequence[str]) -> None:
        """Preview, search text, document text and index terms are the redacted pre-layout text without any of ``hidden``."""
        preview, preview_redacted = extract_redacted_text(path, kind, include_layout=True)
        text, text_redacted = extract_redacted_text(path, kind)
        document = extract_document_text(path, kind).text
        index = path.parent / f"{path.name}.index.json"
        run_docs_search(path.parent, ["key"], index_output=index)
        terms = " ".join(json.loads(index.read_text(encoding="utf-8"))["terms"])
        self.assertTrue(preview_redacted)
        self.assertTrue(text_redacted)
        self.assertEqual(preview, f"{SECRET_NOTICE}\n\n{text}")
        self.assertEqual(text, redact_document_text(path, pre_layout_text(path, kind)))
        self.assertEqual(document, text)
        self.assertNotIn("[추적 삭제:", preview)
        for name, output in {"preview": preview, "search text": text, "document text": document, "index terms": terms}.items():
            for value in hidden:
                self.assertNotIn(value, output, f"{name}: {output!r}")

    def test_docx_with_a_secret_shows_the_redacted_flat_text(self) -> None:
        one, two = recovery_key(1), recovery_key(2)
        keys = [*one.split("-"), *two.split("-"), *RECOVERY_GROUPS]

        def run(text: str) -> str:
            return f'<w:r><w:t xml:space="preserve">{text}</w:t></w:r>'

        def deleted(text: str) -> str:
            return f'<w:del w:id="1" w:author="a"><w:r><w:delText xml:space="preserve">{text}</w:delText></w:r></w:del>'

        def inserted(text: str) -> str:
            return f'<w:ins w:id="2" w:author="a">{run(text)}</w:ins>'

        bodies = {
            "one secret and a deletion": (
                f"<w:p>{run(f'Key {one}')}</w:p><w:p>{run('Pay ')}{deleted('ONE MILLION')}{inserted('ten')}{run(' dollars')}</w:p>",
                keys,
            ),
            "two nearby secrets": (f"<w:p>{run(f'Key {one} ')}{deleted('ONE MILLION')}{run(f' x{two} end')}</w:p>", keys),
            "deleted then inserted": (f"<w:p>{run('Key: ')}{deleted(one)}{inserted(two)}{run(' (new)')}</w:p>", keys),
            "inserted then deleted": (f"<w:p>{run('Key: ')}{inserted(two)}{deleted(one)}{run(' (new)')}</w:p>", keys),
            "split live, deleted, live": (
                f"<w:p>{run(f'Key {RECOVERY_KEY[:20]}')}{deleted(RECOVERY_KEY[21:34])}{run(f'{RECOVERY_KEY[35:]} end')}</w:p>",
                keys,
            ),
            "glued runs": (f"<w:p>{run(f'Key {one}')}{run(f'{two} end')}</w:p>", keys),
            "password split across runs and a deletion": (
                f"<w:p>{run('Site &lt;Pass encoding=&quot;base64&quot;&gt;')}{deleted('SECRETQZJ')}{run('QZJWX&lt;/Pass&gt; note')}</w:p>",
                ["SECRETQZJ", "QZJWX"],
            ),
            "private key block": (
                f"<w:p>{run('-----BEGIN RSA PRIVATE KEY-----')}</w:p><w:p>{run('MIIQZJ')}{deleted('MOREQZJ')}</w:p>"
                f"<w:p>{run('-----END RSA PRIVATE KEY-----')}</w:p>",
                ["MIIQZJ", "MOREQZJ"],
            ),
        }
        for name, (body, hidden) in bodies.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                self.assert_flat_and_masked(write_docx_body(Path(temp) / "keys.docx", body), "docx", hidden)
        with tempfile.TemporaryDirectory() as temp:
            path = write_docx_body(Path(temp) / "memo.docx", bodies["one secret and a deletion"][0])
            self.assertIn("Pay ONE MILLION ten dollars", extract_text(path, "docx"))

    def test_office_secret_found_only_across_run_boundaries_shows_main_text_and_flag(self) -> None:
        def run(text: str) -> str:
            return f'<w:r><w:t xml:space="preserve">{text}</w:t></w:r>'

        split = f"{run('Recovery key: ')}{run(RECOVERY_KEY[:32])}<w:proofErr w:type=\"spellStart\"/>{run(RECOVERY_KEY[32:])}"
        bodies = {
            "key split mid-group by a run boundary": f"<w:p>{split}</w:p>",
            "whole key and a run-split key": f"<w:p>{run(f'Old {recovery_key(1)}')}</w:p><w:p>{split}</w:p>",
            "password element split by a run boundary": f"<w:p>{run('&lt;Pa')}{run('ss&gt;QZJWX&lt;/Pass&gt;')}</w:p>",
        }
        whole = f"<w:p>{run(f'Old key {recovery_key(1)}')}</w:p>"
        bodies |= {
            f"whole key and {name}": whole + body
            for name, body in {
                "private key armour split by a run boundary": f"<w:p>{run('-----BEGIN RSA PRI')}{run('VATE KEY-----')}</w:p>"
                "<w:p>" + run("QZJQZJSECRETPEM") + "</w:p><w:p>" + run("-----END RSA PRIVATE KEY-----") + "</w:p>",
                "password attribute split by a run boundary": f"<w:p>{run('Site &lt;Pass encoding=&quot;base64&quot;&gt;QZJWX&lt;/Pa')}{run('ss&gt;')}</w:p>",
                "PuTTY private lines one per paragraph": "".join(
                    f"<w:p>{run(line)}</w:p>" for line in ("Private-Lines: 1", "QZJWXLINE", "Private-MAC: ab")
                ),
                "run-split key between numbers": f"<w:p>{run('Row 1 ')}{run(RECOVERY_KEY[:32])}{run(RECOVERY_KEY[32:])}{run(' 2024')}</w:p>",
                "key whose typo fix is a tracked deletion": f"<w:p>{run(RECOVERY_KEY[:20])}"
                f'<w:del w:id="1" w:author="a"><w:r><w:delText>Z</w:delText></w:r></w:del>{run(RECOVERY_KEY[20:])}</w:p>',
            }.items()
        }
        for name, body in bodies.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = write_docx_body(Path(temp) / "keys.docx", body)
                flat = pre_layout_text(path, "docx")
                expected = redact_document_text(path, flat)
                # WHY: the flat evidence text and its redaction flag are exactly those of the extraction before
                # the labels; the notice explains why the layout is not shown and, when the flat redaction
                # changed nothing, that the value it found may still be visible.
                notice = SECRET_NOTICE if expected != flat else UNMASKED_SECRET_NOTICE
                if name == "key split mid-group by a run boundary":
                    self.assertEqual(expected, flat)
                self.assertEqual(extract_redacted_text(path, "docx", include_layout=True), (f"{notice}\n\n{expected}", expected != flat))
                self.assertEqual(extract_redacted_text(path, "docx"), (expected, expected != flat))
                self.assertEqual(extract_document_text(path, "docx").text, expected)

    def test_xlsx_key_repeated_in_two_cells_keeps_the_other_cells(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "assets.xlsx"
            rows = '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2"><c r="A2" t="s"><v>0</v></c></row>'
            write_xlsx_workbook(path, [RECOVERY_KEY, "Payee ZEBRA"], [("Assets", "worksheets/sheet1.xml", rows)])
            self.assert_flat_and_masked(path, "xlsx", list(RECOVERY_GROUPS))
            self.assertIn("Payee ZEBRA", extract_text(path, "xlsx"))

    def test_office_numbers_that_only_glue_into_a_key_keep_the_flat_text(self) -> None:
        amounts = " ".join(str(11 * value) for value in range(10, 26))
        body = f'<w:p><w:r><w:t xml:space="preserve">Old key {recovery_key(1)}</w:t></w:r></w:p><w:p><w:r><w:t>Amounts: {amounts} total</w:t></w:r></w:p>'
        with tempfile.TemporaryDirectory() as temp:
            path = write_docx_body(Path(temp) / "ledger.docx", body)
            self.assert_flat_and_masked(path, "docx", recovery_key(1).split("-"))
            self.assertIn(f"Amounts: {amounts} total", extract_text(path, "docx"))

    def test_xlsx_and_pptx_with_a_secret_show_the_redacted_flat_text(self) -> None:
        one, two = recovery_key(1), recovery_key(2)
        half_one, half_two = RECOVERY_KEY[:27], RECOVERY_KEY[28:]
        keys = [*one.split("-"), *two.split("-"), *RECOVERY_GROUPS]
        workbooks = {
            "repeated shared string": ([half_one, half_two], '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>'),
            "inline strings": ([], f'<row r="1"><c r="A1" t="inlineStr"><is><t>{half_one}</t></is></c><c r="B1" t="inlineStr"><is><t>{half_two}</t></is></c></row>'),
            "cached formula": ([], f'<row r="1"><c r="A1" t="inlineStr"><is><t>{half_one}</t></is></c><c r="B1" t="str"><f>{half_two}</f><v>x</v></c></row>'),
            "unreferenced shared string": (["Payee", RECOVERY_KEY], '<row r="1"><c r="A1" t="s"><v>0</v></c></row>'),
        }
        for name, (shared, rows) in workbooks.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "keys.xlsx"
                write_xlsx_workbook(path, shared, [("Keys", "worksheets/sheet1.xml", rows)])
                self.assert_flat_and_masked(path, "xlsx", keys)
        with self.subTest("rich text"), tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "keys.xlsx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("xl/sharedStrings.xml", f"<sst><si><r><t>Key {one}</t></r><r><t>{two}</t></r></si></sst>")
                archive.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c></row></sheetData></worksheet>')
            self.assert_flat_and_masked(path, "xlsx", keys)
        with self.subTest("pptx runs"), tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "keys.pptx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "ppt/slides/slide1.xml",
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody>'
                    f"<a:p><a:r><a:t>Key {one}</a:t></a:r><a:r><a:t>{two}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
                )
            self.assert_flat_and_masked(path, "pptx", keys)

    def test_office_xml_text_extraction_rejects_dtd_entities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            docx_path = Path(tmp_dir) / "malicious.docx"
            with zipfile.ZipFile(docx_path, "w") as archive:
                archive.writestr("[Content_Types].xml", "")
                archive.writestr(
                    "word/document.xml",
                    "<!DOCTYPE root [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>",
                )

            with self.assertRaises(UnsafeXmlError):
                extract_text(docx_path, "docx")

    def test_docs_search_skips_candidate_when_stat_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            readable = root / "readable.txt"
            unreadable = root / "vanished.txt"
            readable.write_text("incident alpha secret", encoding="utf-8")
            unreadable.write_text("secret should be skipped", encoding="utf-8")

            original_stat = Path.stat

            def flaky_stat(path: Path, *args: object, **kwargs: object):
                if path.name == unreadable.name:
                    raise OSError("synthetic stat failure")
                return original_stat(path, *args, **kwargs)

            with patch.object(Path, "stat", flaky_stat):
                candidates = scan_document_candidates(root)

        self.assertEqual(len(candidates), 1)
        self.assertEqual(Path(candidates[0].path).resolve(), readable.resolve())

    def test_docs_search_continues_when_large_document_hits_extraction_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "small.txt").write_text("secret survives after large skip", encoding="utf-8")
            huge = root / "huge.log"
            with huge.open("wb") as handle:
                handle.seek(MAX_EXTRACT_TEXT_BYTES + 1)
                handle.write(b"\0")

            payload = run_docs_search(root, ["secret"])

            self.assertEqual(payload["summary"]["candidate_count"], 2)
            self.assertEqual(payload["summary"]["match_count"], 1)
            self.assertEqual(payload["summary"]["extraction_error_count"], 1)
            self.assertEqual(payload["summary"]["skipped_document_count"], 1)
            self.assertEqual(Path(payload["results"][0]["path"]).name, "small.txt")
            error = payload["extraction_errors"][0]
            self.assertEqual(Path(error["path"]).name, "huge.log")
            self.assertEqual(error["reason"], "input-too-large")
            self.assertEqual(error["effect"], "document-skipped-search-continues")

    def test_docx_read_errors_do_not_abort_search_or_indexing_of_other_documents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir).resolve()
            index = root / "docs-index.json"
            member = "word/document.xml"
            for name, method in (("a.docx", zipfile.ZIP_DEFLATED), ("b.docx", zipfile.ZIP_LZMA)):
                write_minimal_docx(root / name, "unreadable")
                damage_compressed_member(root / name, member, method)
            write_minimal_docx(root / "c.docx", "unreadable")
            damage_zip_member(root / "c.docx", member, method=99)
            write_minimal_docx(root / "d.docx", "unreadable")
            damage_zip_member(root / "d.docx", member, flags=1)
            (root / "later.txt").write_text("quarterly forecast", encoding="utf-8")

            result = run_docs_search(root, ["forecast"], index_output=index)
            indexed = query_docs_index(index, ["forecast"])

        self.assertEqual(result["summary"]["text_status_counts"], {"error": 4, "ok": 1})
        self.assertEqual({Path(error["path"]).name for error in result["extraction_errors"]}, {"a.docx", "b.docx", "c.docx", "d.docx"})
        self.assertTrue(all(error["effect"] == "document-skipped-search-continues" for error in result["extraction_errors"]))
        for payload in (result, indexed):
            self.assertEqual([Path(hit["path"]).name for hit in payload["results"]], ["later.txt"])

    def test_office_extraction_rejects_too_many_text_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            deck = Path(tmp_dir) / "too-many-slides.pptx"
            with zipfile.ZipFile(deck, "w") as archive:
                archive.writestr("ppt/slides/slide1.xml", "<p:sld><a:t>needle</a:t></p:sld>")
                archive.writestr("ppt/slides/slide2.xml", "<p:sld><a:t>needle</a:t></p:sld>")
                archive.writestr("ppt/slides/slide3.xml", "<p:sld><a:t>needle</a:t></p:sld>")

            with self.assertRaises(TextExtractionTooLarge) as context:
                extract_text(deck, "pptx", max_archive_member_count=2)

        self.assertIn("too many text extraction members", str(context.exception))

    def test_unknown_mail_charset_keeps_body_and_later_messages_searchable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            index = root / "docs-index.json"
            message = b"Content-Type: text/plain; charset=unknown-8bit\n\n" + "이체내역\n".encode("cp949")
            (root / "notice.eml").write_bytes(message)
            separator = b"From sender@example.test Mon Apr 01 00:00:00 2024\n"
            (root / "mailbox.mbox").write_bytes(
                separator + message + separator + b"Content-Type: text/plain; charset=utf-8\n\nFollowUp\n"
            )
            keywords = ["이체내역", "followup"]
            result = run_docs_search(root, keywords, index_output=index)
            indexed = query_docs_index(index, ["이체내역"])

        self.assertEqual(
            {Path(hit["path"]).name: hit["matched_keywords"] for hit in result["results"]},
            {"notice.eml": ["이체내역"], "mailbox.mbox": keywords},
        )
        self.assertCountEqual([Path(hit["path"]).name for hit in indexed["results"]], ["notice.eml", "mailbox.mbox"])

    def test_docs_command_scans_supported_document_extensions_and_writes_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "note.txt").write_text("incident alpha secret", encoding="utf-8")
            (root / "events.log").write_text("keyword in log", encoding="utf-8")
            (root / "table.csv").write_text("name,value\nhit,keyword\n", encoding="utf-8")
            (root / "page.html").write_text("<html><body>secret html</body></html>", encoding="utf-8")
            (root / "brief.rtf").write_text(r"{\rtf1 keyword rtf}", encoding="utf-8")
            write_minimal_docx(root / "report.docx", "registry artifact keyword hit")
            write_minimal_pdf(root / "evidence.pdf", "shellbags keyword hit")
            write_minimal_xlsx(root / "ledger.xlsx", "secret spreadsheet")
            write_minimal_pptx(root / "deck.pptx", "keyword slide")
            write_minimal_odt(root / "memo.odt", "secret open document")
            (root / "message.eml").write_text(
                "From: alice@example.test\n"
                "To: bob@example.test\n"
                "Subject: secret mail\n"
                "\n"
                "email body keyword\n",
                encoding="utf-8",
            )
            (root / "mailbox.mbox").write_text(
                "From alice@example.test Mon Apr 01 00:00:00 2024\n"
                "From: alice@example.test\n"
                "To: bob@example.test\n"
                "Subject: mbox fixture\n"
                "\n"
                "secret mailbox keyword\n",
                encoding="utf-8",
            )
            write_minimal_msg(root / "outlook.msg", "secret outlook msg keyword")
            write_minimal_mail_container(root / "archive.pst", "secret pst mailbox keyword")
            write_minimal_mail_container(root / "offline.ost", "secret ost mailbox keyword")
            output = root / "results.json"

            exit_code = main(
                [
                    "docs",
                    str(root),
                    "-k",
                    "secret",
                    "-k",
                    "keyword",
                    "--output",
                    str(output),
                ]
            )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["summary"]["candidate_count"], 15)
            self.assertEqual(payload["summary"]["match_count"], 15)
            result_paths = {Path(item["path"]).name for item in payload["results"]}
            self.assertEqual(
                result_paths,
                {
                    "brief.rtf",
                    "deck.pptx",
                    "events.log",
                    "evidence.pdf",
                    "ledger.xlsx",
                    "memo.odt",
                    "message.eml",
                    "note.txt",
                    "mailbox.mbox",
                    "archive.pst",
                    "offline.ost",
                    "outlook.msg",
                    "page.html",
                    "report.docx",
                    "table.csv",
                },
            )
            self.assertIn(".xlsx", payload["summary"]["supported_extensions"])
            self.assertIn(".odt", payload["summary"]["supported_extensions"])
            self.assertIn(".msg", payload["summary"]["supported_extensions"])
            self.assertIn(".pst", payload["summary"]["supported_extensions"])
            self.assertIn(".ost", payload["summary"]["supported_extensions"])

    def test_candidate_export_keeps_field_order_and_independent_keywords(self) -> None:
        candidate = DocumentCandidate(
            "계약.txt", "txt", 12, "2026-01-01", text_status="ok", extraction_method="txt-text",
            text_length=4, matched=True, matched_keywords=["계약", "서류"], modified_at_origin="listing",
        )
        row = candidate.to_dict()
        expected = asdict(candidate)
        self.assertEqual([expected.pop(key) for key in ("attachments", "title", "item_kind")], [[], "", ""])
        self.assertEqual(list(row.items()), list(expected.items()))
        candidate.matched_keywords.clear()
        self.assertEqual(row["matched_keywords"], ["계약", "서류"])

    def test_index_keeps_token_order_counts_and_boundaries_after_casefold(self) -> None:
        prefix = "A" * 255
        text = f"Straße STRASSE Cafe\u0301 İK ß {prefix}ßz {prefix}St"
        capped = "a" * 255 + "s"
        self.assertEqual(tokenize_index_terms(text), ["strasse", "strasse", "café", "i\u0307k", capped, capped])
        candidates = [DocumentCandidate(name, "txt", 0, "") for name in ("mixed.txt", "empty.txt", "short.txt")]
        builder = DocsIndexBuilder()
        for candidate, content in zip(candidates, (text, "", "x"), strict=True):
            builder.add(candidate, content)
        index = builder.payload(Path.cwd())
        self.assertEqual(list(index["terms"]), [capped, "café", "i\u0307k", "strasse"])
        self.assertEqual(list(index["terms"][capped]), [{"document_id": 0, "count": 2}])
        self.assertEqual([row["token_count"] for row in index["documents"]], [6, 0, 0])
        self.assertEqual(index["summary"]["indexed_document_count"], 2)
        self.assertEqual(index["summary"]["token_occurrence_count"], 6)

    def test_docs_command_can_write_processed_text_index_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "note.txt").write_text("Incident alpha alpha https://example.test/login", encoding="utf-8")
            output = root / "results.json"
            index_output = root / "docs-index.json"

            exit_code = main(
                [
                    "docs",
                    str(root),
                    "-k",
                    "alpha",
                    "--output",
                    str(output),
                    "--index-output",
                    str(index_output),
                ]
            )

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            index_payload = json.loads(index_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["index"]["command"], "docs-index")
            self.assertEqual(Path(payload["index"]["path"]), index_output.resolve())
            self.assertEqual(index_payload["command"], "docs-index")
            self.assertEqual(index_payload["strategy"], "processed-text-inverted-index")
            self.assertFalse(index_payload["analyzer"]["stores_full_text"])
            self.assertEqual(index_payload["summary"]["indexed_document_count"], 1)
            self.assertGreaterEqual(index_payload["summary"]["term_count"], 3)
            self.assertEqual(index_payload["terms"]["alpha"][0]["count"], 2)
            self.assertIn("https://example.test/login", index_payload["terms"])

    def test_docs_index_search_queries_sidecar_without_storing_full_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "alpha.txt").write_text("incident credential credential", encoding="utf-8")
            (root / "beta.txt").write_text("incident timeline only", encoding="utf-8")
            docs_output = root / "docs.json"
            index_output = root / "docs-index.json"
            search_output = root / "docs-index-search.json"

            self.assertEqual(
                main(
                    [
                        "docs",
                        str(root),
                        "-k",
                        "incident",
                        "--output",
                        str(docs_output),
                        "--index-output",
                        str(index_output),
                    ]
                ),
                0,
            )

            exit_code = main(
                [
                    "docs-index-search",
                    str(index_output),
                    "-k",
                    "credential",
                    "--limit",
                    "1",
                    "--output",
                    str(search_output),
                ]
            )

            self.assertEqual(exit_code, 0)
            payload = json.loads(search_output.read_text(encoding="utf-8"))
            self.assertEqual(payload["command"], "docs-index-search")
            self.assertEqual(payload["profile_version"], "docs-index-query-v1")
            self.assertEqual(payload["query"]["terms"], ["credential"])
            self.assertEqual(payload["summary"]["matched_document_count"], 1)
            self.assertEqual(payload["summary"]["returned_result_count"], 1)
            self.assertFalse(payload["summary"]["stores_full_text"])
            self.assertFalse(payload["results"][0]["preview_available"])
            self.assertEqual(Path(payload["results"][0]["path"]).name, "alpha.txt")
            self.assertEqual(payload["results"][0]["matched_terms"][0]["count"], 2)
            self.assertTrue(payload["results"][0]["source_locator"].startswith("docs-index://document/"))
            self.assertIn("source-viewer-hit-context-validation-required", payload["commercial_blockers"])
            self.assertEqual(payload["index_file"]["path"], str(index_output.resolve()))
            self.assertTrue((root / "docs-index-search.audit.json").exists())

    def test_compact_index_keeps_exact_bytes_across_batch_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "index.json"
            for count in (0, 1024, 1025, 2050):
                with self.subTest(count=count):
                    rows = [{"document_id": i, "count": 2} for i in range(count)]
                    payload = {
                        "command": "docs-index",
                        "strategy": "processed-text-inverted-index",
                        "documents": [{"id": i, "path": f'자료/"{i}".txt'} for i in range(count)],
                        "terms": {'한글"\\': [], "common": rows, "last": rows[-1:]} if count else {},
                    }
                    write_result(payload, target, indent=None)
                    expected = (json.dumps(payload, ensure_ascii=False) + os.linesep).encode("utf-8")
                    self.assertEqual(target.read_bytes(), expected)
                    result = query_docs_index(target, ["common"], limit=1)
                    self.assertEqual(result["index_file"]["sha256"], hashlib.sha256(expected).hexdigest())
                    self.assertEqual(result["summary"]["matched_document_count"], count)

    def test_compact_index_keeps_json_key_coercion_and_value_fallback(self) -> None:
        payload = {"command": "docs-index", "terms": {42: []}, "root": Path("synthetic")}
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "index.json"
            write_result(payload, target, indent=None)
            self.assertEqual(target.read_text(encoding="utf-8"), json.dumps(payload, default=json_default) + "\n")

    def test_limited_index_ranking_keeps_counts_ties_and_hashes(self) -> None:
        payload = {
            "documents": [{"id": i, "path": path} for i, path in enumerate(("z", "a", "a", "x", "y"))],
            "terms": {
                "계약": [{"document_id": i, "count": 1} for i in (0, 2, 1)],
                "계약서": [{"document_id": i, "count": "2"} for i in (2, 1, 0)],
                "alpha": [None, {"document_id": 99}, {"document_id": 3, "count": -2},
                          {"document_id": 1, "count": 0}, {"document_id": 4, "count": 4}],
            },
        }
        keywords = ["계약", "ALPHA", "alpha", "missing"]
        full = search_docs_index_payload(payload, keywords)
        limited = search_docs_index_payload(payload, keywords, limit=2)
        self.assertEqual([item["document_id"] for item in full["results"]], [4, 1, 2, 0, 3])
        self.assertEqual([item["score"] for item in full["results"]], [4, 3, 3, 3, 0])
        self.assertEqual(limited["results"], full["results"][:2])
        self.assertEqual(limited["result_hashes"], full["result_hashes"][:2])
        self.assertEqual(limited["results"][1]["matched_terms"],
                         [{"term": "계약", "count": 3}, {"term": "alpha", "count": 0}])
        self.assertEqual(limited["summary"]["matched_document_count"], 5)
        self.assertTrue(limited["summary"]["truncated"])
        self.assertEqual(limited["summary"]["missing_terms"], ["missing"])
        # WHY: a term of the evidence that only rows behind the limit hold was found, so it is not missing.
        self.assertEqual(search_docs_index_payload(payload, keywords, limit=1)["summary"]["missing_terms"], ["missing"])

    def test_write_result_streams_json_without_single_dumps_call(self) -> None:
        payload = {
            "command": "docs-index",
            "documents": [{"id": 0, "path": "a.txt", "text_length": 4}],
            "terms": {"alpha": [{"document_id": 0, "count": 2}]},
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "nested" / "index.json"
            with patch("rapidtriage.core.docs.result_writer.json.dumps", side_effect=AssertionError("monolithic dumps")):
                write_result(payload, target)
            self.assertEqual(
                target.read_text(encoding="utf-8"),
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            )

    def test_write_result_encodes_bytes_datetime_path_and_set_values(self) -> None:
        stamp = datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        payload = {
            "a": b"\x00\xff",
            "b": bytearray(b"\x01"),
            "m": memoryview(b"\x02\x03"),
            "d": stamp,
            "day": date(2024, 1, 2),
            "p": Path("evidence") / "note.txt",
            "s": {2, 1},
            "f": frozenset({"beta", "alpha"}),
            "n": Decimal("1.50"),
            "nested": [{"blob": b"AB"}],
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "safe.json"
            write_result(payload, target)
            loaded = json.loads(target.read_text(encoding="utf-8"))

        self.assertEqual(loaded["a"], {"__type__": "bytes", "hex": "00ff", "length": 2})
        self.assertEqual(loaded["b"], {"__type__": "bytes", "hex": "01", "length": 1})
        self.assertEqual(loaded["m"], {"__type__": "bytes", "hex": "0203", "length": 2})
        self.assertEqual(loaded["d"], stamp.isoformat())
        self.assertEqual(loaded["day"], "2024-01-02")
        self.assertEqual(loaded["p"], str(Path("evidence") / "note.txt"))
        self.assertEqual(loaded["s"], [1, 2])
        self.assertEqual(loaded["f"], ["alpha", "beta"])
        self.assertEqual(loaded["n"], "1.50")
        self.assertEqual(loaded["nested"], [{"blob": {"__type__": "bytes", "hex": "4142", "length": 2}}])
        self.assertEqual(bytes.fromhex(loaded["a"]["hex"]), b"\x00\xff")

    def test_write_result_still_rejects_unknown_objects(self) -> None:
        class Opaque:
            pass

        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "opaque.json"
            with self.assertRaises(TypeError):
                write_result({"value": Opaque()}, target)
        with self.assertRaises(TypeError):
            json_default(Opaque())

    def test_manifest_reports_windows_modules_as_separate_providers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            output = root / "manifest.json"

            exit_code = main(["manifest", str(root), "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            provider_names = {item["name"] for item in payload["providers"]}
            self.assertIn("windows-eventlog", provider_names)
            self.assertIn("windows-registry", provider_names)
            self.assertIn("windows-shellbags", provider_names)


if __name__ == "__main__":
    unittest.main()
