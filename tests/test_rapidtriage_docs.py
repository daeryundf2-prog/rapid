from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from collections.abc import Sequence
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core.docs import (
    MAX_EXTRACT_TEXT_BYTES,
    TextExtractionTooLarge,
    extract_document_text,
    extract_redacted_text,
    extract_text,
    json_default,
    query_docs_index,
    run_docs_search,
    scan_document_candidates,
    write_result,
)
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


def recovery_mask(number: int) -> str:
    return "XXXXXX-" * 7 + "XXXX" + recovery_key(number)[-2:]


SECRET_GAPS = (1, 30, 61, 63, 200)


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

    def assert_recovery_key_masked(self, text: str) -> None:
        self.assertIn("XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXX", text)
        self.assertNotRegex(text, r"\d{3}")

    def test_docx_preview_labels_deletions_when_a_secret_is_masked(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            memo = write_docx_body(
                root / "memo.docx",
                f"<w:p><w:r><w:t>Key {RECOVERY_KEY}</w:t></w:r></w:p>"
                '<w:p><w:r><w:t xml:space="preserve">Pay </w:t></w:r>'
                '<w:del w:id="1" w:author="a"><w:r><w:delText>ONE MILLION</w:delText></w:r></w:del>'
                '<w:ins w:id="2" w:author="a"><w:r><w:t>ten</w:t></w:r></w:ins>'
                '<w:r><w:t xml:space="preserve"> dollars</w:t></w:r></w:p>',
            )
            preview, redacted = extract_redacted_text(memo, "docx", include_layout=True)
            search_root = root / "search"
            search_root.mkdir()
            write_docx_body(
                search_root / "inv.docx",
                f"<w:p><w:r><w:t>Key {RECOVERY_KEY}</w:t></w:r></w:p>"
                '<w:p><w:r><w:t>Inv</w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>Obsolete</w:delText></w:r></w:del>'
                "<w:r><w:t>oice</w:t></w:r></w:p>",
            )
            result = run_docs_search(search_root, ["invoice", "invobsoleteoice", "obsolete"])

        self.assertTrue(redacted)
        self.assertEqual(preview, "Key XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXX88\nPay [추적 삭제: ONE MILLION]ten dollars")
        self.assertEqual([hit["matched_keywords"] for hit in result["results"]], [["invoice", "obsolete"]])

    def test_xlsx_preview_keeps_cell_addresses_when_a_secret_is_masked(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "book.xlsx"
            write_xlsx_workbook(
                path,
                ["Payee", "DELETED-OLD-PAYEE", RECOVERY_KEY],
                [("Payments", "worksheets/data.xml", '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>2</v></c></row>')],
            )
            preview, redacted = extract_redacted_text(path, "xlsx", include_layout=True)

        self.assertTrue(redacted)
        self.assertEqual(
            preview.splitlines(),
            [
                "Payments (xl/worksheets/data.xml)",
                "A1: Payee\tB1: XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXX88",
                "",
                "xl/sharedStrings.xml (셀이 참조하지 않는 공유 문자열)",
                "DELETED-OLD-PAYEE",
            ],
        )

    def test_docx_secret_split_across_runs_and_revisions_stays_masked(self) -> None:
        head, tail = RECOVERY_KEY[:26], RECOVERY_KEY[26:]
        bodies = {
            "live runs": f'<w:p><w:r><w:t>Key {head}</w:t></w:r><w:r><w:t>{tail}</w:t></w:r></w:p>',
            "live then deleted": (
                f'<w:p><w:r><w:t>Key {head}</w:t></w:r>'
                f'<w:del w:id="1" w:author="a"><w:r><w:delText>{tail}</w:delText></w:r></w:del></w:p>'
            ),
            "deleted then live": (
                f'<w:p><w:del w:id="1" w:author="a"><w:r><w:delText>Key {head}</w:delText></w:r></w:del>'
                f'<w:r><w:t>{tail}</w:t></w:r></w:p>'
            ),
            "live around a deletion": (
                f'<w:p><w:r><w:t>Key {head}</w:t></w:r>'
                '<w:del w:id="1" w:author="a"><w:r><w:delText>JUNK</w:delText></w:r></w:del>'
                f'<w:r><w:t>{tail}</w:t></w:r></w:p>'
            ),
            "two paragraphs": f'<w:p><w:r><w:t>Key {RECOVERY_KEY[:27]}</w:t></w:r></w:p><w:p><w:r><w:t>{RECOVERY_KEY[28:]}</w:t></w:r></w:p>',
            "whitespace collapsed": (
                f'<w:p><w:r><w:t xml:space="preserve">Key {RECOVERY_KEY[:27]} </w:t></w:r>'
                f'<w:del w:id="1" w:author="a"><w:r><w:delText xml:space="preserve"> </w:delText></w:r></w:del>'
                f'<w:r><w:t xml:space="preserve"> {RECOVERY_KEY[28:]}</w:t></w:r></w:p>'
            ),
        }
        for name, body in bodies.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = write_docx_body(Path(temp) / "split.docx", body)
                preview, redacted = extract_redacted_text(path, "docx", include_layout=True)
                text, text_redacted = extract_redacted_text(path, "docx")
                self.assertTrue(redacted)
                self.assertTrue(text_redacted)
                self.assert_recovery_key_masked(preview)
                self.assert_recovery_key_masked(text)

    def test_xlsx_secret_split_across_cells_stays_masked(self) -> None:
        head, tail = RECOVERY_KEY[:27], RECOVERY_KEY[28:]
        layouts = {
            "same row": '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row>',
            "next row": '<row r="1"><c r="A1" t="s"><v>0</v></c></row><row r="2"><c r="A2" t="s"><v>1</v></c></row>',
        }
        for name, rows in layouts.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "split.xlsx"
                write_xlsx_workbook(path, [f" {head} ", tail, "Unused"], [("Keys", "worksheets/data.xml", rows)])
                preview, redacted = extract_redacted_text(path, "xlsx", include_layout=True)
                text, text_redacted = extract_redacted_text(path, "xlsx")
                self.assertTrue(redacted)
                self.assertTrue(text_redacted)
                self.assert_recovery_key_masked(preview)
                self.assert_recovery_key_masked(text)
                self.assertIn("Keys (xl/worksheets/data.xml)\nA1: ", preview)
                self.assertIn("xl/sharedStrings.xml (셀이 참조하지 않는 공유 문자열)\nUnused", preview)

    def assert_keys_masked(self, text: str, count: int) -> None:
        self.assertEqual(text.count("XXXXXX-" * 7 + "XXXX"), count, text)
        self.assertNotRegex(text, r"\d{3}")

    def test_docx_layout_survives_secrets_close_together(self) -> None:
        one, two = recovery_mask(1), recovery_mask(2)
        cases: dict[str, tuple[str, str]] = {}
        for gap in SECRET_GAPS:
            filler = "x" * gap
            cases[f"around a deletion, {gap}"] = (
                f'<w:p><w:r><w:t xml:space="preserve">Key {recovery_key(1)} </w:t></w:r>'
                '<w:del w:id="1" w:author="a"><w:r><w:delText>ONE MILLION</w:delText></w:r></w:del>'
                f'<w:r><w:t xml:space="preserve"> {filler}{recovery_key(2)} end</w:t></w:r></w:p>',
                f"Key {one} [추적 삭제: ONE MILLION] {filler}{two} end",
            )
            cases[f"live runs, {gap}"] = (
                f"<w:p><w:r><w:t>A {recovery_key(1)}</w:t></w:r><w:r><w:t>{filler}</w:t></w:r>"
                f'<w:r><w:t>{recovery_key(2)}</w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>OLD</w:delText></w:r></w:del></w:p>',
                f"A {one}{filler}{two}[추적 삭제: OLD]",
            )
            cases[f"deleted gap, {gap}"] = (
                f'<w:p><w:r><w:t>Key {recovery_key(1)}</w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>{filler}</w:delText></w:r></w:del>'
                f"<w:r><w:t>{recovery_key(2)} end</w:t></w:r></w:p>",
                f"Key {one}[추적 삭제: {filler}]{two} end",
            )
            cases[f"deleted secret, {gap}"] = (
                f'<w:p><w:r><w:t>Pay {recovery_key(1)}{filler}</w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>{recovery_key(2)}</w:delText></w:r></w:del>'
                "<w:r><w:t> now</w:t></w:r></w:p>",
                f"Pay {one}{filler}[추적 삭제: {two}] now",
            )
        cases["adjacent paragraphs"] = (
            f'<w:p><w:r><w:t>{recovery_key(1)}</w:t></w:r></w:p><w:p><w:del w:id="1" w:author="a"><w:r><w:delText>{recovery_key(2)}</w:delText></w:r></w:del></w:p>',
            f"{one}\n[추적 삭제: {two}]",
        )
        cases["three secrets"] = (
            f'<w:p><w:r><w:t xml:space="preserve">{recovery_key(1)} </w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>{recovery_key(2)}</w:delText></w:r></w:del>'
            f'<w:r><w:t xml:space="preserve"> {recovery_key(3)}</w:t></w:r></w:p>',
            f"{one} [추적 삭제: {two}] {recovery_mask(3)}",
        )
        many = "".join(
            f'<w:r><w:t xml:space="preserve">{recovery_key(number)} </w:t></w:r>' if number % 2 else
            f'<w:del w:id="{number}" w:author="a"><w:r><w:delText xml:space="preserve">{recovery_key(number)} </w:delText></w:r></w:del>'
            for number in range(30)
        )
        cases["thirty secrets"] = (
            f"<w:p>{many}</w:p>",
            "".join(f"{recovery_mask(number)} " if number % 2 else f"[추적 삭제: {recovery_mask(number)} ]" for number in range(30)),
        )
        for name, (body, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = write_docx_body(Path(temp) / "keys.docx", body)
                preview, redacted = extract_redacted_text(path, "docx", include_layout=True)
                text, text_redacted = extract_redacted_text(path, "docx")
                self.assertTrue(redacted)
                self.assertTrue(text_redacted)
                self.assertEqual(preview, expected)
                self.assert_keys_masked(text, expected.count("XXXX") // 8)

    def test_docx_search_text_keeps_deletions_apart_with_secrets_close_together(self) -> None:
        for gap in SECRET_GAPS:
            with self.subTest(gap), tempfile.TemporaryDirectory() as temp:
                path = write_docx_body(
                    Path(temp) / "inv.docx",
                    f"<w:p><w:r><w:t>Key {recovery_key(1)}{'x' * gap}</w:t></w:r></w:p>"
                    '<w:p><w:r><w:t>Inv</w:t></w:r><w:del w:id="1" w:author="a"><w:r><w:delText>Obsolete</w:delText></w:r></w:del>'
                    f'<w:r><w:t xml:space="preserve">oice {recovery_key(2)}</w:t></w:r></w:p>',
                )
                text = extract_text(path, "docx")
                self.assertEqual(text, f"Key {recovery_mask(1)}{'x' * gap}\nInvoice {recovery_mask(2)}\n\nObsolete")

    def test_xlsx_layout_survives_secrets_close_together(self) -> None:
        def cell(address: str, index: int) -> str:
            return f'<c r="{address}" t="s"><v>{index}</v></c>'

        shared = ["PC1", recovery_key(1), "PC2", recovery_key(2), "Unused"]
        cases = {
            "rows": (
                f'<row r="1">{cell("A1", 0)}{cell("B1", 1)}</row><row r="2">{cell("A2", 2)}{cell("B2", 3)}</row>',
                [f"A1: PC1\tB1: {recovery_mask(1)}", f"A2: PC2\tB2: {recovery_mask(2)}"],
            ),
            "adjacent cells": (
                f'<row r="1">{cell("A1", 1)}{cell("B1", 3)}</row>',
                [f"A1: {recovery_mask(1)}\tB1: {recovery_mask(2)}"],
            ),
            "adjacent rows": (
                f'<row r="1">{cell("A1", 1)}</row><row r="2">{cell("A2", 3)}</row>',
                [f"A1: {recovery_mask(1)}", f"A2: {recovery_mask(2)}"],
            ),
        }
        for gap in SECRET_GAPS:
            cases[f"gap cell, {gap}"] = (
                f'<row r="1">{cell("A1", 1)}<c r="B1" t="inlineStr"><is><t>{"y" * gap}</t></is></c>{cell("C1", 3)}</row>',
                [f"A1: {recovery_mask(1)}\tB1: {'y' * gap}\tC1: {recovery_mask(2)}"],
            )
        many_shared = [recovery_key(number) for number in range(30)] + ["Unused"]
        for name, (rows, expected) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "keys.xlsx"
                write_xlsx_workbook(path, shared, [("Keys", "worksheets/data.xml", rows)])
                preview, redacted = extract_redacted_text(path, "xlsx", include_layout=True)
                self.assertTrue(redacted)
                lines = preview.splitlines()
                self.assertEqual(lines[0], "Keys (xl/worksheets/data.xml)")
                self.assertEqual(lines[1 : 1 + len(expected)], expected)
                self.assert_keys_masked(preview, 2)
        with self.subTest("thirty rows"), tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "many.xlsx"
            rows = "".join(f'<row r="{number + 1}">{cell(f"A{number + 1}", number)}</row>' for number in range(30))
            write_xlsx_workbook(path, many_shared, [("Keys", "worksheets/data.xml", rows)])
            preview, _ = extract_redacted_text(path, "xlsx", include_layout=True)
            self.assertEqual(preview.splitlines()[1:31], [f"A{number + 1}: {recovery_mask(number)}" for number in range(30)])
            self.assert_keys_masked(preview, 30)

    def assert_keys_hidden_everywhere(self, path: Path, kind: str, keys: Sequence[str]) -> None:
        """No 6-digit group of ``keys`` in the preview, the search text, the document text or the docs index terms."""
        preview, preview_redacted = extract_redacted_text(path, kind, include_layout=True)
        text, text_redacted = extract_redacted_text(path, kind)
        document = extract_document_text(path, kind).text
        index = path.parent / f"{path.name}.index.json"
        run_docs_search(path.parent, ["key"], index_output=index)
        terms = " ".join(json.loads(index.read_text(encoding="utf-8"))["terms"])
        self.assertTrue(preview_redacted)
        self.assertTrue(text_redacted)
        groups = [group for key in keys for group in key.split("-")]
        for name, output in {"preview": preview, "search text": text, "document text": document, "index terms": terms}.items():
            for group in groups:
                self.assertNotIn(group, output, f"{name}: {output!r}")

    def test_tracked_key_replacements_and_glued_runs_mask_every_key(self) -> None:
        one, two = recovery_key(1), recovery_key(2)
        deleted = '<w:del w:id="1" w:author="a"><w:r><w:delText>{}</w:delText></w:r></w:del>'
        inserted = '<w:ins w:id="2" w:author="a"><w:r><w:t>{}</w:t></w:r></w:ins>'
        bodies = {
            "deleted then inserted": f'<w:p><w:r><w:t xml:space="preserve">Key: </w:t></w:r>{deleted.format(one)}{inserted.format(two)}<w:r><w:t xml:space="preserve"> (new)</w:t></w:r></w:p>',
            "inserted then deleted": f'<w:p><w:r><w:t xml:space="preserve">Key: </w:t></w:r>{inserted.format(two)}{deleted.format(one)}<w:r><w:t xml:space="preserve"> (new)</w:t></w:r></w:p>',
            "live, deleted, live": f"<w:p><w:r><w:t>Key {one[:20]}</w:t></w:r>{deleted.format(one[20:34])}<w:r><w:t>{one[34:]} end</w:t></w:r></w:p>",
            "glued live runs": f"<w:p><w:r><w:t>Key {one}</w:t></w:r><w:r><w:t>{two} end</w:t></w:r></w:p>",
            "glued deletions": f"<w:p><w:r><w:t>Key </w:t></w:r>{deleted.format(one)}{deleted.format(two)}</w:p>",
        }
        for name, body in bodies.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                self.assert_keys_hidden_everywhere(write_docx_body(Path(temp) / "keys.docx", body), "docx", [one, two])
        with self.subTest("xlsx rich-text runs"), tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "keys.xlsx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("xl/sharedStrings.xml", f"<sst><si><r><t>Key {one}</t></r><r><t>{two}</t></r></si></sst>")
                archive.writestr(
                    "xl/worksheets/sheet1.xml",
                    '<worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c>'
                    f'<c r="B1" t="inlineStr"><is><r><t>{two}</t></r><r><t>{one}</t></r></is></c></row></sheetData></worksheet>',
                )
            self.assert_keys_hidden_everywhere(path, "xlsx", [one, two])
        with self.subTest("pptx runs"), tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "keys.pptx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "ppt/slides/slide1.xml",
                    '<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
                    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody>'
                    f"<a:p><a:r><a:t>Key {one}</a:t></a:r><a:r><a:t>{two}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
                )
            self.assert_keys_hidden_everywhere(path, "pptx", [one, two])

    def test_password_masking_leaves_pass_tags_as_evidence_in_their_own_runs(self) -> None:
        from rapidtriage.core.docs import tokenize_index_terms

        def run(text: str) -> str:
            return f'<w:r><w:t xml:space="preserve">{text}</w:t></w:r>'

        def deleted(text: str, number: int) -> str:
            return f'<w:del w:id="{number}" w:author="a"><w:r><w:delText xml:space="preserve">{text}</w:delText></w:r></w:del>'

        half_one, half_two = RECOVERY_KEY[:27], RECOVERY_KEY[28:]
        bodies = {
            "tag split by a deletion": (
                f'<w:p>{run("Site &lt;Pass en")}{deleted("coding=&quot;base64&quot;&gt;", 1)}{run("SECRETQZJ&lt;/Pass&gt; note")}</w:p>'
                f'<w:p>{deleted("old&lt;/Pass&gt;", 2)}</w:p>',
                ["SECRETQZJ"],
            ),
            "tag over half a key": (
                f'<w:p>{deleted("&gt;QZJQZJQZJQZJQZJ&lt;/Pass&gt;", 1)}</w:p>'
                f'<w:p>{run("&lt;Pass ")}{run(half_one)}{deleted(half_two, 2)}{run(" tail")}</w:p>',
                ["QZJQZJ", *RECOVERY_GROUPS],
            ),
        }
        for name, (body, hidden) in bodies.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = write_docx_body(Path(temp) / "pass.docx", body)
                document = extract_document_text(path, "docx").text
                outputs = [extract_redacted_text(path, "docx", include_layout=True)[0], extract_redacted_text(path, "docx")[0], document]
                for output in outputs:
                    for value in hidden:
                        self.assertNotIn(value, output)
                self.assertFalse([term for term in tokenize_index_terms(document) if "qzj" in term])
        with tempfile.TemporaryDirectory() as temp:
            path = write_docx_body(
                Path(temp) / "attribute.docx",
                f'<w:p>{run("Site &lt;Pass")}{deleted(" note=&quot;OLD-ACCOUNT-NAME&quot;", 1)}{run("&gt;QZJQZJ&lt;/Pass&gt; end")}</w:p>',
            )
            preview = extract_redacted_text(path, "docx", include_layout=True)[0]
            search = extract_redacted_text(path, "docx")[0]
        self.assertEqual(preview, 'Site <Pass[추적 삭제:  note="OLD-ACCOUNT-NAME"]>(비밀번호 값 — 저장하지 않음)</Pass> end')
        self.assertEqual(search, 'Site <Pass>(비밀번호 값 — 저장하지 않음)</Pass> end\n\n note="OLD-ACCOUNT-NAME"')

    def test_xlsx_preview_and_search_mask_secrets_found_in_either_reading_order(self) -> None:
        half_one, half_two = RECOVERY_KEY[:27], RECOVERY_KEY[28:]
        sheets = {
            "repeated shared string": '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>',
            "cached formula": f'<row r="1"><c r="A1" t="inlineStr"><is><t>{half_one}</t></is></c><c r="B1" t="str"><f>{half_two}</f><v>x</v></c></row>',
            "formula without a value": f'<row r="1"><c r="A1" t="inlineStr"><is><t>{half_one}</t></is></c><c r="B1"><f>{half_two}</f></c></row>',
        }
        for name, rows in sheets.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temp:
                path = Path(temp) / "keys.xlsx"
                write_xlsx_workbook(path, [half_one, half_two], [("Keys", "worksheets/data.xml", rows)])
                for include_layout in (True, False):
                    output, redacted = extract_redacted_text(path, "xlsx", include_layout=include_layout)
                    self.assertTrue(redacted)
                    for group in RECOVERY_GROUPS:
                        self.assertNotIn(group, output, f"layout={include_layout}: {output!r}")

    def test_strip_nodes_strips_across_text_runs(self) -> None:
        from rapidtriage.core.docs import _strip_nodes

        cases = {
            (): (),
            (" ", "\t"): (),
            (" ", " a ", "b", " ", ""): ("a ", "b"),
            ("x",): ("x",),
            (" " * 3, *([" "] * 1000), "x", *([" "] * 1000)): ("x",),
        }
        for nodes, expected in cases.items():
            with self.subTest(len(nodes)):
                self.assertEqual(_strip_nodes(nodes), expected)
                self.assertEqual("".join(_strip_nodes(nodes)), "".join(nodes).strip())

    def test_unreproducible_masking_withholds_the_whole_document(self) -> None:
        begin, end = "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----"
        text = f'{begin}\nQZJ&lt;Pass x="{end} {begin}"&gt;QZJQ&lt;/Pass&gt;tail'
        with tempfile.TemporaryDirectory() as temp:
            path = write_docx_body(
                Path(temp) / "crafted.docx",
                f'<w:p><w:r><w:t xml:space="preserve">live {recovery_key(1)}</w:t></w:r>'
                f'<w:del w:id="1" w:author="a"><w:r><w:delText>{recovery_key(2)}</w:delText></w:r></w:del>'
                f'<w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>',
            )
            outputs = [extract_redacted_text(path, "docx", include_layout=True), extract_redacted_text(path, "docx")]
        for output, redacted in outputs:
            self.assertTrue(redacted)
            self.assertEqual(output, "(비밀 값이 든 파일 — 정책상 본문을 저장하지 않음)")

    def test_masking_spans_replay_every_redactor_substitution(self) -> None:
        from rapidtriage.artifacts.windows.system_extras import WITHHELD_TEXT
        from rapidtriage.core.docs import _redaction_spans, redact_document_text

        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc <Pass>zz</Pass>\n-----END RSA PRIVATE KEY-----"
        texts = {
            "keys apart": f"{recovery_key(1)} {recovery_key(2)}x{recovery_key(3)}",
            "store secrets": f'<Pass encoding="base64">c2VjcmV0</Pass> {pem}\nPrivate-Lines: 2\nAAAA\nPrivate-MAC: ff {recovery_key(4)}',
        }
        paths = {
            "document": Path("memo.docx"),
            "key file": Path("BitLocker Recovery Key 1234ABCD-1234-1234-1234-1234567890AB.txt"),
            "secret store": Path("Microsoft") / "Credentials" / "memo.docx",
        }
        for (text_name, text), (path_name, path) in ((t, p) for t in texts.items() for p in paths.items()):
            with self.subTest(text=text_name, path=path_name):
                spans = _redaction_spans(path, text)
                self.assertIsNotNone(spans)
                assert spans is not None
                rebuilt, kept = [], 0
                for start, end, replacement in spans:
                    self.assertLessEqual(kept, start)
                    rebuilt += [text[kept:start], replacement]
                    kept = end
                self.assertEqual("".join([*rebuilt, text[kept:]]), redact_document_text(path, text))
                if path_name == "secret store":
                    self.assertEqual(spans, [(0, len(text), WITHHELD_TEXT)])
                elif text_name == "keys apart":
                    self.assertEqual(len(spans), 3)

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

    def test_write_result_streams_json_without_single_dumps_call(self) -> None:
        payload = {
            "command": "docs-index",
            "documents": [{"id": 0, "path": "a.txt", "text_length": 4}],
            "terms": {"alpha": [{"document_id": 0, "count": 2}]},
        }
        with tempfile.TemporaryDirectory() as tmp_dir:
            target = Path(tmp_dir) / "nested" / "index.json"
            with patch("rapidtriage.core.docs.json.dumps", side_effect=AssertionError("monolithic dumps")):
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
