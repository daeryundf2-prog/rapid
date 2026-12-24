"""Document text that was lost, garbled, duplicated or never finished (synthetic inputs)."""

from __future__ import annotations

import base64
import struct
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

from rapidtriage.core import docs
from rapidtriage.core.doc_text import DocumentText, OleFile, rtf_text
from rapidtriage.core.docs import extract_document_text
from rapidtriage.core.models import DocumentCandidate
from tests.test_parser_quality_apps_docsmem import build_cfb, hwp_file_header

HP = 'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph"'


def stream(content: bytes, extra: bytes = b"") -> bytes:
    return b"<<" + extra + b"/Length %d>>\nstream\n" % len(content) + content + b"\nendstream"


def object_stream(items: list[tuple[int, bytes]]) -> bytes:
    head, body = b"", b""
    for number, value in items:
        head += b"%d %d " % (number, len(body))
        body += value + b" "
    return stream(head + body, b"/Type/ObjStm/N %d/First %d" % (len(items), len(head)))


FONT = b"/Resources<</Font<</F1 9 0 R>>>>"
PAGE = b"<</Type/Page/Parent 2 0 R" + FONT


class DocTextCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def extract(self, name: str, data: bytes) -> DocumentText:
        path = self.root / name
        path.write_bytes(data)
        return extract_document_text(path, path.suffix[1:])

    def extract_zip(self, name: str, parts: dict[str, str]) -> DocumentText:
        path = self.root / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for member, text in parts.items():
                archive.writestr(member, text)
        return extract_document_text(path, path.suffix[1:])

    def pdf(self, *objects: tuple[int, bytes]) -> DocumentText:
        base = [
            (1, b"<</Type/Catalog/Pages 2 0 R>>"),
            (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>"),
            (9, b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"),
        ]
        body = b"".join(b"%d 0 obj\n" % number + value + b"\nendobj\n" for number, value in [*base, *objects])
        return self.extract("a.pdf", b"%PDF-1.5\n" + body + b"trailer<</Root 1 0 R>>\n%%EOF")


class PlainAndMarkupTests(DocTextCase):
    def test_one_cut_byte_does_not_garble_a_cp949_file(self) -> None:
        text = "비밀 회의록\n" * 40
        self.assertEqual(self.extract("a.txt", text.encode("cp949") + b"\xb0").text.count("비밀 회의록"), 40)
        utf8 = text.encode("utf-8")
        self.assertEqual(self.extract("b.txt", utf8[:-3]).text.count("비밀 회의록"), 39)
        self.assertIn("비밀", self.extract("c.txt", b"\xff" + utf8).text)

    def test_html_character_references_are_text(self) -> None:
        self.assertEqual(self.extract("a.html", b"<p>A&amp;B &#54620;&#xad6d;&nbsp;x</p>").text, "A&B 한국 x")

    def test_unclosed_tags_do_not_take_quadratic_time(self) -> None:
        started = time.monotonic()
        self.assertEqual(docs._strip_markup("<style>x</style>y" + "<script" * 60_000 + "<" * 200_000)[:1], "y")
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(docs._strip_markup("a<script>b</script>c<STYLE>d</STYLE>e<b>f</b> 1<2"), "a c e f 1<2")

    def test_every_mbox_message_is_text(self) -> None:
        messages = b"".join(b"From a@b Mon\nFrom: a@b\nSubject: s%d\n\nbody%d\n\n" % (n, n) for n in range(40))
        self.assertIn("body39", self.extract("a.mbox", messages).text)

    def test_rtf_code_page_and_unicode_characters(self) -> None:
        def escaped(text: str) -> bytes:
            return b"".join(b"\\'%02x" % byte for byte in text.encode("cp949"))

        fonts = b"{\\fonttbl{\\f0\\fcharset129 " + escaped("굴림") + b";}{\\f1\\fcharset0 Arial;}}"
        body = escaped("비밀계약서") + b"\\f1  A\\{b\\}\\par\r\n\\u54620?\\u-21315?{\\uc2\\u44397\\'b1\\'b9} \\u-10179?\\u-8704?"
        data = b"{\\rtf1\\ansi\\ansicpg949\\deff0" + fonts + b"{\\info{\\author " + escaped("홍길동") + b"}}\\f0 " + body + b"{\\pict ffd8}{\\bin3 }}}end}"
        self.assertEqual(rtf_text(data).split("\n"), ["", "홍길동", "비밀계약서 A{b}", "한경국 \U0001f600end"])
        self.assertIn("비밀계약서", self.extract("a.rtf", data).text)

    def test_index_search_names_a_term_past_the_limit_as_found(self) -> None:
        rows = [DocumentCandidate(path=name, kind="txt", size=1, modified_at="") for name in ("a", "b")]
        index = docs.build_docs_index(self.root, rows, {"a": "alpha alpha", "b": "bravo"})
        summary = docs.search_docs_index_payload(index, ["alpha", "bravo", "none"], limit=1)["summary"]
        self.assertTrue(summary["truncated"])
        self.assertEqual(summary["missing_terms"], ["none"])


class PackagedDocumentTests(DocTextCase):
    def test_open_document_text_after_an_inline_element(self) -> None:
        text_ns = "urn:oasis:names:tc:opendocument:xmlns:text:1.0"
        content = (
            f'<o:c xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="dc" xmlns:t="{text_ns}">'
            "<t:p>계약 <t:span>금액</t:span>은 삼천만원<t:tab/>계좌 110<o:annotation><dc:creator>김</dc:creator>"
            "<t:p>메모</t:p></o:annotation>-222</t:p></o:c>"
        )
        self.assertEqual(self.extract_zip("a.odt", {"content.xml": content}).text, "계약 금액은 삼천만원\t계좌 110-222\n김\n메모")

    def test_hwpx_mixed_runs_and_table_cells(self) -> None:
        def cell(text: str) -> str:
            return f"<hp:tc><hp:subList><hp:p><hp:run><hp:t>{text}</hp:t></hp:run></hp:p></hp:subList></hp:tc>"

        section = (
            f"<sec {HP}><hp:p><hp:run><hp:t>앞<hp:tab/>뒤<hp:markpenBegin/>강조<hp:markpenEnd/>끝</hp:t></hp:run></hp:p>"
            f"<hp:p><hp:run><hp:tbl><hp:tr>{cell('성명')}{cell('홍길동')}</hp:tr></hp:tbl></hp:run></hp:p></sec>"
        )
        self.assertEqual(self.extract_zip("a.hwpx", {"Contents/section0.xml": section}).text, "앞\t뒤강조끝\n성명\n홍길동")

    def test_partly_read_hancom_documents_say_so(self) -> None:
        good = f"<sec {HP}><hp:p><hp:run><hp:t>본문</hp:t></hp:run></hp:p></sec>"
        result = self.extract_zip("a.hwpx", {"Contents/section0.xml": good, "Contents/section1.xml": "<broken"})
        self.assertEqual((result.text, result.status), ("본문", "ok"))
        self.assertIn("section1.xml", result.reason)
        payload = "본문\r".encode("utf-16-le")
        record = struct.pack("<I", 67 | len(payload) << 20) + payload
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        streams = {
            "FileHeader": hwp_file_header(1),
            "BodyText/Section0": deflate.compress(record) + deflate.flush(),
            "BodyText/Section1": b"\xff" * 40,
        }
        result = self.extract("a.hwp", build_cfb(streams))
        self.assertEqual((result.text, result.status), ("본문", "ok"))
        self.assertIn("section1", result.reason)

    def test_docx_body_part_with_a_number(self) -> None:
        body = '<w:document xmlns:w="w"><w:body><w:p><w:r><w:t>본문</w:t></w:r></w:p></w:body></w:document>'
        result = self.extract_zip("a.docx", {"word/document2.xml": body, "word/documentX.xml": "<a>no</a>"})
        self.assertEqual((result.text, result.status), ("본문", "ok"))


class OleDocumentTests(DocTextCase):
    @staticmethod
    def biff(*records: tuple[int, bytes]) -> bytes:
        return b"".join(struct.pack("<HH", kind, len(payload)) + payload for kind, payload in records)

    def test_excel_95_strings_use_the_workbook_code_page(self) -> None:
        name, value = "급여".encode("cp949"), "홍길동".encode("cp949")
        book = self.biff(
            (0x0809, struct.pack("<HHHH", 0x0500, 5, 0, 0)),
            (0x0042, struct.pack("<H", 949)),
            (0x0085, struct.pack("<IHB", 0, 0, len(name)) + name),
            (0x0204, struct.pack("<HHHH", 0, 0, 0, len(value)) + value),
        )
        self.assertEqual(self.extract("a.xls", build_cfb({"Book": book})).text, "[급여]\n홍길동")

    def test_excel_formula_text_results(self) -> None:
        book = self.biff(
            (0x0809, struct.pack("<HHHH", 0x0600, 5, 0, 0)),
            (0x0085, struct.pack("<IHBB", 0, 0, 1, 0) + b"S"),
            (0x0006, bytes(22)),
            (0x0207, struct.pack("<HB", 2, 1) + "조회".encode("utf-16-le")),
        )
        result = self.extract("a.xls", build_cfb({"Workbook": book}))
        self.assertEqual((result.text, result.status), ("[S]\n조회", "ok"))

    def test_encrypted_presentation_is_not_an_empty_one(self) -> None:
        atom = struct.pack("<HHIII", 0, 0x0FF6, 20, 20, 0xF3D1C4DF) + bytes(12)
        result = self.extract("a.ppt", build_cfb({"PowerPoint Document": bytes(range(256)), "Current User": atom}))
        self.assertEqual((result.status, result.encrypted), ("encrypted", True))

    def test_looping_difat_chain_stays_within_the_file(self) -> None:
        header = bytearray(512)
        header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
        struct.pack_into("<HHHHH", header, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
        struct.pack_into("<II", header, 0x2C, 0xFFFFFFFF, 1)
        struct.pack_into("<IIIII", header, 0x38, 4096, 0xFFFFFFFE, 0, 0, 3_000)
        struct.pack_into("<109I", header, 0x4C, *([0xFFFFFFFF] * 109))
        ole = OleFile(bytes(header) + struct.pack("<128I", *([1] * 127), 0) + bytes(512))
        self.assertLessEqual(len(ole.fat), 3 * 128)


class PdfTextTests(DocTextCase):
    def test_ascii_filters(self) -> None:
        content = b"BT /F1 12 Tf (Secret) Tj ET"
        encoded = {
            b"[/ASCII85Decode/FlateDecode]": base64.a85encode(zlib.compress(content), wrapcol=20) + b"~>",
            b"/ASCIIHexDecode": content.hex().encode() + b">",
        }
        for name, data in encoded.items():
            with self.subTest(name):
                self.assertEqual(self.pdf((3, PAGE + b"/Contents 4 0 R>>"), (4, stream(data, b"/Filter" + name))).text, "Secret")
        result = self.pdf((3, PAGE + b"/Contents 4 0 R>>"), (4, stream(b"\x80\x0b", b"/Filter/LZWDecode")))
        self.assertIn("LZWDecode", result.reason)

    def test_contents_array_is_one_stream(self) -> None:
        font = b"<</Type/Font/Subtype/Type0/Encoding/Identity-H/ToUnicode 7 0 R>>"
        cmap = stream(b"begincodespacerange <0000><FFFF> endcodespacerange beginbfchar <0001><AC00><0002><B098> endbfchar")
        page = b"<</Type/Page/Parent 2 0 R/Resources<</Font<</F1 8 0 R>>>>/Contents 5 0 R>>"
        result = self.pdf(
            (3, page), (5, b"[4 0 R 6 0 R]"), (4, stream(b"/F1 12 Tf")), (6, stream(b"BT <00010002> Tj ET")), (7, cmap), (8, font)
        )
        self.assertEqual(result.text, "가나")

    def test_td_moves_from_the_line_start(self) -> None:
        content = b"BT /F1 12 Tf 10 10 Td (W) Tj 11.3 0 Td (O) Tj 9.3 0 Td (M) Tj 60 0 Td (X) Tj ET"
        self.assertEqual(self.pdf((3, PAGE + b"/Contents 4 0 R>>"), (4, stream(content))).text, "WOM X")

    def test_only_drawn_forms_once(self) -> None:
        names = b"".join(b"/X%d %d 0 R" % (n, 20 + n) for n in range(6))
        resources = b"<</Font<</F1 9 0 R>>/XObject<<" + names + b">>>>"
        forms = [
            (20 + n, stream(b"BT /F1 12 Tf (Form%d) Tj ET%s" % (n, b" /X1 Do" if n < 2 else b""), b"/Subtype/Form/Resources 6 0 R"))
            for n in range(6)
        ]
        page = b"<</Type/Page/Parent 2 0 R/Resources 6 0 R/Contents 4 0 R>>"
        self.assertEqual(self.pdf((3, page), (6, resources), (4, stream(b"/X0 Do /X0 Do")), *forms).text, "Form0Form1")

    def test_latest_revision_in_an_object_stream(self) -> None:
        result = self.pdf(
            (10, object_stream([(3, PAGE + b"/Contents 4 0 R>>")])),
            (4, stream(b"BT /F1 12 Tf (OLD) Tj ET")),
            (11, object_stream([(3, PAGE + b"/Contents 5 0 R>>")])),
            (5, stream(b"BT /F1 12 Tf (NEW) Tj ET")),
        )
        self.assertEqual(result.text, "NEW")

    def test_simple_font_codes_missing_from_tounicode(self) -> None:
        page = b"<</Type/Page/Parent 2 0 R/Resources<</Font<</F1 8 0 R>>>>/Contents 4 0 R>>"
        cmap, content = stream(b"beginbfchar <41><0041> endbfchar"), stream(b"BT /F1 12 Tf (ABC 1\x02) Tj ET")
        encodings = {
            b"/Encoding/WinAnsiEncoding": ("ABC 1", "1개"),
            b"/Encoding<</BaseEncoding/MacRomanEncoding/Differences[2/uniAC00]>>": ("ABC 1가", ""),
            b"": ("A", "5개"),
        }
        for encoding, (text, note) in encodings.items():
            with self.subTest(encoding):
                font = b"<</Type/Font/Subtype/TrueType" + encoding + b"/ToUnicode 7 0 R>>"
                result = self.pdf((3, page), (8, font), (7, cmap), (4, content))
                self.assertEqual(result.text, text)
                self.assertEqual(note in result.reason and "glyph-only" in result.reason, bool(note))

    def test_objects_without_an_end_do_not_take_quadratic_time(self) -> None:
        started = time.monotonic()
        self.assertEqual(self.extract("a.pdf", b"%PDF-1.4\n" + b"1 0 obj " * 60_000 + b"1" * 200_000).text, "")
        self.assertLess(time.monotonic() - started, 20)


if __name__ == "__main__":
    unittest.main()
