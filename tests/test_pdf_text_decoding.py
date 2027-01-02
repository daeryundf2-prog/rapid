"""PDF strings, object streams, page resources, text positions and RC4 security (ISO 32000-1)."""

from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
import zlib
from pathlib import Path

from rapidtriage.core.doc_text.inflate import TextTooLarge
from rapidtriage.core.doc_text.pdf_document import _pdf_file_id, _pdf_lzw_bytes, _rc4
from rapidtriage.core.doc_text.pdf_syntax import (
    _pdf_dict_value,
    _pdf_string_at,
    _pdf_string_bytes,
)
from rapidtriage.core.docs import extract_document_text, extract_text
from rapidtriage.core.docs.formats import TextExtractionTooLarge
from rapidtriage.core.rules import _extract_pdf_literal_strings
from tests.test_pdf_cid_fonts import build_pdf, extract

WIN_FONT = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
MAC_FONT = b"<< /Type /Font /Subtype /TrueType /BaseFont /Arial /Encoding /MacRomanEncoding >>"


def stream(data: bytes, dictionary: bytes = b"") -> bytes:
    packed = zlib.compress(data)
    return b"<< " + dictionary + b" /Length %d /Filter /FlateDecode >>\nstream\n" % len(packed) + packed + b"\nendstream"


def pdf(objects: dict[int, bytes], *, trailer: bytes = b"<< /Root 1 0 R >>", generation: int = 0) -> bytes:
    out = b"%PDF-1.5\n"
    for number, body in objects.items():
        out += b"%d %d obj\n" % (number, generation) + body + b"\nendobj\n"
    return out + b"trailer\n" + trailer + b"\n%%EOF\n"


def object_stream(members: dict[int, bytes]) -> bytes:
    """7.5.7: ``N`` pairs "number offset" up to ``First``; offsets count from ``First``."""
    header, body = b"", b""
    for number, data in members.items():
        header += b"%d %d " % (number, len(body))
        body += data + b"\n"
    return stream(header + body, b"/Type /ObjStm /N %d /First %d" % (len(members), len(header)))


def one_page(content: bytes) -> str:
    return extract(build_pdf(content, {5: WIN_FONT})).text


class StringTests(unittest.TestCase):
    def test_literal_string_escapes(self) -> None:
        """7.3.4.2 Table 3 and its examples: octal takes at most three digits, an unknown escape
        keeps its character (8 and 9 are no octal digits), an escaped CR, LF or CR LF ends no line."""
        for token, expected in (
            (rb"(\n\r\t\b\f\(\)\\)", b"\n\r\t\b\f()\\"),
            (rb"(\0053)", b"\x053"),
            (rb"(\053\53)", b"++"),
            (rb"(a\5b)", b"a\x05b"),
            (rb"(\q\\n)", rb"q\n"),
            (b"(These two strings \\\nare the same.)", b"These two strings are the same."),
            (rb"(\377\376)", b"\xff\xfe"),
            (b"(ab\\\r\ncd\\\ref\\\ngh)", b"abcdefgh"),
            (rb"(\8\9\18)", b"89\x018"),
        ):
            with self.subTest(token=token):
                self.assertEqual(_pdf_string_bytes(token), expected)

    def test_balanced_parentheses_nest_to_any_depth(self) -> None:
        """7.3.4.2: "Balanced pairs of parentheses within a string require no special treatment"."""
        for text in (b"a (b (c) d) e", b"((((x))))", b"(1) (2 (3) (4 (5)))", rb"(\( (\) (z)))"):
            with self.subTest(text=text):
                expected = text.replace(b"\\", b"").decode()
                self.assertEqual(one_page(b"BT /F1 10 Tf 72 720 Td (" + text + b") Tj 0 -20 Td (next) Tj ET"), expected + "\nnext")
        damaged = b"BT /F1 10 Tf 72 720 Td " + b"(a (b (c " * 40_000 + b"Tj (kept) Tj ET"
        self.assertEqual(one_page(damaged), "kept")

    def test_file_identifier_with_nested_parentheses(self) -> None:
        self.assertEqual(_pdf_file_id(rb"/ID [ (a(b(c))\)) <00> ]"), b"a(b(c)))")
        self.assertEqual(_pdf_file_id(b"/ID [ (never closed"), b"")

    def test_hexadecimal_strings(self) -> None:
        """7.3.4.3: white space is ignored and an odd last digit is followed by an assumed 0 (<901FA> is 90 1F A0)."""
        self.assertEqual(_pdf_string_bytes(b"<901FA>"), bytes.fromhex("901fa0"))
        self.assertEqual(_pdf_string_bytes(b"<4E 6F\r\n76>"), b"Nov")

    def test_dictionary_strings_and_values(self) -> None:
        dictionary = rb"<< /Oxy (no) /O (a\)(b)\\) /U <41 42> /D << /N 7 /In << /X (>) >> >> /R 12 0 R /A [1 0 R 2 0 R] /Name /Va-lue/Next 5 >>"
        self.assertEqual(_pdf_string_at(dictionary, b"O"), rb"a)(b)" + b"\\")
        self.assertEqual(_pdf_string_at(dictionary, b"U"), b"AB")
        self.assertIsNone(_pdf_string_at(dictionary, b"D"))
        self.assertIsNone(_pdf_string_at(b"/O (never closed", b"O"))
        self.assertEqual(_pdf_dict_value(dictionary, b"R"), b"12 0 R")
        self.assertEqual(_pdf_dict_value(dictionary, b"A"), b"[1 0 R 2 0 R]")
        self.assertEqual(_pdf_dict_value(dictionary, b"Name"), b"/Va-lue")
        self.assertEqual(_pdf_dict_value(dictionary, b"Next"), b"5")
        self.assertEqual(_pdf_dict_value(b"/D << /A << /B 1 >> /C 2 >> /E 3", b"D"), b"<< /A << /B 1 >> /C 2 >>")


class ContentTests(unittest.TestCase):
    def test_line_and_string_operators(self) -> None:
        """9.4.2 / 9.4.3: Td and T* change the line; ' and " move to the next line and show their (last) string.
        7.2.3: a comment is white space, also between an operand and its operator."""
        content = (
            b"BT /F1 10 Tf 12 TL 72 720 Td (Name) Tj 100 0 Td (Kim) % (comment) Tj\n Tj "
            b"0 -12 Td (second \\(2\\)) Tj T* (third) Tj (fourth) ' 1 .5 (fifth) \" ET"
        )
        self.assertEqual(one_page(content), "Name Kim\nsecond (2)\nthird\nfourth\nfifth")

    def test_td_counts_from_the_line_start_not_from_the_end_of_the_shown_text(self) -> None:
        """9.4.2 Table 108: Td moves "to the start of the next line, offset from the start of the current line"."""
        self.assertEqual(one_page(b"BT /F1 10 Tf 72 720 Td (Agree) Tj 25 0 Td (ment) Tj ET"), "Agreement")
        self.assertEqual(one_page(b"BT /F1 10 Tf 72 720 Td (a) Tj 6 0 Td (b) Tj 6 0 Td (c) Tj 20 0 Td (d) Tj ET"), "abc d")
        self.assertEqual(one_page(b"BT /F1 10 Tf 72 720 Td (first line) Tj T* (se) Tj 10 0 Td (cond) Tj ET"), "first line\nsecond")

    def test_kerned_array_joins_letters_and_keeps_word_gaps(self) -> None:
        """9.4.3 TJ: a negative number (thousandths) moves right; a kern joins, a word space separates; a positive one moves left."""
        self.assertEqual(one_page(b"BT /F1 10 Tf 72 720 Td [(W) 80 (ord) -278 <6F6E65> -20 (s)] TJ ET"), "Word ones")

    def test_text_matrix_places_single_letters(self) -> None:
        """9.4.2 Tm: e and f are the position, a the scale of a 1-unit font; four letters, a gap and a new line."""
        content = b"BT /F1 1 Tf " + b" ".join(b"12 0 0 12 %d %d Tm (%s) Tj" % item for item in ((72, 720, b"A"), (78, 720, b"B"), (200, 720, b"C"), (72, 700, b"D"))) + b" ET"
        self.assertEqual(one_page(content), "AB C\nD")

    def test_simple_font_encodings(self) -> None:
        """Annex D.2: code 0x8E is Z caron in WinAnsiEncoding and e acute in MacRomanEncoding; 0x80 is the Euro sign / A dieresis."""
        content = b"BT /F1 10 Tf 72 720 Td (\\216\\200) Tj ET"
        self.assertEqual(extract(build_pdf(content, {5: WIN_FONT})).text, "\u017d\u20ac")
        self.assertEqual(extract(build_pdf(content, {5: MAC_FONT})).text, "\u00e9\u00c4")

    def test_partial_unicode_map_keeps_unmapped_amount_in_declared_encoding(self) -> None:
        cmap = b"begincmap\n1 begincodespacerange <00> <FF> endcodespacerange\n1 beginbfchar <41> <C6D0> endbfchar\nendcmap"
        content = b"BT /F1 12 Tf 20 700 Td (1000A \\216) Tj ET"
        for font, expected in ((WIN_FONT, "1000원 Ž"), (MAC_FONT, "1000원 é")):
            with self.subTest(font=font):
                found = extract(build_pdf(content, {5: font[:-2] + b"/ToUnicode 6 0 R >>", 6: (b"", cmap)}))
                self.assertEqual(found.text, expected)


class DocumentStructureTests(unittest.TestCase):
    def test_vector_stream_keeps_state_changes_without_tokenizing_coordinates(self) -> None:
        from rapidtriage.core.doc_text.pdf_text import _pdf_content_tokens

        drawing = b"q /Q gs % Q\n0 0 m " + b"1 2 l 3 4 l " * 1000 + b"S Q"
        self.assertEqual(list(_pdf_content_tokens([drawing])), [b"q", b"Q"])

    def test_drawing_keeps_the_name_of_a_form_drawn_in_the_next_stream(self) -> None:
        page = b"<< /Type /Page /Contents [4 0 R 5 0 R] /Resources << /XObject << /Seal 6 0 R >> >> >>"
        form = stream(b"BT (LEE) Tj ET", b"/Type /XObject /Subtype /Form /BBox [0 0 9 9]")
        for before, after in ((b"q ", b"Q "), (b"", b"")):
            with self.subTest(before=before):
                drawing = stream(before + b"/Se#61l % /Other Q\n")
                words = stream(b"Do " + after + b"BT (AM) Tj ET")
                found = extract(pdf({3: page, 4: drawing, 5: words, 6: form}))
                self.assertEqual(found.text, "LEE\nAM")

    def test_saved_graphics_state_restores_font_and_size_across_streams(self) -> None:
        page = b"<< /Type /Page /Contents [4 0 R 7 0 R 8 0 R 9 0 R 10 0 R] /Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> >>"
        alternate = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [49 /nine] >> >>"
        parts = (
            b"BT /F1 12 Tf 20 700 Td (Amount) Tj ET ",
            b"q ",
            b"BT /F2 72 Tf 20 600 Td (1) Tj ET q BT /F1 12 Tf 20 500 Td (1) Tj ET Q BT 20 400 Td (1) Tj ET ",
            b"Q ",
            b"BT 20 380 Td (1000) Tj ET",
        )
        streams = {number: stream(part) for number, part in zip((4, 7, 8, 9, 10), parts, strict=True)}
        found = extract(pdf({3: page, 5: WIN_FONT, 6: alternate, **streams}))
        self.assertEqual(found.text, "Amount\n9\n1\n9\n1000")

    def test_pages_and_fonts_inside_an_object_stream(self) -> None:
        """7.5.7: every object but the content streams lies in one compressed object stream."""
        members = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R 9 0 R] /Count 2 >>",
            3: b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            9: b"<< /Type /Page /Parent 2 0 R /Contents 8 0 R /Resources << /Font << /F1 6 0 R >> >> >>",
            5: WIN_FONT,
            6: MAC_FONT,
        }
        show = b"BT /F1 10 Tf 72 720 Td (%s \\216) Tj ET"
        found = extract(pdf({4: stream(show % b"first"), 8: stream(show % b"second"), 7: object_stream(members)}))
        self.assertEqual((found.status, found.text), ("ok", "first \u017d\nsecond \u00e9"))

    def test_damaged_object_stream_costs_only_its_damaged_entries(self) -> None:
        """7.5.7: the header holds N pairs of integers. A pair, an N or a First that is no integer loses its own
        object; the other objects of that stream and of the file are kept."""
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        content = stream(b"BT /F1 10 Tf 72 720 Td (kept) Tj ET")
        header = b"9 zz 3 6 "
        inside = stream(header + b"<< >> " + page, b"/Type /ObjStm /N 2 /First %d" % len(header))
        for name, objects in (
            ("bad offset", {3: page, 10: stream(b"9 zz << >>", b"/Type /ObjStm /N 1 /First 5")}),
            ("bad pair before a good one", {10: inside}),
            ("bad N", {3: page, 10: stream(b"9 0 << >>", b"/Type /ObjStm /N x /First 4")}),
            ("bad First", {3: page, 10: stream(b"9 0 << >>", b"/Type /ObjStm /N 1 /First x")}),
        ):
            with self.subTest(name=name):
                found = extract(pdf({4: content, 5: WIN_FONT, **objects}))
                self.assertEqual(found.text, "kept")
                self.assertEqual(len(found.warnings), 1)

    def test_contents_given_as_a_reference_to_an_array(self) -> None:
        """7.7.3.3 Table 30: Contents is a stream or an array of streams, and 7.3.10 lets any value be a reference."""
        page = b"<< /Type /Page /Contents 6 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        parts = {4: stream(b"BT /F1 10 Tf 72 720 Td (kept) Tj ET"), 7: stream(b"BT /F1 10 Tf 72 700 Td (too) Tj ET")}
        self.assertEqual(extract(pdf({3: page, **parts, 5: WIN_FONT, 6: b"[4 0 R 7 0 R]"})).text, "kept\ntoo")

    def test_content_streams_of_a_page_are_one_stream(self) -> None:
        """7.8.2 / Table 30: "as if all of the streams in the array were concatenated"; they may be divided between any
        two tokens, so a text object, its font and even an operand can come from an earlier stream."""
        page = b"<< /Type /Page /Contents [4 0 R 6 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"
        begin = b"BT /F1 10 Tf 72 720 Td (first) Tj"
        for name, one, two, expected in (
            ("open text object", begin, b"0 -20 Td (second) Tj ET", "first\nsecond"),
            ("open operand", begin + b" 0 -20 Td (second)", b"Tj ET", "first\nsecond"),
            ("font set before", b"/F1 10 Tf", b"BT 72 720 Td (\\216) Tj ET", "\u00e9"),
            ("two text objects", begin + b" ET", b"BT /F1 10 Tf 72 600 Td (second) Tj ET", "first\nsecond"),
        ):
            with self.subTest(name=name):
                self.assertEqual(extract(pdf({3: page, 4: stream(one), 5: MAC_FONT, 6: stream(two)})).text, expected)
        damaged = b"<< /Filter /FlateDecode >>\nstream\nxxxx\nendstream"
        found = extract(pdf({3: page, 4: damaged, 5: WIN_FONT, 6: stream(b"0 -20 Td (second) Tj ET")}))
        self.assertEqual(found.text, "second")
        self.assertIn("FlateDecode 실패", found.warnings)

    def test_form_text_is_not_glued_to_the_page_text(self) -> None:
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Fm0 6 0 R >> >> >>"
        form = stream(b"BT /F1 10 Tf (form) Tj ET", b"/Type /XObject /Subtype /Form /BBox [0 0 9 9]")
        self.assertEqual(extract(pdf({3: page, 4: stream(b"BT /F1 10 Tf (page) Tj ET /Fm0 Do"), 5: WIN_FONT, 6: form})).text, "page\nform")

    def test_ascii_filters_before_flate(self) -> None:
        """7.4.2 / 7.4.3: hexadecimal pairs up to ">" with an assumed last 0, base-85 groups up to "~>", white space
        ignored in both; Table 5: the filters of an array apply in order."""
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        content = b"BT /F1 10 Tf 72 720 Td (reportlab) Tj ET"
        packed = zlib.compress(content)
        ascii85 = base64.a85encode(packed, wrapcol=20) + b"~>"
        for filters, data, expected in (
            (b"[/ASCII85Decode /FlateDecode]", ascii85, "reportlab"),
            (b"[ /A85 /Fl ]", ascii85[:-2], "reportlab"),
            (b"/ASCII85Decode", base64.a85encode(content + bytes(8)) + b"~>", "reportlab"),
            (b"[/ASCIIHexDecode /FlateDecode]", packed.hex(" ").encode() + b"\n>", "reportlab"),
            (b"/AHx", (content + b" ").hex().encode()[:-1] + b" >", "reportlab"),
        ):
            with self.subTest(filters=filters):
                body = b"<< /Filter " + filters + b" /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"
                found = extract(pdf({3: page, 4: body, 5: WIN_FONT}))
                self.assertEqual((found.status, found.text, found.reason), ("ok", expected, ""))

    def test_content_stream_that_cannot_be_decoded_is_disclosed(self) -> None:
        """A page stream with a filter the reader lacks (7.4.5 RunLengthDecode) or with damage loses its text: the row says so."""
        page = b"<< /Type /Page /Contents [4 0 R 6 0 R] /Resources << /Font << /F1 5 0 R >> >> >>"
        kept = stream(b"BT /F1 10 Tf 72 720 Td (kept) Tj ET")
        for name, body in (
            ("unsupported", b"<< /Filter /RunLengthDecode >>\nstream\n\x80\nendstream"),
            ("impossible LZW code", b"<< /Filter /LZWDecode >>\nstream\n\x80\x7f\xff\nendstream"),
            ("predictor without rows", stream(b"BT", b"/DecodeParms << /Predictor 15 /Columns 0 >>")),
            ("overflowing base-85 group", b"<< /Filter /ASCII85Decode >>\nstream\nuuuuu~>\nendstream"),
            ("damaged flate", b"<< /Filter /FlateDecode >>\nstream\nxxxx\nendstream"),
        ):
            with self.subTest(name=name):
                found = extract(pdf({3: page, 4: body, 5: WIN_FONT, 6: kept}))
                self.assertEqual((found.status, found.text), ("ok", "kept"))
                self.assertIn("스트림 1개", found.reason)
                alone = extract(pdf({3: page.replace(b" 6 0 R]", b"]"), 4: body, 5: WIN_FONT}))
                self.assertEqual(alone.status, "no-text")
                self.assertIn("스트림 1개", alone.reason)
        cut = base64.a85encode(b"BT /F1 10 Tf 72 720 Td (kept) Tj ET BT (lost) Tj ET")
        found = extract(pdf({3: page.replace(b" 6 0 R]", b"]"), 4: b"<< /Filter /A85 >>\nstream\n" + cut[:45] + b"\xff" + cut[46:] + b"~>\nendstream", 5: WIN_FONT}))
        self.assertEqual((found.text, found.warnings), ("kept", ["A85 손상"]))

    def test_resources_are_inherited_from_the_nearest_parent(self) -> None:
        """7.7.3.4: a page without /Resources uses those of its ancestor, not of another branch with the same font name."""
        content = stream(b"BT /F1 10 Tf 72 720 Td (\\216) Tj ET")
        for parent, expected in ((10, "\u017d"), (11, "\u00e9")):
            with self.subTest(parent=parent):
                objects = {
                    2: b"<< /Type /Pages /Kids [10 0 R 11 0 R] >>",
                    10: b"<< /Type /Pages /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
                    11: b"<< /Type /Pages /Parent 2 0 R /Resources 12 0 R >>",
                    12: b"<< /Font << /F1 6 0 R >> >>",
                    3: b"<< /Type /Page /Parent %d 0 R /Contents 4 0 R >>" % parent,
                    4: content,
                    5: WIN_FONT,
                    6: MAC_FONT,
                }
                self.assertEqual(extract(pdf(objects)).text, expected)

    def test_text_of_nested_form_xobjects_uses_their_own_fonts(self) -> None:
        """8.10.1: a form XObject has its own resource dictionary; F1 means another font inside it."""
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Fm0 7 0 R /Im0 9 0 R >> >> >>"
        form = b"/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Resources << /Font << /F1 6 0 R >> %s >>"
        found = extract(
            pdf(
                {
                    3: page,
                    4: stream(b"BT /F1 10 Tf 72 720 Td (page \\216 ) Tj ET /Fm0 Do"),
                    5: WIN_FONT,
                    6: MAC_FONT,
                    7: stream(b"BT /F1 10 Tf (form \\216 ) Tj ET /Fm1 Do", form % b"/XObject << /Fm1 8 0 R >>"),
                    8: stream(b"BT /F1 10 Tf (inner) Tj ET", form % b""),
                    9: stream(b"BT (image bytes) Tj ET", b"/Type /XObject /Subtype /Image /Width 1 /Height 1"),
                }
            )
        )
        self.assertEqual(found.text.split(), ["page", "\u017d", "form", "\u00e9", "inner"])

    def test_bytes_before_the_header(self) -> None:
        """Adobe PDF Reference, Appendix H, note on 3.4.1: the header may lie anywhere in the first 1,024 bytes."""
        data = build_pdf(b"BT /F1 10 Tf 72 720 Td [(kern) -20 (ed)] TJ ET", {5: WIN_FONT})
        locked = pdf({3: b"<< /Type /Page >>"}, trailer=b"<< /Encrypt 6 0 R >>")
        for size, status, text in ((6, "ok", "kerned"), (1019, "ok", "kerned"), (1020, "unsupported", "")):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "a.pdf"
                path.write_bytes(b"\n".rjust(size, b"x") + data)
                found = extract_document_text(path, "pdf")
                self.assertEqual((found.status, found.text), (status, text))
        self.assertEqual(extract(b"junk\n" + locked).status, "encrypted")

    def test_file_that_lost_its_page_objects_still_gives_its_content_streams(self) -> None:
        objects = {
            4: stream(b"BT /F1 10 Tf 72 720 Td (survivor) Tj ET"),
            6: stream(b"BT (metadata) Tj ET", b"/Type /Metadata /Subtype /XML"),
            7: stream(b"BT (picture) Tj ET", b"/Type /XObject /Subtype /Image"),
        }
        self.assertEqual(extract(pdf(objects)).text, "survivor")

    def test_damaged_flate_streams(self) -> None:
        """A stream cut short keeps the text before the cut; a corrupted one is disclosed and the other page is kept.
        Row 0 shows the MD5 of the byte 00."""
        text = "\n".join(f"0 -12 Td (row {index} {hashlib.md5(bytes([index])).hexdigest()}) Tj" for index in range(200))
        packed = zlib.compress(f"BT /F1 10 Tf 72 720 Td {text} ET".encode())
        pages = {
            3: b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            6: b"<< /Type /Page /Contents 7 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
            5: WIN_FONT,
            7: stream(b"BT /F1 10 Tf 72 720 Td (other page) Tj ET"),
        }
        cut = extract(pdf({**pages, 4: b"<< /Filter /FlateDecode >>\nstream\n" + packed[: len(packed) // 2] + b"\nendstream"}))
        self.assertIn("row 0 93b885adfe0da089cdf634904fd59f71", cut.text)
        self.assertNotIn("row 199", cut.text)
        self.assertIn("other page", cut.text)
        broken = extract(pdf({**pages, 4: b"<< /Filter /FlateDecode >>\nstream\n\x00\x01" + packed + b"\nendstream"}))
        self.assertEqual(broken.text, "other page")
        self.assertTrue(broken.warnings)


class IncrementalUpdateTests(unittest.TestCase):
    """7.5.6: changes are appended and the older objects stay in the file, so the last definition of a number counts."""

    PAGE = b"<< /Type /Page /Contents %d 0 R /Resources << /Font << /F1 5 0 R >> >> >>"

    @staticmethod
    def show(text: bytes) -> bytes:
        return stream(b"BT /F1 10 Tf 72 720 Td (" + text + b") Tj ET")

    def file(self, *revisions: dict[int, bytes]) -> bytes:
        first, *later = revisions
        return pdf({5: WIN_FONT, **first}) + b"".join(pdf(objects).removeprefix(b"%PDF-1.5\n") for objects in later)

    def test_latest_revision_wins_wherever_its_objects_lie(self) -> None:
        old, new = {4: self.show(b"old text")}, {6: self.show(b"new text")}
        for name, before, after in (
            ("two object streams", {**old, 10: object_stream({3: self.PAGE % 4})}, {**new, 11: object_stream({3: self.PAGE % 6})}),
            ("object stream after a plain object", {**old, 3: self.PAGE % 4}, {**new, 11: object_stream({3: self.PAGE % 6})}),
            ("plain object after an object stream", {**old, 10: object_stream({3: self.PAGE % 4})}, {**new, 3: self.PAGE % 6}),
            ("replaced content stream", {**old, 3: self.PAGE % 4}, {4: self.show(b"new text")}),
        ):
            with self.subTest(name=name):
                found = extract(self.file(before, after))
                self.assertEqual((found.status, found.text), ("ok", "new text"))
                self.assertIn("이전 저장본", found.reason)

    def test_update_that_changes_no_text_is_not_reported(self) -> None:
        first = {3: self.PAGE % 4, 4: self.show(b"same text")}
        for name, update in (("same page", {3: self.PAGE % 4}), ("annotated page", {3: (self.PAGE % 4)[:-2] + b"/Annots [] >>"}), ("rewritten stream", {4: self.show(b"same  text")})):
            with self.subTest(name=name):
                found = extract(self.file(first, update))
                self.assertEqual((found.text, found.reason), ("same text", ""))

    def test_page_removed_from_the_page_tree_is_disclosed(self) -> None:
        """7.7.3.2: the pages of a document are the leaves of the tree under the catalog's Pages entry."""
        first = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R 7 0 R] /Count 2 >>",
            3: self.PAGE % 4,
            4: self.show(b"first page"),
            7: self.PAGE % 8,
            8: self.show(b"second page"),
        }
        self.assertEqual(extract(self.file(first)).reason, "")
        found = extract(self.file(first, {2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"}))
        self.assertEqual(found.text, "first page\nsecond page")
        self.assertIn("페이지 1개의 텍스트", found.reason)
        self.assertEqual(extract(self.file(first, {2: b"<< /Type /Pages /Kids [3 0 R 99 0 R] /Count 2 >>"})).reason, "")

    def test_reordered_pages_follow_the_latest_tree_before_unlisted_pages(self) -> None:
        first = {
            1: b"<< /Type /Catalog /Pages 2 0 R >>",
            2: b"<< /Type /Pages /Kids [3 0 R 7 0 R 9 0 R] /Count 3 >>",
            3: self.PAGE % 4, 4: self.show(b"END"),
            7: self.PAGE % 8, 8: self.show(b"draft"),
            9: self.PAGE % 10, 10: self.show(b"START"),
        }
        update = {
            2: b"<< /Type /Pages /Kids 11 0 R /Count 2 >>",
            11: b"[12 0 R 3 0 R]",
            12: b"<< /Type /Pages /Parent 2 0 R /Kids [9 0 R] /Count 1 >>",
        }
        found = extract(self.file(first, update))
        self.assertEqual(found.text, "START\nEND\ndraft")
        self.assertIn("페이지 1개의 텍스트", found.reason)
        update[11] = b"[12 0 R 99 0 R 3 0 R]"
        damaged = extract(self.file(first, update))
        self.assertEqual(damaged.text, found.text)
        self.assertNotIn("지운 페이지", damaged.reason)
        self.assertTrue(damaged.warnings)


PADDING = bytes.fromhex("28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a")


def rc4(key: bytes, data: bytes) -> bytes:
    """Written for this test from the RC4 description (key schedule, then output bytes)."""
    box = list(range(256))
    swap = 0
    for index, value in enumerate((key * 256)[:256]):
        swap = (swap + box[index] + value) % 256
        box[index], box[swap] = box[swap], box[index]
    out, left, right = [], 0, 0
    for byte in data:
        left = (left + 1) % 256
        right = (right + box[left]) % 256
        box[left], box[right] = box[right], box[left]
        out.append(byte ^ box[(box[left] + box[right]) % 256])
    return bytes(out)


def literal(data: bytes) -> bytes:
    return b"(" + b"".join(b"\\%03o" % byte for byte in data) + b")"


class SecurityTests(unittest.TestCase):
    OWNER = bytes(range(200, 232))
    FILE_ID = b"id with (paren)\\"

    def encrypted(self, revision: int, *, extra: bytes, length: int, generation: int = 0, password: bytes = b"", crypt: bool = True) -> bytes:
        """7.6.3 algorithms 2, 4 and 5 for the user password ``password``; stream keys by algorithm 1."""
        permissions = -44
        padded = (password + PADDING)[:32]
        seed = padded + self.OWNER + (permissions & 0xFFFFFFFF).to_bytes(4, "little") + self.FILE_ID
        if b"/EncryptMetadata false" in extra:
            seed += b"\xff" * 4
        key = hashlib.md5(seed).digest()
        for _ in range(50 if revision >= 3 else 0):
            key = hashlib.md5(key[:length]).digest()
        key = key[:length]
        if revision == 2:
            user = rc4(key, PADDING)
        else:
            user = hashlib.md5(PADDING + self.FILE_ID).digest()
            for index in range(20):
                user = rc4(bytes(byte ^ index for byte in key), user)
            user += bytes(16)
        content = zlib.compress(b"BT /F1 10 Tf 72 720 Td (secret of revision %d) Tj ET" % revision)
        if crypt:
            object_key = hashlib.md5(key + (4).to_bytes(3, "little") + generation.to_bytes(2, "little")).digest()[: min(length + 5, 16)]
            content = rc4(object_key, content)
        objects = {
            3: b"<< /Type /Page /Contents 4 %d R /Resources << /Font << /F1 5 %d R >> >> >>" % (generation, generation),
            4: b"<< /Filter /FlateDecode /Length %d >>\nstream\n" % len(content) + content + b"\nendstream",
            5: WIN_FONT,
            6: b"<< /Filter /Standard /R %d /P %d /O " % (revision, permissions) + literal(self.OWNER) + b" /U " + literal(user) + b" " + extra + b" >>",
        }
        trailer = b"<< /Encrypt 6 %d R /ID [" % generation + literal(self.FILE_ID) + b" " + literal(self.FILE_ID) + b"] >>"
        return pdf(objects, trailer=trailer, generation=generation)

    def test_rc4_published_vectors(self) -> None:
        """RFC 6229 section 2 (key 0102030405, offset 0) and the "Key"/"Plaintext" vector of the original posting."""
        self.assertEqual(_rc4(bytes.fromhex("0102030405"), bytes(16)).hex(), "b2396305f03dc027ccc3524a0a1118a8")
        self.assertEqual(_rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")

    def test_revisions_that_open_with_the_empty_user_password(self) -> None:
        """7.6.3.3 algorithm 2 step i: a revision 2 key always has 5 bytes, whatever /Length says."""
        identity = b"/V 4 /CF << /StdCF << /CFM /V2 /Length 16 >> >> /StmF /Identity /StrF /Identity"
        filters = b"/V 4 /CF << /StdCF << /AuthEvent /DocOpen /CFM /V2 /Length 16 >> >> /StmF /StdCF /StrF /StdCF /EncryptMetadata false"
        for revision, options in (
            (2, {"extra": b"/V 1", "length": 5}),
            (2, {"extra": b"/V 1", "length": 5, "generation": 3}),
            (2, {"extra": b"/V 1 /Length 128", "length": 5}),
            (3, {"extra": b"/V 2 /Length 64", "length": 8}),
            (4, {"extra": filters, "length": 16}),
            (4, {"extra": identity, "length": 16, "crypt": False}),
        ):
            with self.subTest(revision=revision, options=options):
                found = extract(self.encrypted(revision, **options))
                self.assertEqual((found.status, found.text), ("ok", f"secret of revision {revision}"))

    def test_files_that_cannot_be_opened_are_encrypted_not_empty(self) -> None:
        for name, data in (
            ("user password", self.encrypted(2, extra=b"/V 1", length=5, password=b"1234")),
            ("AES-256", self.encrypted(3, extra=b"/V 5", length=16)),
            ("other handler", self.encrypted(2, extra=b"/V 1", length=5).replace(b"/Filter /Standard", b"/Filter /Example.Handler")),
            ("missing U", self.encrypted(2, extra=b"/V 1", length=5).replace(b" /U (", b" /X (")),
            ("missing dictionary", self.encrypted(2, extra=b"/V 1", length=5).replace(b"\n6 0 obj", b"\n7 0 obj")),
        ):
            with self.subTest(name=name):
                found = extract(data)
                self.assertEqual((found.status, found.text, found.encrypted), ("encrypted", "", True))


def lzw(data: bytes, *, early_change: int = 1) -> bytes:
    """7.4.4.2 steps a to c, written for this test: the longest known sequence, its code, a new entry."""
    codes, table = [(256, 9)], {bytes([value]): value for value in range(256)}
    width, unused, sequence = 9, 258, b""
    for index in range(len(data)):
        longer = data[index : index + 1]
        if sequence + longer in table:
            sequence += longer
            continue
        codes.append((table[sequence], width))
        table[sequence + longer] = unused
        unused += 1
        if unused > 4095:
            codes.append((256, width))
            table, unused, width = {bytes([value]): value for value in range(256)}, 258, 9
        elif unused + early_change > 1 << width:
            width += 1
        sequence = longer
    codes += [(table[sequence], width)] if sequence else []
    codes.append((257, width if unused + early_change + 1 <= 1 << width or width == 12 else width + 1))
    bits = "".join(f"{code:0{size}b}" for code, size in codes)
    return int(bits.ljust(-(-len(bits) // 8) * 8, "0"), 2).to_bytes(-(-len(bits) // 8), "big")


class LzwAndPredictorTests(unittest.TestCase):
    """ISO 32000-1 7.4.4."""

    PLAIN, CODED = bytes([45, 45, 45, 45, 45, 65, 45, 45, 45, 66]), bytes.fromhex("800B6050220C0C8501")

    def page(self, body: bytes, dictionary: bytes) -> str:
        page = b"<< /Type /Page /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
        content = b"<< " + dictionary + b" /Length %d >>\nstream\n" % len(body) + body + b"\nendstream"
        return extract(pdf({3: page, 4: content, 5: WIN_FONT, 8: b"<< /EarlyChange 0 >>"})).text

    def test_worked_example(self) -> None:
        """Table 7 and example 2 of 7.4.4.2."""
        self.assertEqual(_pdf_lzw_bytes(self.CODED, early_change=1, limit=0), (self.PLAIN, False))
        self.assertEqual(lzw(self.PLAIN), self.CODED)
        self.assertEqual(_pdf_lzw_bytes(self.CODED[:-2], early_change=1, limit=0), (self.PLAIN[:-1], False))

    def test_code_width_and_early_change(self) -> None:
        """The table grows past 511, 1023 and 2047 entries and is cleared when full, for both values of EarlyChange."""
        data = b"".join(hashlib.sha256(bytes([index % 256, index // 256])).digest() for index in range(600))
        for early_change in (0, 1):
            for size in (300, 900, 2000, 5000, len(data)):
                with self.subTest(early_change=early_change, size=size):
                    packed = lzw(data[:size], early_change=early_change)
                    self.assertEqual(_pdf_lzw_bytes(packed, early_change=early_change, limit=0), (data[:size], False))
        self.assertNotEqual(_pdf_lzw_bytes(lzw(data), early_change=0, limit=0)[0], data)

    def test_expansion_is_bounded(self) -> None:
        packed = lzw(b"a" * 100_000)
        self.assertEqual(len(_pdf_lzw_bytes(packed, early_change=1, limit=100_000)[0]), 100_000)
        with self.assertRaises(TextTooLarge):
            _pdf_lzw_bytes(packed, early_change=1, limit=99_999)

    def test_page_stream_with_parameters(self) -> None:
        text = " ".join(f"word{index}" for index in range(400))
        content = b"BT /F1 10 Tf 72 720 Td (" + text.encode() + b") Tj ET"
        late = lzw(content, early_change=0)
        for body, dictionary in (
            (lzw(content), b"/Filter /LZWDecode"),
            (late, b"/Filter [/LZW] /DecodeParms [<< /EarlyChange 0 >>]"),
            (late, b"/Filter /LZWDecode /DecodeParms 8 0 R"),
            (base64.a85encode(late) + b"~>", b"/Filter [/ASCII85Decode /LZWDecode] /DecodeParms [null 8 0 R]"),
        ):
            with self.subTest(dictionary=dictionary):
                self.assertEqual(self.page(body, dictionary), text)

    def test_predictors(self) -> None:
        """7.4.4.4 with the row filters of RFC 2083 6: 0 none, 1 sub, 2 up, 3 average, 4 Paeth; and TIFF predictor 2."""
        content = b"BT /F1 10 Tf 72 720 Td (predicted text) Tj 0 -20 Td (more rows) Tj ET"
        columns, pixel = 4, 2
        size = columns * pixel
        rows = [content.ljust(80)[start : start + size] for start in range(0, 80, size)]
        coded, above = b"", bytes(size)
        for number, row in enumerate(rows):
            left, corner = bytes(pixel) + row[:-pixel], bytes(pixel) + above[:-pixel]
            kind = number % 5
            guess = [bytes(size), left, above, bytes((a + b) // 2 for a, b in zip(left, above, strict=True)), bytes(
                a if abs(b - c) <= abs(a - c) and abs(b - c) <= abs(a + b - 2 * c) else b if abs(a - c) <= abs(a + b - 2 * c) else c
                for a, b, c in zip(left, above, corner, strict=True)
            )][kind]  # fmt: skip
            coded += bytes([kind]) + bytes((value - minus) & 0xFF for value, minus in zip(row, guess, strict=True))
            above = row
        tiff = b"".join(row[:pixel] + bytes((row[i] - row[i - pixel]) & 0xFF for i in range(pixel, size)) for row in rows)
        for predictor, data in ((12, coded), (15, coded), (2, tiff)):
            parameters = b" /DecodeParms << /Predictor %d /Colors %d /Columns %d >>" % (predictor, pixel, columns)
            for name, body in ((b"/FlateDecode", zlib.compress(data)), (b"/LZWDecode", lzw(data))):
                with self.subTest(predictor=predictor, name=name):
                    self.assertEqual(self.page(body, b"/Filter " + name + parameters), "predicted text\nmore rows")


class RichTextTests(unittest.TestCase):
    """RTF specification, "Unicode RTF", "Font Table" and "Special Characters"."""

    def rtf(self, body: bytes, head: bytes = b"\\ansi\\ansicpg949") -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.rtf"
            path.write_bytes(b"{\\rtf1" + head + body + b"}")
            return extract_text(path, "rtf")

    def test_deleted_runs_cannot_change_a_live_amount(self) -> None:
        from rapidtriage.core.docs import extract_redacted_text

        body = rb" Amount {\deleted 9{\b 8}}1000\par Status \deleted APPROVED\deleted0 DENIED"
        self.assertEqual(self.rtf(body), "Amount 1000 Status DENIED 98 APPROVED")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.rtf"
            path.write_bytes(rb"{\rtf1" + body + b"}")
            self.assertEqual(extract_redacted_text(path, "rtf", include_layout=True)[0], "Amount 1000 Status DENIED [추적 삭제: 98] [추적 삭제: APPROVED]")

    def test_bytes_in_the_ansi_code_page(self) -> None:
        """\\ansicpgN is the code page of the \\'hh bytes; the second byte of a pair may be written as a plain letter."""
        for page, codec, text in ((949, "cp949", "\uacc4\uc57d"), (932, "cp932", "\u898b\u7a4d"), (1251, "cp1251", "\u0414\u0430"), (65001, "utf-8", "\uacc4")):
            with self.subTest(page=page):
                escaped = "".join(f"\\'{byte:02x}" for byte in text.encode(codec)).encode()
                self.assertEqual(self.rtf(b" " + escaped, b"\\ansi\\ansicpg%d" % page), text)
        self.assertEqual("\ub620".encode("cp949"), b"\x8cc")
        self.assertEqual(self.rtf(b" \\'8cc"), "\ub620")
        self.assertEqual(self.rtf(b" \\'93a\\'94", b"\\ansi"), "\u201ca\u201d")
        self.assertEqual(self.rtf(b" a\\'e9b", b"\\ansi\\ansicpg9999"), "a\ufffdb")

    def test_unicode_characters_and_the_fallback_after_them(self) -> None:
        """\\uN is signed 16-bit, "values greater than 32767 must be expressed as negative numbers"; the \\ucN characters
        after it are skipped (default 1, an escape counts as one, a brace ends them), and a group restores N."""
        for body, expected in (
            (b"\\uc1\\li-360 \\'b0\\'e8\\'be\\'e0 \\u44228?\\u50557? \\u-21308?", "\uacc4\uc57d \uacc4\uc57d \uacc4"),
            (b" Lab\\u915Gvalue", "Lab\u0393value"),
            (b"\\uc2\\u44228\\'b0\\'e8\\u50557\\'be\\'e0.", "\uacc4\uc57d."),
            (b"{\\uc0\\u44228 x}\\u50557?y", "\uacc4x\uc57dy"),
            (b"\\uc3 {\\u44228 a}bcd", "\uacc4bcd"),
            (b"\\u-10179?\\u-8704?!", "\U0001f600!"),
            (b"\\u-10179?!", "\ufffd!"),
            (b"\\u44228\\u50557?", "\uacc4\uc57d"),
            (b"\\u99999999999999999999?z", "\ufffdz"),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.rtf(body), expected)

    def test_font_character_set_wins_over_the_code_page(self) -> None:
        """A document written on an English system keeps Korean runs in a font with \\fcharset129."""
        fonts = b"{\\fonttbl{\\f0\\fcharset0 Arial;}{\\f1\\fcharset129 Batang;}{\\f2\\fcharset2 Symbol;}}"
        head = b"\\ansi\\ansicpg1252\\deff0" + fonts
        self.assertEqual(self.rtf(b"\\f0 \\'e9{\\f1 \\'b0\\'e8}\\'e9\\f1 \\'b0\\'e8\\plain \\'e9\\f2 \\'b7", head).split(), ["\u00e9\uacc4\u00e9\uacc4\u00e9\ufffd", "Arial;", "Batang;", "Symbol;"])

    def test_control_symbols_line_ends_and_binary_data(self) -> None:
        for body, expected in (
            (rb" C:\\Users \{x\} a\~b\_c d\-e", "C:\\Users {x} a b-c de"),
            (b" \\'b0\r\n\\'e8\r\n\\u50557?\r\n\\'bc\\'ad", "\uacc4\uc57d\uc11c"),
            (b" one \r\ntwo\\par three\\li-360 fo\r\nur", "one two threefour"),
            (b" a\\bin4 {{\\\\b\\bin999999 c", "abc"),
            (b" a\\'zz b", "a\ufffdzz b"),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.rtf(body), expected)

    def test_formatting_inside_a_word_does_not_divide_it(self) -> None:
        """"Conventions of an RTF reader": control words and groups change properties; only a destination, a special
        character such as \\par or \\cell, or a space in the text separates words. Bookmarks lie in the middle of words."""
        word = "\uacc4\uc57d\uc11c"
        first, last = (f"\\'{code[0]:02x}\\'{code[1]:02x}".encode() for code in (word[0].encode("cp949"), word[2].encode("cp949")))
        middle = b"\\u50557?"
        for body, expected in (
            (b"\\pard " + first + b"\\b " + middle + b"\\b0 " + last + b"\\par x", f"{word} x"),
            (b"{\\f1 " + first + b"}{\\rtlch\\fcs1 \\af0\r\n\\ltrch\\fcs0 " + middle + b"}\r\n{" + last + b"}", word),
            (first + b"{\\*\\bkmkstart _GoBack}{\\*\\bkmkend _GoBack}" + middle + last, f"{word} _GoBack _GoBack"),
            (first + b"{\\footnote {\\b no}te}" + middle + last, f"{word} note"),
            (b"a{\\field{\\*\\fldinst HYPERLINK x}{\\fldrslt \\ul b}}c", "abc HYPERLINK x"),
            (b" a\\cell b\\tab c\\emdash d\\ldblquote e\\rdblquote\\trowd", "a b c\u2014d\u201ce\u201d"),
            (b"{\\info{\\author Kim}{\\operator Lee}}{\\header top}{\\*\\shpinst{\\sp{\\sn a}{\\sv b}}{\\shptxt b{\\b o}x}}text", "text Kim Lee top a b box"),
        ):
            with self.subTest(body=body):
                self.assertEqual(self.rtf(body), expected)

    def test_unescaped_text_of_other_writers(self) -> None:
        self.assertEqual(self.rtf(" \uacc4\uc57d x".encode()), "\uacc4\uc57d x")
        self.assertEqual(self.rtf(" \uacc4\uc57d x".encode("cp949")), "\uacc4\uc57d x")


class FallbackTests(unittest.TestCase):
    """The string scan behind files the PDF reader refuses (bytes before the ``%PDF`` header and no page object)."""

    def scan(self, data: bytes, **limits: int) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.pdf"
            path.write_bytes(b"HTTP/1.1 200 OK\r\n\r\n" + data)
            return extract_text(path, "pdf", **limits)

    def test_only_strings_inside_text_objects_are_text(self) -> None:
        data = pdf(
            {
                4: stream(b"(outside) BT /F1 10 Tf (inside \\(1\\)) Tj [(kerned) -20 (pair)] TJ ET (after) q Q BT (second) Tj ET"),
                5: b"<< /Length 20 >>\nstream\r\nBT (plain stream) Tj ET\r\nendstream",
                6: stream(b"(font program) \x00\xff"),
                7: b"<< /Title (not page text) >>",
            }
        )
        self.assertEqual(self.scan(data), "inside (1) kerned pair second plain stream")

    def test_escapes_and_nesting_follow_the_string_syntax(self) -> None:
        """7.3.4.2 Table 3: a backslash escapes the character after it, once and from the left; pairs balance."""
        for literal, expected in (
            (rb"(C:\\new\\table\\)", "C:\\new\\table\\"),
            (rb"(\101\102\q)", "ABq"),
            (rb"(a \(b (c (d)) e)", "a (b (c (d)) e"),
        ):
            with self.subTest(literal=literal):
                self.assertEqual(self.scan(b"%PDF-1.0\n1 0 obj " + literal + b" (next) endobj"), expected + " next")
        self.assertEqual(_extract_pdf_literal_strings(b"(open (one) x (two)"), ["open (one", "two"])
        self.assertEqual(_extract_pdf_literal_strings(b"(" * 200_000 + b"x) (y)")[-1], "y")

    def test_file_without_streams_is_scanned_whole(self) -> None:
        self.assertEqual(self.scan(b"%PDF-1.0\n1 0 obj (hand written) endobj"), "hand written")

    def test_inflation_limit(self) -> None:
        content = b"BT (" + b"a" * 5000 + b") Tj ET"
        self.assertEqual(len(self.scan(pdf({4: stream(content)}), max_pdf_stream_decompressed_bytes=len(content))), 5000)
        with self.assertRaises(TextExtractionTooLarge):
            self.scan(pdf({4: stream(content)}), max_pdf_stream_decompressed_bytes=len(content) - 1)

    def test_page_stream_over_the_limit_is_refused_not_cut(self) -> None:
        content = b"BT /F1 10 Tf (" + b"a" * 5000 + b") Tj ET"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.pdf"
            path.write_bytes(build_pdf(content, {5: WIN_FONT}))
            self.assertEqual(len(extract_document_text(path, "pdf").text), 5000)
            with self.assertRaises(ValueError):
                extract_text(path, "pdf", max_pdf_stream_decompressed_bytes=1000)


if __name__ == "__main__":
    unittest.main()
