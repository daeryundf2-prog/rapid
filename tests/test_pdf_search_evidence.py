import unittest


class EvidenceTests(unittest.TestCase):

    def test_name_escapes_are_decoded_once(self):
        from rapidtriage.core.doc_text.pdf_syntax import _pdf_name

        self.assertEqual(_pdf_name(b"Se#61l"), b"Seal")
        self.assertEqual(_pdf_name(b"#2361"), b"#61")

    def test_operand_crosses_stream_boundary(self):
        from rapidtriage.core.doc_text.pdf_text import _pdf_content_text

        self.assertEqual(_pdf_content_text([b"/Se#61l ", b"Do"], {}, None, lambda key: key.decode()).strip(), "Seal")

    def test_nested_graphics_state(self):
        from rapidtriage.core.doc_text.pdf_text import _pdf_content_text

        class Font:
            def __init__(self, label):
                self.label = label

            def decode(self, value):
                return self.label

        content = b"/A 10 Tf q /B 11 Tf q /C 14 Tf (x) Tj Q (x) Tj Q (x) Tj"
        self.assertEqual(_pdf_content_text([content], {k.encode(): Font(k) for k in "ABC"}, None), "CBA")

    def test_differences_names_do_not_depend_on_code_position(self):
        from rapidtriage.core.pdf_cid import glyph_name_text

        for name, text in (("eacute", "é"), ("Adieresis", "Ä"), ("bullet", "•"), ("thorn", "þ")):
            self.assertEqual(glyph_name_text(name), text)

    def test_missing_stream_is_identified(self):
        from tests.test_pdf_cid_fonts import extract
        from tests.test_pdf_text_decoding import pdf, stream

        result = extract(pdf({3: b"<< /Type /Page /Contents [4 0 R 8 0 R] >>", 4: stream(b"BT (READ) Tj ET")}))
        self.assertEqual(result.text, "READ")
        self.assertIn("객체 8", result.reason)

    def test_missing_child_does_not_reorder_surviving_pages(self):
        from tests.test_pdf_cid_fonts import extract
        from tests.test_pdf_text_decoding import pdf, stream

        result = extract(pdf({
            1: b"<< /Type /Catalog /Pages 2 0 R >>", 2: b"<< /Type /Pages /Kids [4 0 R 9 0 R 3 0 R] >>",
            3: b"<< /Type /Page /Contents 5 0 R >>", 4: b"<< /Type /Page /Contents 6 0 R >>",
            5: stream(b"BT (END) Tj ET"), 6: stream(b"BT (START) Tj ET"),
        }))
        self.assertEqual(result.text.splitlines(), ["START", "END"])
        self.assertIn("참조 9", " ".join(result.warnings))

    def test_long_drawing_keeps_state_and_operands_without_full_tokenizing(self):
        from unittest.mock import patch

        from rapidtriage.core.doc_text import pdf_text

        class Font:
            def __init__(self, name):
                self.name = name

            def decode(self, data):
                return self.name + data.decode()

        fonts = {b"F1": Font("1"), b"F2": Font("2")}
        drawing = b"q\n" + b"10 20 m 30 40 l S\n" * 5000 + b"/Seal "
        contents = [b"BT /F1 12 Tf (A) Tj ET ", drawing, b"Do BT /F2 9 Tf (B) Tj ET Q BT (C) Tj ET"]
        seen = list(pdf_text._pdf_content_tokens([drawing]))
        self.assertEqual(seen, [b"q", b"n", b"/Seal"])
        text = pdf_text._pdf_content_text(contents, fonts, fonts[b"F1"], lambda name: name.decode())
        with patch.object(pdf_text, "_PDF_TEXT_OR_STRING_MARKS", (b"",)):
            whole = pdf_text._pdf_content_text(contents, fonts, fonts[b"F1"], lambda name: name.decode())
        self.assertEqual(text, whole)
        self.assertEqual("".join(text.split()), "1ASeal2B1C")
