import unittest


class EvidenceTests(unittest.TestCase):
    def test_name_escapes_are_decoded_once(self):
        from rapidtriage.core.doc_text.pdf_syntax import _pdf_name

        self.assertEqual(_pdf_name(b"Se#61l"), b"Seal")
        self.assertEqual(_pdf_name(b"#2361"), b"#61")

    def test_differences_names_do_not_depend_on_code_position(self):
        from rapidtriage.core.pdf_cid import glyph_name_text

        for name, text in (("eacute", "é"), ("Adieresis", "Ä"), ("bullet", "•"), ("thorn", "þ")):
            self.assertEqual(glyph_name_text(name), text)
