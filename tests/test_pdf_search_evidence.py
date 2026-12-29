import unittest


class EvidenceTests(unittest.TestCase):

    def test_name_escapes_are_decoded_once(self):
        from rapidtriage.core.doc_text.pdf_syntax import _pdf_name

        self.assertEqual(_pdf_name(b"Se#61l"), b"Seal")
        self.assertEqual(_pdf_name(b"#2361"), b"#61")

    def test_operand_crosses_stream_boundary(self):
        from rapidtriage.core.doc_text.pdf_text import _pdf_content_text

        self.assertEqual(_pdf_content_text([b"/Se#61l ", b"Do"], {}, None, lambda key: key.decode()).strip(), "Seal")
