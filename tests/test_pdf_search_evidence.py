import unittest


class EvidenceTests(unittest.TestCase):

    def test_name_escapes_are_decoded_once(self):
        from rapidtriage.core.doc_text.pdf_syntax import _pdf_name

        self.assertEqual(_pdf_name(b"Se#61l"), b"Seal")
        self.assertEqual(_pdf_name(b"#2361"), b"#61")
