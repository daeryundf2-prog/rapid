import unittest


class EvidenceTests(unittest.TestCase):
    def test_move_from_is_a_separate_revision(self):
        from xml.etree.ElementTree import fromstring

        from rapidtriage.core.docs.office_text import _docx_text

        text = _docx_text(fromstring("<d><p><t>전</t><moveFrom><t>옛</t></moveFrom><t>후</t></p></d>"))
        self.assertEqual(text.search.split(), ["전후", "옛"])
        self.assertIn("[이동 전: 옛]", text.preview)
