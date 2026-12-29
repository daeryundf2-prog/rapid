import unittest


class EvidenceTests(unittest.TestCase):

    def test_repeated_negation_stays_between_values(self):
        import tempfile
        from pathlib import Path

        from rapidtriage.core.docs import extract_document_text
        from tests.test_rapidtriage_docs import write_xlsx_workbook

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sample.xlsx"
            rows = "".join("<row>" + "".join(f'<c t="s"><v>{v}</v></c>' for v in row) + "</row>" for row in [[0, 1], [2, 1, 3]])
            write_xlsx_workbook(path, ["신청", "미승인", "결재", "지급"], [("자료", "worksheets/sheet1.xml", rows)])
            self.assertEqual(extract_document_text(path, "xlsx").text, "신청 미승인 결재 미승인 지급")
