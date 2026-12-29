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

    def test_move_from_is_a_separate_revision(self):
        from xml.etree.ElementTree import fromstring

        from rapidtriage.core.docs.office_text import _docx_text

        text = _docx_text(fromstring("<d><p><t>전</t><moveFrom><t>옛</t></moveFrom><t>후</t></p></d>"))
        self.assertEqual(text.search.split(), ["전후", "옛"])
        self.assertIn("[이동 전: 옛]", text.preview)

    def test_linked_headers_and_slides(self):
        import tempfile
        import zipfile
        from pathlib import Path

        from rapidtriage.core.docs import extract_document_text

        for kind, source, tag, ref, target in [
            ("docx", "word/document.xml", "sectPr", "headerReference", "header.xml"),
            ("docx", "word/document.xml", "sectPr", "footerReference", "footer.xml"),
            ("pptx", "ppt/presentation.xml", "sldIdLst", "sldId", "slides/intro.xml"),
        ]:
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / ("sample." + kind)
                folder, file = source.split("/")
                with zipfile.ZipFile(path, "w") as archive:
                    archive.writestr(source, f'<d xmlns:r="urn:r"><{tag}><{ref} r:id="a"/><{ref} r:id="a"/></{tag}></d>')
                    archive.writestr(f"{folder}/_rels/{file}.rels", f'<Relationships><Relationship Id="a" Target="{target}"/></Relationships>')
                    archive.writestr(f"{folder}/{target}", "<d><p><t>접수번호</t></p></d>")
                self.assertEqual(extract_document_text(path, kind).text, "접수번호")
