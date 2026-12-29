import unittest


class EvidenceTests(unittest.TestCase):

    def test_unknown_manifest_codec_keeps_neighbour_and_section(self):
        import tempfile
        import zipfile
        from pathlib import Path

        from rapidtriage.core.docs import run_docs_search

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "ok.txt").write_text("이웃")
            with zipfile.ZipFile(root / "test.hwpx", "w") as archive:
                archive.writestr("Contents/section0.xml", '<s xmlns:h="urn:h"><h:p><h:t>통보</h:t></h:p></s>')
                archive.writestr("META-INF/manifest.xml", '<?xml version="1.0" encoding="windows-949"?><manifest/>')
            rows = run_docs_search(root, ["통보", "이웃"])["candidates"]
            self.assertEqual(sum(row["matched"] for row in rows), 2)
            self.assertIn("LookupError", next(row for row in rows if row["kind"] == "hwpx")["text_warnings"][0])

    def test_truncated_records_keep_available_payload(self):
        from rapidtriage.core.doc_text.hwp import _hwp_section_text
        from tests.test_parser_quality_core import hwp_record

        record = hwp_record(67, "검토 완료".encode("utf-16le"))
        for tail in (record[:-2], record[:3], bytes.fromhex("4300f0ff00")):
            warnings = []
            self.assertTrue(_hwp_section_text(record + tail, False, warnings).startswith("검토 완료"))
            self.assertIn("잘림", warnings[0])

    def test_duplicate_parts_keep_both_texts(self):
        import tempfile
        import zipfile
        from pathlib import Path

        from rapidtriage.core.doc_text.hwp import extract_hwpx_text

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "test.hwpx"
            with self.assertWarns(UserWarning), zipfile.ZipFile(path, "w") as archive:
                for text in ("첫째", "둘째"):
                    archive.writestr("Contents/section0.xml", f'<s xmlns:h="urn:h"><h:p><h:t>{text}</h:t></h:p></s>')
            result = extract_hwpx_text(path)
            self.assertEqual(result.text.splitlines(), ["첫째", "둘째"])
            self.assertIn("중복", result.warnings[0])

    def test_damaged_section_retains_partial_text_or_preview(self):
        from tests.test_office_binary_text_decoding import SECTION, hwpx

        parts = {"Contents/section1.xml": "<broken>", "Preview/PrvText.txt": "대신"}
        preview = hwpx(parts)
        self.assertEqual((preview.text, preview.method), ("대신", "hwpx-prvtext"))
        parts["Contents/section0.xml"] = SECTION % "<hp:p><hp:t>본문</hp:t></hp:p>"
        result = hwpx(parts)
        self.assertEqual(result.text, "본문")
        self.assertIn("1개(전체 2개)", result.reason)

    def test_spine_precedes_section_number(self):
        from tests.test_office_binary_text_decoding import SECTION, hwpx

        parts = {f"Contents/section{i}.xml": SECTION % f"<hp:p><hp:t>{text}</hp:t></hp:p>" for i, text in enumerate(["뒤", "앞"])}
        parts["Contents/content.hpf"] = ('<package><manifest><item id="a" href="section1.xml"/>'
                                         '<item id="b" href="Contents/section0.xml"/></manifest>'
                                         '<spine><itemref idref="a"/><itemref idref="b"/></spine></package>')
        self.assertEqual(hwpx(parts).text.splitlines(), ["앞", "뒤"])

    def test_encrypted_picture_leaves_plain_sections_readable(self):
        from tests.test_office_binary_text_decoding import SECTION, hwpx

        self.assertEqual(hwpx({
            "Contents/section0.xml": SECTION % "<hp:p><hp:t>평문</hp:t></hp:p>",
            "META-INF/manifest.xml": '<manifest><file-entry full-path="BinData/a.jpg"><encryption-data/></file-entry></manifest>',
        }).text, "평문")

    def test_encrypted_part_names_ignore_case_like_section_names(self):
        from tests.test_office_binary_text_decoding import hwpx

        self.assertTrue(hwpx({
            "Contents/section0.xml": "\x01\x02",
            "META-INF/manifest.xml": '<manifest><file-entry full-path="contents/Section0.xml"><encryption-data/></file-entry></manifest>',
        }).encrypted)
