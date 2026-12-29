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
