import unittest


class EvidenceTests(unittest.TestCase):
    def test_truncated_records_keep_available_payload(self):
        from rapidtriage.core.doc_text.hwp import _hwp_section_text
        from tests.test_parser_quality_core import hwp_record

        record = hwp_record(67, "검토 완료".encode("utf-16le"))
        for tail in (record[:-2], record[:3], bytes.fromhex("4300f0ff00")):
            warnings = []
            self.assertTrue(_hwp_section_text(record + tail, False, warnings).startswith("검토 완료"))
            self.assertIn("잘림", warnings[0])
