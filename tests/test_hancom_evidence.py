import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.doc_text import extract_hwpx_text
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.document_look import document_look, document_pane
from tests.test_office_binary_text_decoding import SECTION


def section(text):
    return SECTION % f"<hp:p><hp:run><hp:t>{text}</hp:t></hp:run></hp:p>"


class EvidenceTests(unittest.TestCase):
    def test_a_broken_utf16_pair_does_not_consume_the_next_character_or_control(self):
        from rapidtriage.core.doc_text.hwp import hwp_para_text

        payload = "승인\ud800취소\udc00\ud800\r끝\ud800😀".encode("utf-16le", "surrogatepass")
        self.assertEqual(hwp_para_text(payload), "승인�취소��\n끝�😀")

    def test_truncated_records_keep_available_payload(self):
        from rapidtriage.core.doc_text.hwp import _hwp_section_text
        from tests.test_parser_quality_core import hwp_record

        record = hwp_record(67, "검토 완료".encode("utf-16le"))
        for tail in (record[:-2], record[:3], bytes.fromhex("4300f0ff00")):
            warnings = []
            self.assertTrue(_hwp_section_text(record + tail, False, warnings).startswith("검토 완료"))
            self.assertIn("잘림", warnings[0])

    def test_unreadable_hwpx_sections_do_not_hide_the_rest_of_the_folder(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "안내.hwpx"
            (root / "정상.txt").write_text("이웃", encoding="utf-8")
            bad_xml = '<?xml version="1.0" encoding="windows-949"?><sec/>'
            with zipfile.ZipFile(root / "손상.docx", "w") as archive:
                archive.writestr("word/document.xml", bad_xml)
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Contents/section0.xml", section("통보"))
                archive.writestr("Contents/section1.xml", bad_xml)
                archive.writestr("Contents/section2.xml", "<broken>")
                archive.writestr("Contents/section3.xml", section("완료"))
            search = run_docs_search(root, ["통보", "완료", "이웃"])
            rows = {row["kind"]: row for row in search["candidates"]}
            self.assertEqual(rows["docx"]["text_status"], "error")
            self.assertEqual(rows["txt"]["matched_keywords"], ["이웃"])
            self.assertEqual(rows["hwpx"]["matched_keywords"], ["통보", "완료"])
            self.assertIn("2개(전체 4개)", rows["hwpx"]["text_reason"])
            look = document_look(path, rows=1, columns=1)
            pane = document_pane(path, sheet=None, rows=1, columns=1)
            self.assertEqual(look["lines"], ["통보", "완료"])
            self.assertEqual([block["runs"][0][0] for block in pane["blocks"]], ["통보", "완료"])
            self.assertIn("2개(전체 4개)", pane["note"])

    def test_oversized_hwpx_section_is_reported_with_the_readable_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "거래.hwpx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Contents/section0.xml", section("가" * 200))
                archive.writestr("Contents/section1.xml", section("이체"))
            found = extract_hwpx_text(path, max_member_bytes=512)
            self.assertEqual(found.text, "이체")
            self.assertIn("1개(전체 2개)", found.reason)

    def test_unreadable_hwpx_xml_is_not_an_empty_document(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "손상.hwpx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("Contents/section0.xml", "<broken>")
            found = extract_hwpx_text(path)
            self.assertEqual((found.status, found.text), ("error", ""))
            self.assertIn("1개(전체 1개)", found.reason)

    def test_hwpx_search_and_preview_follow_the_spine_and_keep_unlisted_sections(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "근무.hwpx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr(
                    "Contents/content.hpf",
                    '<opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:manifest>'
                    '<opf:item id="last" href="Contents/section0.xml"/><opf:item id="first" href="section1.xml"/>'
                    '</opf:manifest><opf:spine><opf:itemref idref="first"/><opf:itemref idref="last"/></opf:spine></opf:package>',
                )
                for number, text in enumerate(["퇴근", "출근", "정산"]):
                    archive.writestr(f"Contents/section{number}.xml", section(text))
            self.assertEqual(extract_hwpx_text(path).text, "출근\n퇴근\n정산")
            pane = document_pane(path, sheet=None, rows=1, columns=1)
            self.assertEqual([block["runs"][0][0] for block in pane["blocks"]], ["출근", "퇴근", "정산"])
            search = run_docs_search(path.parent, ["출근 퇴근", "퇴근 출근"])
            self.assertEqual(search["results"][0]["matched_keywords"], ["출근 퇴근"])

    def test_each_hwpx_section_with_the_same_name_is_read_once(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "변경.hwpx"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("Contents/section10.xml", section("끝"))
                archive.writestr("Contents/section2.xml", section("보류"))
                with self.assertWarns(UserWarning):
                    archive.writestr("Contents/section2.xml", section("승인"))
            found = extract_hwpx_text(path)
            self.assertEqual(found.text, "보류\n승인\n끝")
            self.assertIn("중복", found.reason)
            self.assertTrue(found.warnings)
            pane = document_pane(path, sheet=None, rows=1, columns=1)
            self.assertEqual([block["runs"][0][0] for block in pane["blocks"]], ["보류", "승인", "끝"])
            self.assertIn("중복", pane["note"])

    def test_hwpx_encryption_is_local_to_the_named_entry(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "통지.hwpx"
            for locked, expected in (("BinData/image1.png", ["통보", "접수"]), ("Contents/section1.xml", ["통보"])):
                with self.subTest(locked=locked):
                    with zipfile.ZipFile(path, "w") as archive:
                        archive.writestr(
                            "META-INF/manifest.xml",
                            '<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
                            f'<m:file-entry m:full-path="{locked}"><m:encryption-data/></m:file-entry></m:manifest>',
                        )
                        archive.writestr("BinData/image1.png", bytes(8))
                        archive.writestr("Contents/section0.xml", section("통보"))
                        archive.writestr("Contents/section1.xml", section("접수"))
                    found = extract_hwpx_text(path)
                    self.assertEqual((found.status, found.text.splitlines()), ("ok", expected))
                    self.assertIn("암호화", found.reason)
                    pane = document_pane(path, sheet=None, rows=1, columns=1)
                    self.assertEqual([block["runs"][0][0] for block in pane["blocks"]], expected)
