"""Document text and source reader defects of blind hunt 5 (rapid-hunt5-c-1225)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.doc_text import hwp_para_text
from rapidtriage.core.docs import extract_document_text, extract_text
from rapidtriage.core.docs.redaction import MASKED_HIT_SNIPPET
from rapidtriage.core.source_reader import run_source_read
from rapidtriage.core.source_reader.search import run_source_search
from tests.test_office_binary_text_decoding import utf16, word_file
from tests.test_parser_quality_core import build_ole, build_xls
from tests.test_rapidtriage_docs import write_minimal_docx, write_minimal_odt
from tests.test_source_text_redaction import KEY, PEM, SECRETS, WINSCP_PASSWORD

HAS_FASTAPI = True
try:
    import fastapi  # noqa: F401
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

NOTES = f"복구 키 {KEY}\n{PEM}\n"


def shown_secrets(payload: object) -> list[str]:
    text = json.dumps(payload, ensure_ascii=False)
    return [secret for secret in SECRETS if secret in text]


class Hunt5Case(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)


class SourceSearchMaskingTests(Hunt5Case):
    def zip_with_notes(self) -> Path:
        archive = self.root / "export.zip"
        with zipfile.ZipFile(archive, "w") as handle:
            handle.writestr("inner/notes.log", NOTES)
        return archive

    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
    def test_console_search_in_a_zip_member_masks_its_snippets(self) -> None:
        from rapidtriage.api.app.runops.source_search import (
            build_archived_source_search,
        )

        payload = build_archived_source_search(self.zip_with_notes(), "inner/notes.log", ["복구"])
        self.assertEqual(payload["summary"]["match_count"], 1)
        self.assertEqual(shown_secrets(payload), [])
        self.assertIn("XXXX53", payload["matches"][0]["snippet"])

    def test_cli_source_read_and_search_mask_plain_text_and_zip_members(self) -> None:
        (self.root / "notes.txt").write_text(NOTES, encoding="utf-8")
        (self.root / "deploy.ps1").write_text(f"$key = '{KEY}'\n{PEM}\n", encoding="utf-8")
        self.zip_with_notes()
        summary = {"source": {"analysis_root": str(self.root)}}
        for path in ("deploy.ps1", "export.zip::inner/notes.log"):
            with self.subTest(read=path):
                preview = run_source_read(summary, path)["preview"]
                self.assertEqual(preview["preview_type"], "text")
                self.assertEqual(shown_secrets(preview), [])
        for path in ("notes.txt", "export.zip::inner/notes.log"):
            with self.subTest(search=path):
                found = run_source_search(summary, path, ["복구"])
                self.assertEqual(found["summary"]["match_count"], 1)
                self.assertEqual(shown_secrets(found["matches"]), [])
                self.assertIn("XXXX53", found["matches"][0]["snippet"])
        inside = run_source_search(summary, "notes.txt", ["222222"])["matches"]
        self.assertEqual([match["snippet"] for match in inside], [MASKED_HIT_SNIPPET])
        # WHY: a window that starts at a byte offset inside the key: the text before it is read so the key body is still masked.
        (self.root / "cut.txt").write_text(f"x\n{PEM} 복구\n", encoding="utf-8")
        start = len(f"x\n{PEM.splitlines()[0]}\n".encode())
        cut = run_source_search(summary, "cut.txt", ["복구"], byte_offset=start)["matches"]
        self.assertEqual((len(cut), shown_secrets(cut)), (1, []))


class HwpSurrogateTests(unittest.TestCase):
    def test_unpaired_surrogates_become_replacement_characters(self) -> None:
        self.assertEqual(hwp_para_text(utf16("증거") + b"\x3d\xd8"), "증거\ufffd")
        self.assertEqual(hwp_para_text(b"\x00\xdc" + utf16("a")), "\ufffda")
        # WHY: in the UTF-16 encoding a high surrogate before a control keeps the control, so the paragraph end is not swallowed.
        self.assertEqual(hwp_para_text(utf16("a") + b"\x3d\xd8\x0d\x00" + utf16("b")), "a\ufffd\nb")
        self.assertEqual(hwp_para_text(utf16("\U0001f600")), "\U0001f600")


class DocumentFormatTests(Hunt5Case):
    def write(self, name: str, data: bytes) -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_old_ole_hancom_cell_is_read_by_extract_text(self) -> None:
        path = self.write("a.cell", build_xls("계약", "금액", "서명"))
        self.assertEqual(extract_text(path, "cell").split(), extract_document_text(path, "cell").text.split())
        self.assertIn("계약", extract_text(path, "cell"))

    def test_rtf_picture_theme_and_unknown_starred_groups_are_not_text(self) -> None:
        rtf = (
            b"{\\rtf1\\ansi{\\fonttbl{\\f0\\froman{\\*\\panose 02020603050405020304}Times New Roman;}}"
            b"{\\*\\latentstyles\\lsdstimax376{\\lsdlockedexcept Normal;heading 1;caption;}}body "
            b"{\\*\\shppict{\\pict\\pngblip 89504e470d0a}}{\\pict\\wmetafile8 0100}{\\object{\\*\\objdata 01050000}}"
            b"{\\field{\\*\\fldinst HYPERLINK x}{\\fldrslt link}}{\\*\\themedata 504b0304}{\\*\\datastore 0105000002}"
            b"{\\*\\colorschememapping 3c3f786d}{\\*\\generator Riched20} text}"
        )
        self.assertEqual(extract_text(self.write("a.rtf", rtf), "rtf"), "body link text Times New Roman; HYPERLINK x")

    def test_ole_or_zip_file_under_the_other_containers_name(self) -> None:
        word = word_file(((b"plain word text", 15, True),))
        renamed = extract_document_text(self.write("report.docx", word), "docx")
        self.assertEqual((renamed.status, renamed.encrypted, renamed.text), ("ok", False, "plain word text"))
        locked = extract_document_text(self.write("locked.docx", build_ole({"EncryptionInfo": b"\x04\x00", "EncryptedPackage": b"\x00" * 8})), "docx")
        self.assertEqual((locked.status, locked.encrypted), ("encrypted", True))
        write_minimal_docx(self.root / "new.doc", "zip under an old name")
        self.assertEqual(extract_document_text(self.root / "new.doc", "doc").text, "zip under an old name")
        self.assertEqual(extract_text(self.root / "new.doc", "doc"), "zip under an old name")

    def test_docs_stage_and_extract_text_agree_on_a_refused_pdf(self) -> None:
        path = self.write("a.pdf", b"HTTP/1.1 200 OK\r\n\r\n%PDF-1.0\n1 0 obj (hand written) endobj")
        found = extract_document_text(path, "pdf")
        self.assertEqual((found.status, found.text), ("ok", "hand written"))
        self.assertEqual(extract_text(path, "pdf"), found.text)
        # WHY: no header in the first 1,024 bytes: no PDF to either reader.
        headerless = self.write("b.pdf", b"x" * 1024 + b"%PDF-1.0\n1 0 obj (hand written) endobj")
        self.assertEqual((extract_document_text(headerless, "pdf").status, extract_text(headerless, "pdf")), ("unsupported", ""))

    def test_text_plain_winscp_ini_attachment_is_masked(self) -> None:
        mail = (
            "From: a@example.org\nTo: b@example.org\nSubject: config\nMIME-Version: 1.0\n"
            'Content-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain\n\nsee attached\n'
            '--b\nContent-Type: text/plain; name="WinSCP.ini"\nContent-Disposition: attachment; filename="WinSCP.ini"\n\n'
            f"[Sessions\\host]\nHostName=example\nPassword={WINSCP_PASSWORD}\n--b--\n"
        )
        found = extract_document_text(self.write("mail.eml", mail.encode()), "eml")
        self.assertIn("HostName=example", found.text)
        self.assertNotIn(WINSCP_PASSWORD, found.text)

    def test_odt_text_after_an_inline_element_is_kept(self) -> None:
        write_minimal_odt(self.root / "memo.odt", "앞<text:span>계약</text:span>서를 확인<text:s/>했습니다")
        self.assertEqual(extract_text(self.root / "memo.odt", "odt"), "앞 계약 서를 확인 했습니다")


if __name__ == "__main__":
    unittest.main()
