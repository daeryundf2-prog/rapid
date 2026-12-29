"""The words of a document are found wherever the document keeps them and whatever its name is."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.api.app.runops.source_preview import build_source_preview
from rapidtriage.core.docs import extract_document_text, run_docs_search
from rapidtriage.core.docs.content_kind import content_kind
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    run_query,
)
from rapidtriage.core.search_index.row_values import phone_forms
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from tests.registry_depth_fixtures import REG_SZ, HiveWriter, Key, sz
from tests.test_parser_quality_apps_docsmem import build_cfb

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
TYPES = "<Types/>"


def paragraph(text: str) -> str:
    return f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"


def office(path: Path, parts: dict[str, str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("[Content_Types].xml", TYPES)
        for name, text in parts.items():
            archive.writestr(name, text)
    return path


def docx(path: Path, body: str, **side: str) -> Path:
    parts = {"word/document.xml": f"<w:document {W}><w:body>{paragraph(body)}</w:body></w:document>"}
    return office(path, parts | {f"word/{name}.xml": f"<w:x {W}>{text}</w:x>" for name, text in side.items()})


class _Folder(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "증거"
        self.root.mkdir()


class TextTests(_Folder):
    def test_a_renamed_document_is_read_by_its_content(self) -> None:
        for name in ("사진.jpg", "메모.txt", "이름없음", "소리.amr"):
            path = docx(self.root / name, "비밀 계획 느티나무")
            self.assertEqual(content_kind(path, path.suffix.lstrip(".")), "docx", name)
        (self.root / "표.xls").write_bytes("<html><table><tr><td>느티나무 정산</td></tr></table></html>".encode())
        found = run_docs_search(self.root, ["느티나무"])
        self.assertEqual(len(found["results"]), 5)

    def test_other_files_keep_their_kind(self) -> None:
        with zipfile.ZipFile(self.root / "a.jar", "w") as archive:
            archive.writestr("META-INF/MANIFEST.MF", "x")
        (self.root / "b.txt").write_text("평범한 글", encoding="utf-8")
        (self.root / "c.jpg").write_bytes(b"\xff\xd8\xff\xe0" + bytes(64))
        self.assertEqual([Path(row["path"]).name for row in run_docs_search(self.root, [])["candidates"]], ["b.txt"])

    def test_headers_notes_and_comments_are_read(self) -> None:
        path = docx(self.root / "a.docx", "본문", header1=paragraph("머리말낱말"), footer1=paragraph("꼬리말낱말"),
                    footnotes=paragraph("각주낱말"), comments=f"<w:comment>{paragraph('메모낱말')}</w:comment>")
        text = extract_document_text(path, "docx").text
        for word in ("본문", "[머리글]", "머리말낱말", "꼬리말낱말", "각주낱말", "메모낱말"):
            self.assertIn(word, text)
        note = '<p:notes xmlns:p="p" xmlns:a="a"><a:p><a:r><a:t>노트낱말</a:t></a:r></a:p></p:notes>'
        slides = office(self.root / "a.pptx", {"ppt/slides/slide1.xml": note.replace("노트", "본문"), "ppt/notesSlides/notesSlide1.xml": note})
        self.assertIn("노트낱말", extract_document_text(slides, "pptx").text)

    def test_a_damaged_side_part_costs_only_itself(self) -> None:
        path = docx(self.root / "a.docx", "본문낱말", header1="</broken>", footnotes=paragraph("각주낱말"))
        text = extract_document_text(path, "docx").text
        self.assertIn("본문낱말", text)
        self.assertIn("각주낱말", text)

    def test_days_and_amounts_of_a_workbook_are_found_as_they_are_shown(self) -> None:
        cells = '<c r="A1" s="1"><v>46091</v></c><c r="B1" s="2"><v>50000000</v></c><c r="C1" s="3"><v>46092.5</v></c><c r="D1"><v>46091</v></c>'
        styles = (f'<styleSheet {S}><numFmts><numFmt numFmtId="176" formatCode="yyyy&quot;년&quot; m&quot;월&quot;"/></numFmts>'
                  '<cellXfs><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="3"/><xf numFmtId="176"/></cellXfs></styleSheet>')
        path = office(self.root / "a.xlsx", {"xl/worksheets/sheet1.xml": f"<worksheet {S}><sheetData><row>{cells}</row></sheetData></worksheet>", "xl/styles.xml": styles})
        text = extract_document_text(path, "xlsx").text
        for shown in ("2026-03-10 [46091]", "50,000,000 [50000000]", "2026-03-11 12:00:00 [46092.5]"):
            self.assertIn(shown, text)
        self.assertTrue(text.rstrip().endswith("46091"))

    def test_korean_text_with_a_few_foreign_bytes_stays_korean(self) -> None:
        path = self.root / "a.txt"
        path.write_bytes("첫째 줄 부처꽃\r\n".encode("cp949") + b"\xff\x81\xff\r\n" + "셋째 줄 상사화".encode("cp949"))
        text = extract_document_text(path, "txt").text
        self.assertIn("부처꽃", text)
        self.assertIn("상사화", text)
        path.write_bytes("유니코드 부처꽃 ".encode() * 20 + b"\xff")
        self.assertIn("부처꽃", extract_document_text(path, "txt").text)


    def test_an_archive_that_is_not_opened_is_told_by_name(self) -> None:
        (self.root / "명단.7z").write_bytes(b"7z\xbc\xaf\x27\x1c" + bytes(64))
        (self.root / "자료.egg").write_bytes(b"EGGA" + bytes(64))
        summary = run_triage_mode(self.root, mode="fraud", output_dir=self.root.parent / "out")
        told = [warning for step in summary["steps"] for warning in step.get("warning_messages") or [] if "읽지 않음" in str(warning)]
        self.assertEqual(len(told), 1)
        self.assertIn("2개", str(told[0]))
        self.assertIn("명단.7z", str(told[0]))


class PreviewTests(_Folder):
    def test_a_renamed_document_opens_as_what_it_is(self) -> None:
        path = docx(self.root / "사진.jpg", "비밀 계획 느티나무")
        preview = build_source_preview("r", path)
        self.assertEqual((preview["preview_type"], preview["extension"]), ("text", ".jpg"))
        self.assertIn("느티나무", str(preview["text"]))
        self.assertIn(".docx", preview["viewer_limitations"][0])

    def test_why_a_document_shows_no_text_is_told(self) -> None:
        locked = self.root / "a.xlsx"
        locked.write_bytes(build_cfb({"EncryptionInfo": struct.pack("<HHI", 4, 4, 0x40) + b"<encryption/>", "EncryptedPackage": bytes(200)}))
        self.assertIn("암호", str(build_source_preview("r", locked)["content_note"]))
        cut = docx(self.root / "b.docx", "본문")
        cut.write_bytes(cut.read_bytes()[:-40])
        self.assertIn("손상", str(build_source_preview("r", cut)["content_note"]))
        self.assertNotIn("content_note", build_source_preview("r", docx(self.root / "c.docx", "본문")))


class SearchTests(_Folder):
    def search(self, *queries: str) -> list[int]:
        output = self.root.parent / "out"
        if not output.exists():
            run_triage_mode(self.root, mode="fraud", output_dir=output)
            build_search_index(output, json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8")))
        database = output / INDEX_FILE_NAME
        pages = [run_query(database, index_meta(database), QueryRequest(query), budget=Budget(15)) for query in queries]
        return [len({row["path"] for row in page["rows"]}) for page in pages]

    def test_the_end_of_a_long_document_is_found(self) -> None:
        (self.root / "대화.txt").write_text("\n".join(f"{n}번째 줄입니다" for n in range(20_000)) + "\n마지막 느티나무", encoding="utf-8")
        self.assertEqual(self.search("느티나무"), [1])

    def test_one_telephone_number_is_found_in_every_way_of_writing_it(self) -> None:
        for name, number in (("가", "010-2345-6789"), ("나", "+82 10-2345-6789"), ("다", "01023456789"), ("라", "+821023456789"), ("마", "010 2345 6789")):
            (self.root / f"{name}.txt").write_text(f"연락처 {number} 입니다", encoding="utf-8")
        (self.root / "바.txt").write_text("연락처 010-2345-0000 입니다", encoding="utf-8")
        self.assertEqual(self.search("01023456789", "010-2345-6789", "+821023456789", "2345-6789"), [5, 5, 5, 5])

    def test_the_text_of_a_registry_value_is_found(self) -> None:
        root = Key("ROOT")
        root.path("Vendor\\Thing").value("svcVersion", REG_SZ, sz("11.0.9600.17691"))
        root.path("Vendor\\Thing").value("ProxyPassword", REG_SZ, sz("가려야하는값"))
        config = self.root / "Windows" / "System32" / "config"
        config.mkdir(parents=True)
        (config / "SOFTWARE").write_bytes(HiveWriter().build(root))
        self.assertEqual(self.search("11.0.9600.17691", '"ProxyPassword=가려야하는값"'), [1, 0])

    def test_the_forms_of_a_number(self) -> None:
        self.assertIn("2-345-6789", phone_forms("02-345-6789"))
        for other in ("20260310", "50000000", "홍길동", "2026-03-10", "192.168.0.1"):
            self.assertEqual(phone_forms(other), [other])


if __name__ == "__main__":
    unittest.main()
