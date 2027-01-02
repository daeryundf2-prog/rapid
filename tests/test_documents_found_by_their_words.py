"""The words of a document are found wherever the document keeps them and whatever its name is."""

from __future__ import annotations

import json
import re
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.runops.source_preview import build_source_preview
from rapidtriage.artifacts.windows.registry.hive import NativeRegistryHive
from rapidtriage.artifacts.windows.registry.hive_rows import registry_value_words
from rapidtriage.core.docs import extract_document_text, run_docs_search
from rapidtriage.core.docs.cell_formats import CellFormats, _format_of
from rapidtriage.core.docs.content_kind import content_kind
from rapidtriage.core.docs.formats import TextExtractionTooLarge
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import (
    Budget,
    QueryRequest,
    run_query,
)
from rapidtriage.core.search_index.row_values import telephone_forms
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
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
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
        self.assertIn("[머리글]", str(build_source_preview("r", path)["text"]))
        self.assertNotIn("머리글", text)
        for word in ("본문", "머리말낱말", "꼬리말낱말", "각주낱말", "메모낱말"):
            self.assertIn(word, text)
        note = '<p:notes xmlns:p="p" xmlns:a="a"><a:p><a:r><a:t>노트낱말</a:t></a:r></a:p></p:notes>'
        slides = office(self.root / "a.pptx", {"ppt/slides/slide1.xml": note.replace("노트", "본문"), "ppt/notesSlides/notesSlide1.xml": note})
        self.assertIn("노트낱말", extract_document_text(slides, "pptx").text)

    def test_a_revision_in_the_header_cannot_add_a_digit_to_the_amount(self) -> None:
        line = "<w:p><w:r><w:t>금액 </w:t></w:r><w:del><w:r><w:delText>9</w:delText></w:r></w:del><w:r><w:t>1000</w:t></w:r></w:p>"
        path = docx(self.root / "금액.docx", "정산", header1=line)
        self.assertEqual(extract_document_text(path, "docx").text, "정산\n\n금액 1000\n\n9")
        self.assertIn("금액 [추적 삭제: 9]1000", str(build_source_preview("r", path)["text"]))

    def test_duplicate_headers_are_read_individually_even_when_one_is_broken(self) -> None:
        path = docx(self.root / "a.docx", "본문", header1=paragraph("첫머리말"))
        with zipfile.ZipFile(path, "a") as archive, self.assertWarnsRegex(UserWarning, "Duplicate name"):
            archive.writestr("word/header1.xml", "</broken>")
            archive.writestr("word/header1.xml", f"<w:x {W}>{paragraph('끝머리말')}</w:x>")
        result = extract_document_text(path, "docx")
        self.assertIn("첫머리말", result.text)
        self.assertIn("끝머리말", result.text)
        self.assertIn("읽지 못한 문서 부분 1개", str(result.reason))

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
        self.assertIn("46091 50000000 46092.5 46091", text)
        self.assertIn("2026-03-10 50,000,000 2026-03-11 12:00:00 46091", text)
        preview = str(build_source_preview("r", path)["text"])
        self.assertIn("B1: 50,000,000 [50000000]", preview)

    def test_the_1900_calendar_does_not_assign_two_serial_days_to_february_28(self) -> None:
        formats = {"0": _format_of("yyyy-mm-dd")}
        days = CellFormats(formats)
        self.assertEqual([days.shown(day, None) for day in ("59", "60", "60.5", "61")], ["1900-02-28", "", "", "1900-03-01"])
        self.assertEqual(CellFormats(formats, since_1904=True).shown("60", None), "1904-03-01")

    def test_a_negative_amount_does_not_use_the_percentage_section(self) -> None:
        formats = CellFormats({"0": _format_of('0%"금리;";[Red]-#,##0.00;0.0%')})
        self.assertEqual([formats.shown(value, None) for value in ("0.25", "-2500", "0")], ["25%", "-2,500.00", "0.0%"])

    def test_explicit_format_conditions_take_precedence_over_sign(self) -> None:
        formats = CellFormats({"0": _format_of("[Blue][>=1000]#,##0;[<0]-#,##0.00;0%")})
        self.assertEqual([formats.shown(value, None) for value in ("1000", "-2500", "0.25")], ["1,000", "-2,500.00", "25%"])
        path = office(self.root / "조건.xlsx", {
            "xl/styles.xml": '<styleSheet><numFmts><numFmt numFmtId="166" formatCode="[&gt;=1000]#,##0;0%"/>'
                             '</numFmts><cellXfs><xf numFmtId="166"/></cellXfs></styleSheet>',
            "xl/worksheets/sheet1.xml": '<worksheet><sheetData><row><c><v>1234</v></c><c><v>0.25</v></c></row></sheetData></worksheet>',
        })
        self.assertIn("1,234 25%", extract_document_text(path, "xlsx").text)
        self.assertIn("1,234 [1234]", str(build_source_preview("r", path)["text"]))

    def test_a_number_is_shown_as_its_format_says(self) -> None:
        for code, value, shown in (
            ("[h]:mm", "8.75", "210:00:00"), ("h:mm", "1.5", "12:00:00"), ("mm:ss", "0.5", "12:00:00"), ("[Magenta]#,##0", "45000", "45,000"),
            ("#,##0", "1234567.89", "1,234,568"), ("#,##0,", "50000000", "50,000"), ("0%", "0.25", "25%"), ("0.0#%", "0.12345", "12.35%"),
            ('#,##0"원"', "-1500.5", "-1,501"), ("yyyy-mm-dd", "46091", "2026-03-10"), ("General", "46091", ""), ("0.00", "3", ""),
            ('[$-F800]dddd, mmmm dd', "46091", "2026-03-10"), ("#,##0", "nan", ""), ("#,##0", "1e300", ""),
        ):
            known = _format_of(code)
            self.assertEqual(CellFormats({"0": known} if known else {}).shown(value, None), shown, code)
        self.assertEqual(CellFormats({"0": _format_of("yyyy-mm-dd")}, since_1904=True).shown("0", None), "1904-01-01")

    def test_a_hostile_file_does_not_unpack_without_end(self) -> None:
        big = paragraph("가" * 3_000_000)
        path = docx(self.root / "a.docx", "본문낱말", **{f"header{number}": big for number in range(1, 9)})
        text = extract_document_text(path, "docx").text
        self.assertIn("본문낱말", text)
        self.assertLess(len(text), 2_100_000)
        deep = "<w:p>" * 20_000 + "<w:r><w:t>깊은낱말</w:t></w:r>" + "</w:p>" * 20_000
        path = docx(self.root / "b.docx", "본문낱말", footnotes=deep)
        self.assertIn("깊은낱말", extract_document_text(path, "docx").text)

    def test_a_recovery_password_in_parts_is_masked(self) -> None:
        groups = ["123453", "234564", "345675", "456786", "567897", "123464", "234575", "345686"]
        lines = "".join(paragraph(f"{group}-") for group in groups[:7]) + paragraph(groups[7])
        for number, path in enumerate((
            docx(self.root / "a.docx", "본문", header1=lines),
            docx(self.root / "b.docx", "-".join(groups[:4]) + "-", header1=paragraph("-".join(groups[4:]))),
            docx(self.root / "c.docx", "260310", header1=paragraph(" - ".join(groups))),
        )):
            for text in (extract_document_text(path, "docx").text, str(build_source_preview("r", path)["text"])):
                self.assertIn("XXXX86", text, number)
                self.assertFalse([group for group in groups if group in text], number)
        numbers = "\n".join(str(number) for number in range(260301, 260331))
        self.assertIn("260310", extract_document_text(docx(self.root / "d.docx", numbers), "docx").text)

    def test_installer_archives_are_counted_apart(self) -> None:
        for name in ("Windows/SoftwareDistribution/a.cab", "Program Files (x86)/Google/Chrome/Application/65.0.3325.181/Installer/chrome.7z", "Windows/System32/g.rar", "Program Files/Tool/h.7z", "Program Files/Google/Chrome/Application/65.0.3325.181/Installer/고객.7z", "ProgramData/Package/b.cab", "MSOCache/All Users/{9}-C/WordLR.cab", "Users/kim/AppData/Local/Temp/logs.CAB",
                     "Users/kim/Documents/자료.7z", "Users/kim/Program Files/c.rar", "Windows/Temp/d.rar", "ProgramData/e.rar", "업무/f.cab"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"x")
        archives = run_docs_search(self.root, [])["summary"]["archives"]
        self.assertEqual((archives["closed_count"], archives["closed_software_count"]), (8, 5))
        self.assertEqual({Path(name).name for name in archives["closed"]}, {"자료.7z", "c.rar", "d.rar", "e.rar", "f.cab", "g.rar", "h.7z", "고객.7z"})

    def test_a_document_under_the_name_of_another_format_is_read(self) -> None:
        for name in ("a.xlsx", "a.pptx", "a.hwpx", "a.doc", "a.zip"):
            self.assertEqual(content_kind(docx(self.root / name, "글"), name[2:]), "docx", name)
        (self.root / "b.docx").write_text("그냥 글입니다", encoding="utf-8")
        (self.root / "c.xls").write_bytes("<html><table><tr><td>표</td></tr></table></html>".encode("utf-16"))
        (self.root / "d.txt").write_text("%PDF 파일 여는 방법", encoding="utf-8")
        (self.root / "e.txt").write_text("%PDF-1.7 이라고 적힌 파일", encoding="utf-8")
        kinds = {path.name: content_kind(path, path.suffix[1:]) for path in self.root.iterdir() if path.name[0] in "bcde"}
        self.assertEqual(kinds, {"b.docx": "txt", "c.xls": "html", "d.txt": "txt", "e.txt": "txt"})

    def test_korean_text_with_a_few_foreign_bytes_stays_korean(self) -> None:
        path = self.root / "a.txt"
        path.write_bytes("첫째 줄 부처꽃\r\n".encode("cp949") + b"\xff\x81\xff\r\n" + "셋째 줄 상사화".encode("cp949"))
        text = extract_document_text(path, "txt").text
        self.assertIn("부처꽃", text)
        self.assertIn("상사화", text)
        path.write_bytes("유니코드 상사화\n".encode() * 20 + "이어진 상사화\n".encode("cp949") * 20)
        self.assertEqual(extract_document_text(path, "txt").text.count("상사화"), 40)
        path.write_bytes("유니코드 부처꽃 ".encode() + bytes(range(128, 256)))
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
        with patch("rapidtriage.api.app.runops.source_preview.extract_redacted_text", side_effect=TextExtractionTooLarge("too large")):
            self.assertIn("파일이 커서", str(build_source_preview("r", docx(self.root / "d.docx", "본문"))["content_note"]))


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

    def test_another_number_is_not_taken_for_the_one_that_is_looked_for(self) -> None:
        for name, text in (("가", "032-345-6789"), ("나", "01023456789"), ("다", "20250310"), ("라", "02) 345-6789"), ("마", "+82 2 345 6789")):
            (self.root / f"{name}.txt").write_text(f"번호 {text} 끝", encoding="utf-8")
        self.assertEqual(self.search("02-345-6789", "2025-0310", "032-345-6789"), [2, 0, 1])

    def test_the_ways_of_writing_a_number(self) -> None:
        def found(typed: str, text: str) -> bool:
            forms = telephone_forms(typed)
            assert forms is not None
            return any(ending in text for ending in forms[0]) and re.search(forms[1], text) is not None

        for text in ("(010) 2345-6789", "010-23456789", "1023456789", "82-10-2345-6789", "+82 (0)10-2345-6789입니다", "010.2345.6789"):
            self.assertTrue(found("01023456789", text), text)
        self.assertTrue(found("(010) 2345-6789", "01023456789"))
        self.assertTrue(found("2345-6789", "01023456789"))
        self.assertTrue(found("15881234", "1588-1234"))
        for text in ("3010-2345-6789", "010-2345-67891", "11023456789"):
            self.assertFalse(found("01023456789", text), text)
        for other in ("20260310", "50000000", "홍길동", "2026-03-10", "192.168.0.1"):
            self.assertIsNone(telephone_forms(other), other)

    def test_a_password_in_the_registry_stays_out_of_the_words(self) -> None:
        root = Key("ROOT")
        secrets = {"비밀번호": "가려야함", "PIN": "가려야함", "AccessKey": "가려야함", "WPAPSK": "가려야함", "Conn": "Server=a;Password=가려야함",
                   "Cmd": "net use z: \\\\a\\b 가려야함 /user:admin", "Url": "ftp://bob:가려야함@host"}
        for name, text in {**secrets, "Author": "저자", "Tabbed": "한\t글"}.items():
            root.path("Vendor").value(name, REG_SZ, sz(text))
        root.path("Vendor\\Passwords").value("a", REG_SZ, sz("가려야함"))
        root.path("Vendor").value("Many", 7, "첫째\0둘째\0\0".encode("utf-16-le"))
        hive = NativeRegistryHive.from_bytes(HiveWriter().build(root))
        words = [word for components, key in hive.iter_keys() for word in registry_value_words(hive, components, hive.values(key))]
        self.assertEqual(sorted(words), ["Author=저자", "Many=첫째 둘째", "Tabbed=한 글"])


if __name__ == "__main__":
    unittest.main()
