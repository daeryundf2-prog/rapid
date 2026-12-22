"""Text of binary HWP, Word, Excel and PowerPoint files and of HWPX, on hand-laid bytes, with damaged parts."""

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
import zlib
from collections.abc import Callable, Sequence
from pathlib import Path

from rapidtriage.artifacts.generic.ole import ole_document_profile
from rapidtriage.core.doc_text import DocumentText
from rapidtriage.core.doc_text.hwp import (
    extract_hwp_text,
    extract_hwpx_text,
    hwp_para_text,
    iter_hwp_records,
)
from rapidtriage.core.doc_text.msoffice import (
    extract_doc_text,
    extract_ppt_text,
    extract_xls_text,
)
from rapidtriage.core.doc_text.ole import OLE_SIGNATURE, OleError, OleFile
from tests.test_document_property_decoding import damage_member
from tests.test_parser_quality_apps_docsmem import build_cfb
from tests.test_parser_quality_core import biff, build_ole, hwp_record

PARA_TEXT = 0x010 + 51
END, FREE = 0xFFFFFFFE, 0xFFFFFFFF


def read(extractor: Callable[[Path], DocumentText], data: bytes) -> DocumentText:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "a.bin"
        path.write_bytes(data)
        return extractor(path)


def utf16(text: str) -> bytes:
    return text.encode("utf-16le")


def raw_deflate(data: bytes) -> bytes:
    packer = zlib.compressobj(wbits=-15)
    return packer.compress(data) + packer.flush()


def hwp(sections: dict[str, bytes], *, flags: int, preview: str = "") -> bytes:
    header = b"HWP Document File".ljust(32, b"\x00") + struct.pack("<II", 0x05000300, flags) + bytes(216)
    streams = {"FileHeader": header, **{f"BodyText/{name}": data for name, data in sections.items()}}
    if preview:
        streams["PrvText"] = utf16(preview)
    return build_ole(streams)


def paragraph(text: str) -> bytes:
    return hwp_record(PARA_TEXT, utf16(text + "\r"))


class HwpTests(unittest.TestCase):
    """HWP 5.0 document format (Hancom), record header and the control characters of HWPTAG_PARA_TEXT."""

    def test_record_header_fields(self) -> None:
        """Tag 10 bits, level 10 bits, size 12 bits; size 0xFFF is followed by the real size in 32 bits."""
        big = utf16("가" * 2500)
        data = struct.pack("<I", 0x43 | (5 << 10) | (4 << 20)) + utf16("ab") + struct.pack("<II", 0x43 | (0x3FF << 10) | (0xFFF << 20), len(big)) + big + struct.pack("<I", 0x42)
        self.assertEqual(list(iter_hwp_records(data)), [(0x43, 5, utf16("ab")), (0x43, 0x3FF, big), (0x42, 0, b"")])

    def test_control_characters(self) -> None:
        """A tab (9) and other inline / extended controls take 8 WCHARs, line break (10) and blanks (30, 31) one."""

        def control(code: int) -> bytes:
            return struct.pack("<H", code) + utf16("XXXXXX") + struct.pack("<H", code)

        payload = utf16("가") + control(9) + utf16("나") + control(11) + utf16("다") + b"\x0a\x00" + utf16("라") + b"\x1e\x00" + utf16("마") + b"\x1f\x00" + utf16("바\U0001f600") + b"\x0d\x00"
        self.assertEqual(hwp_para_text(payload), "가\t나다\n라 마 바\U0001f600\n")

    def test_hyphen_is_a_character(self) -> None:
        """HWP 5.0 document format 1.3, table 6: 24 is the hyphen, 25 to 29 are reserved one-WCHAR codes."""
        self.assertEqual(hwp_para_text(utf16("02") + b"\x18\x00" + utf16("555") + b"\x19\x00\x1d\x00" + utf16("0")), "02-5550")

    def test_sections_in_number_order_with_a_damaged_one(self) -> None:
        sections = {f"Section{number}": raw_deflate(paragraph(f"구역{number}")) for number in (0, 10, 2)}
        sections["Section1"] = b"\xff\xff\xff\xff"
        found = read(extract_hwp_text, hwp(sections, flags=1))
        self.assertEqual((found.status, found.text.split()), ("ok", ["구역0", "구역2", "구역10"]))
        self.assertEqual(len(found.warnings), 1)
        self.assertIn("section1", found.warnings[0])

    def test_uncompressed_section_cut_inside_the_last_paragraph(self) -> None:
        data = paragraph("첫 문단") + hwp_record(PARA_TEXT, utf16("둘째 문단은 길다"))[:-6]
        self.assertEqual(read(extract_hwp_text, hwp({"Section0": data}, flags=0)).text, "첫 문단\n둘째 문단은")

    def test_protected_documents_are_encrypted(self) -> None:
        """FileHeader property bit 1: password, bit 2: distribution document. The preview text is not the body."""
        for flags in (0b011, 0b101):
            with self.subTest(flags=flags):
                found = read(extract_hwp_text, hwp({"Section0": raw_deflate(paragraph("본문"))}, flags=flags, preview="미리보기"))
                self.assertEqual((found.status, found.encrypted, found.text), ("encrypted", True, "미리보기"))
        not_hwp = read(extract_hwp_text, build_ole({"FileHeader": b"Something else".ljust(256, b"\x00")}))
        self.assertEqual((not_hwp.status, not_hwp.text), ("unsupported", ""))


SECTION = '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">%s</hs:sec>'


def hwpx(members: dict[str, str], *, damaged: Sequence[str] = ()) -> DocumentText:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "a.hwpx"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        for name in damaged:
            damage_member(path, name)
        return extract_hwpx_text(path)


class HwpxTests(unittest.TestCase):
    def test_runs_sections_and_a_damaged_section(self) -> None:
        def body(*runs: str) -> str:
            return SECTION % ("<hp:p>" + "".join(f"<hp:run><hp:t>{run}</hp:t></hp:run>" for run in runs) + "</hp:p>")

        found = hwpx({"Contents/section10.xml": body("열"), "Contents/section2.xml": body("계", "약서"), "Contents/section3.xml": body("x")[:-9], "Preview/PrvText.txt": "미리보기"})
        self.assertEqual((found.status, found.text), ("ok", "계약서\n열"))
        self.assertEqual([warning.split(":")[0] for warning in found.warnings], ["Contents/section3.xml"])

    def test_text_goes_on_after_an_element_inside_it(self) -> None:
        """KS X 6101, ParaList schema: ``t`` has mixed content; tab, lineBreak, hyphen, nbSpace and fwSpace stand for
        characters, markpenBegin / markpenEnd, titleMark and the track change marks for none."""
        body = "<hp:p><hp:run><hp:t>abc<hp:tab/>def<hp:lineBreak/>ghi<hp:nbSpace/>j<hp:fwSpace/>k 02<hp:hyphen/>555 계<hp:markpenBegin/>약<hp:markpenEnd/>서</hp:t></hp:run><hp:run><hp:t><hp:titleMark/>끝</hp:t></hp:run></hp:p>"
        self.assertEqual(hwpx({"Contents/section0.xml": SECTION % body}).text, "abc\tdef\nghi j k 02-555 계약서끝")

    def test_table_cells_are_separate_paragraphs_and_appear_once(self) -> None:
        """KS X 6101: a table cell holds a subList with its own paragraphs, inside a run of the paragraph with the table."""
        cell = "<hp:tc><hp:subList><hp:p><hp:run><hp:t>%s</hp:t></hp:run>%s</hp:p></hp:subList></hp:tc>"
        inner = "<hp:run><hp:tbl><hp:tr>" + cell % ("안쪽", "") + "</hp:tr></hp:tbl></hp:run>"
        table = "<hp:tbl><hp:tr>" + cell % ("010-1234", "") + cell % ("5678", inner) + "</hp:tr></hp:tbl>"
        body = f"<hp:p><hp:run><hp:t>앞</hp:t>{table}<hp:t>뒤</hp:t></hp:run></hp:p><hp:p><hp:run>{table}</hp:run></hp:p>"
        self.assertEqual(hwpx({"Contents/section0.xml": SECTION % body}).text.split("\n"), ["앞뒤", "010-1234", "5678", "안쪽", "010-1234", "5678", "안쪽"])

    def test_tracked_deletions_follow_the_body_and_are_counted(self) -> None:
        """OWPML ``t`` element, TrackChangeTag (Id, TcId): deleteBegin to the deleteEnd with the same Id, also in a later
        run and around a table; insertBegin marks live text. A begin without its end deletes nothing."""
        cell = "<hp:tbl><hp:tr><hp:tc><hp:subList><hp:p><hp:run><hp:t>표</hp:t></hp:run></hp:p></hp:subList></hp:tc></hp:tr></hp:tbl>"
        mark = '<hp:%s Id="%d" TcId="1"/>'
        begin, end = "deleteBegin", "deleteEnd"
        for name, body, text, count in (
            ("inside a word", f"<hp:t>계약{mark % (begin, 1)}금액<hp:tab/>백{mark % (end, 1)}서</hp:t>", "계약서\n금액\t백", 1),
            ("two", f"<hp:t>{mark % (begin, 1)}가{mark % (end, 1)}나{mark % (begin, 2)}다{mark % (end, 2)}라</hp:t>", "나라\n가\n다", 2),
            ("over runs and a table", f"<hp:t>앞{mark % (begin, 1)}가</hp:t>{cell}<hp:t>나{mark % (end, 1)}뒤</hp:t>", "앞뒤\n가나\n표", 2),
            ("no end", f"<hp:t>앞{mark % (begin, 1)}가{mark % (end, 2)}</hp:t>{cell}", "앞가\n표", 0),
            ("end first", f"<hp:t>앞{mark % (end, 1)}가{mark % (begin, 1)}나</hp:t>", "앞가나", 0),
            ("begin without an end before a pair", f"<hp:t>a{mark % (begin, 1)}b{mark % (begin, 2)}c{mark % (end, 2)}d</hp:t>", "abd\nc", 1),
            ("inserted", f"<hp:t>앞{mark % ('insertBegin', 1)}가{mark % ('insertEnd', 1)}</hp:t>", "앞가", 0),
        ):
            with self.subTest(name=name):
                found = hwpx({"Contents/section0.xml": SECTION % f"<hp:p><hp:run>{body}</hp:run></hp:p>"})
                self.assertEqual((found.status, found.text), ("ok", text))
                self.assertEqual(found.reason.startswith(f"변경 추적으로 삭제된 텍스트 {count}곳"), bool(count))
                self.assertEqual(bool(found.reason), bool(count))

    def test_damaged_deflate_member_keeps_the_other_sections(self) -> None:
        """RFC 1951 3.2.3: a deflate block of type 11 is an error. The row says how many sections were not read."""
        body = SECTION % "<hp:p><hp:run><hp:t>%s</hp:t></hp:run></hp:p>"
        members = {"Contents/section0.xml": body % ("가나다" * 50), "Contents/section1.xml": body % "둘째", "META-INF/manifest.xml": "<a>" + "b" * 99 + "</a>"}
        found = hwpx(members, damaged=["Contents/section0.xml", "META-INF/manifest.xml"])
        self.assertEqual((found.status, found.text), ("ok", "둘째"))
        self.assertIn("1개(전체 2개)", found.reason)
        self.assertEqual([warning.split(":")[0] for warning in found.warnings], ["META-INF/manifest.xml", "Contents/section0.xml"])
        with self.assertRaises(zlib.error):
            hwpx({"Contents/section0.xml": members["Contents/section0.xml"]}, damaged=["Contents/section0.xml"])

    def test_encrypted_package_and_preview_only_package(self) -> None:
        """An encrypted OWPML package names encryption-data in META-INF/manifest.xml (as OpenDocument does)."""
        manifest = '<odf:manifest xmlns:odf="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><odf:file-entry odf:full-path="Contents/section0.xml">%s</odf:file-entry></odf:manifest>'
        locked = hwpx({"Contents/section0.xml": "\x8f\x01", "META-INF/manifest.xml": manifest % "<odf:encryption-data/>"})
        self.assertEqual((locked.status, locked.text, locked.warnings), ("encrypted", "", []))
        preview = hwpx({"Preview/PrvText.txt": "미리보기 본문", "META-INF/manifest.xml": manifest % ""})
        self.assertEqual((preview.status, preview.text, len(preview.warnings)), ("ok", "미리보기 본문", 1))


def word_file(pieces: Sequence[tuple[bytes, int, bool]], *, table: str = "1Table", flags: int = 0x0200, clx: bytes | None = None, tail: bytes = b"") -> bytes:
    """[MS-DOC] FibBase at 0, fcClx / lcbClx at 0x01A2; ``pieces`` = (stored text, characters, compressed),
    each followed by two bytes that belong to no piece."""
    word = bytearray(0x400)
    struct.pack_into("<H", word, 0, 0xA5EC)
    struct.pack_into("<H", word, 0x0A, flags)
    positions, descriptors = [0], b""
    for data, count, compressed in pieces:
        offset = len(word)
        word += data + b"\xee\xee"
        positions.append(positions[-1] + count)
        descriptors += struct.pack("<HIH", 0, offset * 2 | 0x40000000 if compressed else offset, 0)
    word += tail
    plc = struct.pack(f"<{len(positions)}I", *positions) + descriptors
    if clx is None:
        clx = b"\x01" + struct.pack("<H", 5) + b"\x02\x02\x02\x02\x02" + b"\x02" + struct.pack("<I", len(plc)) + plc
    struct.pack_into("<II", word, 0x01A2, 16, len(clx))
    return build_ole({"WordDocument": bytes(word), table: b"\xaa" * 16 + clx})


class WordTests(unittest.TestCase):
    """[MS-DOC] 2.9.38 Clx (Prc entries before the Pcdt), 2.8.35 PlcPcd, 2.9.73 FcCompressed."""

    PIECES = ((b"\x93Price\x94 ", 8, True), (utf16("계약 금액"), 5, False), (b" 5\x07six\r", 7, True))

    def test_compressed_and_unicode_pieces(self) -> None:
        for table, flags in (("1Table", 0x0200), ("0Table", 0)):
            with self.subTest(table=table):
                found = read(extract_doc_text, word_file(self.PIECES, table=table, flags=flags))
                self.assertEqual((found.text, found.method, found.warnings), ("\u201cPrice\u201d 계약 금액 5\tsix", "doc-piece-table", []))

    def test_field_code_is_not_text_and_its_result_is(self) -> None:
        """[MS-DOC] 2.8.25: 0x13 instruction 0x14 result 0x15; a field without a result has no 0x14."""
        text = 'see \x13 HYPERLINK "http://example.com" \x14the site\x15 and \x13 XE "entry" \x15end'
        found = read(extract_doc_text, word_file([(utf16(text), len(text), False)]))
        self.assertEqual(found.text, "see the site and end")

    def test_damaged_piece_table_falls_back_to_the_text_runs(self) -> None:
        run = b"\x01\x02\x03\x04" + utf16("계약서를 확인 abc") + b"\x01\x02\x03\x04" + utf16("ab") + b"\x01\x02"
        plc = struct.pack("<II", 0, 5)
        for name, clx in (("no Pcdt", b"\x07" * 9), ("cut Prc", b"\x01\x05"), ("cut size", b"\x02\x10\x00"), ("cut PlcPcd", b"\x02" + struct.pack("<I", len(plc)) + plc)):
            with self.subTest(name=name):
                found = read(extract_doc_text, word_file([], clx=clx, tail=run))
                self.assertEqual((found.text, found.method), ("계약서를 확인 abc", "doc-text-runs"))
                self.assertTrue(found.warnings)

    def test_protected_and_foreign_files(self) -> None:
        self.assertEqual(read(extract_doc_text, word_file(self.PIECES, flags=0x0300)).status, "encrypted")
        self.assertEqual(read(extract_doc_text, build_ole({"WordDocument": b"\xdc\xa5" + bytes(0x300)})).status, "unsupported")
        self.assertEqual(read(extract_doc_text, b"PK\x03\x04" + bytes(600)).status, "unsupported")


class ExcelTests(unittest.TestCase):
    """[MS-XLS] 2.5.293 XLUnicodeRichExtendedString, 2.4.265 SST with 2.4.58 Continue."""

    BOF, EOF = biff(0x0809, struct.pack("<HHHHII", 0x0600, 5, 0, 0, 0, 0)), biff(0x000A, b"")

    def workbook(self, *records: bytes) -> DocumentText:
        return read(extract_xls_text, build_ole({"Workbook": self.BOF + b"".join(records) + self.EOF}))

    def test_formatting_runs_and_phonetic_data_are_skipped(self) -> None:
        rich = struct.pack("<HBH", 4, 0x08, 2) + b"rich" + b"\x01\x00\x05\x00\x02\x00\x06\x00"
        phonetic = struct.pack("<HBI", 2, 0x05, 10) + utf16("東京") + b"\x01\x00\x06\x00" + utf16("トウキ")
        both = struct.pack("<HBHI", 2, 0x0D, 1, 3) + utf16("계약") + b"\x00\x00\x01\x00" + b"\xff\xff\xff"
        plain = struct.pack("<HB", 3, 0) + b"\xe9nd"
        found = self.workbook(biff(0x0085, struct.pack("<IHBB", 0, 0, 5, 0) + b"Sheet"), biff(0x00FC, struct.pack("<II", 9, 4) + rich + phonetic + both + plain))
        self.assertEqual(found.text, "[Sheet]\nrich\n東京\n계약\n\u00e9nd")

    def test_strings_across_continue_records(self) -> None:
        """Characters that go on in a CONTINUE record start with a new option byte (here from 8-bit to 16-bit);
        a new string, formatting runs and a string header continue without one."""
        found = self.workbook(
            biff(0x00FC, struct.pack("<II", 4, 4) + struct.pack("<HB", 5, 0) + b"abc"),
            biff(0x003C, b"\x01" + utf16("계약")),
            biff(0x003C, struct.pack("<HBH", 2, 0x08, 2) + b"xy" + b"\x00\x00\x01"),
            biff(0x003C, b"\x00\x01\x00\x02\x00" + struct.pack("<HB", 2, 1) + utf16("하")),
            biff(0x003C, b"\x00" + b"n" + b"\x03"),
            biff(0x003C, b"\x00\x00end"),
        )
        self.assertEqual(found.text, "abc계약\nxy\n하n\nend")

    def test_cut_string_table_keeps_the_strings_before_the_cut(self) -> None:
        found = self.workbook(biff(0x00FC, struct.pack("<II", 3, 3) + struct.pack("<HB", 4, 0) + b"kept" + struct.pack("<HB", 2, 0x08) + b"\x01"))
        self.assertEqual((found.status, found.text), ("ok", "kept"))
        self.assertTrue(found.warnings)

    def test_label_cells_and_password(self) -> None:
        """2.4.148 Label: row, column, format, then the string; 2.4.117 FilePass marks an encrypted workbook."""
        label = biff(0x0204, struct.pack("<HHHHB", 1, 2, 3, 2, 1) + utf16("셀값")) + biff(0x0204, struct.pack("<HHHHB", 1, 3, 3, 3, 0) + b"abc")
        self.assertEqual(self.workbook(label).text, "셀값\nabc")
        locked = self.workbook(biff(0x002F, struct.pack("<HHH", 1, 1, 1)), label)
        self.assertEqual((locked.status, locked.text), ("encrypted", ""))


    def test_result_of_a_string_formula(self) -> None:
        """2.4.127 Formula and 2.4.268 String: the cached string of a formula follows it, over 8,224 bytes in Continue
        records whose first byte is the new fHighByte. Office copies text cells as RSTRING (BIFF8: runs after the text)."""
        formula = biff(0x0006, bytes(6) + b"\x00" * 6 + b"\xff\xff" + bytes(8))
        self.assertEqual(self.workbook(formula, biff(0x0207, struct.pack("<HB", 5, 0) + b"hello"), formula, biff(0x0207, struct.pack("<HB", 2, 1) + utf16("\uacc4\uc57d"))).text, "hello\n\uacc4\uc57d")
        long = self.workbook(formula, biff(0x0207, struct.pack("<HB", 5, 0) + b"abc"), biff(0x003C, b"\x01" + utf16("\uacc4\uc57d")))
        self.assertEqual((long.status, long.text), ("ok", "abc\uacc4\uc57d"))
        rich = struct.pack("<HHHHB", 1, 2, 3, 4, 0) + b"rich" + struct.pack("<HHH", 1, 0, 5)
        self.assertEqual(self.workbook(biff(0x00D6, rich), biff(0x0207, b"\x01")).text, "rich")

    def test_biff5_workbook(self) -> None:
        """Excel 5.0/95 (OpenOffice "Excel File Format" 2.5.2, 5.17, 5.63, 5.89, 5.95, 5.102): stream "Book", BOF version 0x0500,
        byte strings without option flags in the code page of the CODEPAGE record."""

        def book(page: int | None, *records: bytes, version: int = 0x0500, stream: str = "Book") -> DocumentText:
            head = biff(0x0809, struct.pack("<HHHH", version, 5, 0, 0)) + (biff(0x0042, struct.pack("<H", page)) if page is not None else b"")
            return read(extract_xls_text, build_ole({stream: head + b"".join(records) + self.EOF}))

        def cell(kind: int, text: bytes, tail: bytes = b"") -> bytes:
            return biff(kind, struct.pack("<HHHH", 0, 0, 0, len(text)) + text + tail)

        name = "\ub9e4\ucd9c".encode("cp949")
        sheet = biff(0x0085, struct.pack("<IHB", 0, 0, len(name)) + name)
        label, rich = cell(0x0204, "\uacc4\uc57d".encode("cp949")), cell(0x00D6, "\uae08\uc561".encode("cp949"), b"\x01\x00\x05")
        result = biff(0x0207, struct.pack("<H", 4) + "\ud569\uacc4".encode("cp949"))
        found = book(949, sheet, label, rich, biff(0x0006, bytes(22)), result)
        self.assertEqual((found.status, found.method, found.text), ("ok", "xls-biff5", "[\ub9e4\ucd9c]\n\uacc4\uc57d\n\uae08\uc561\n\ud569\uacc4"))
        self.assertEqual(book(949, label, stream="Workbook").text, "\uacc4\uc57d")
        for page, raw, text in ((None, b"caf\xe9", "caf\u00e9"), (32769, b"\x80", "\u20ac"), (32768, b"\x8e", "\u00e9"), (1251, b"\xc4\xe0", "\u0414\u0430"), (999, b"a\xe9", "a\ufffd")):
            with self.subTest(page=page):
                self.assertEqual(book(page, cell(0x0204, raw)).text, text)
        self.assertEqual(book(949, biff(0x0085, b"\x00" * 6), biff(0x0204, bytes(7)), biff(0x0207, b""), label).text, "\uacc4\uc57d")
        self.assertEqual(book(949, biff(0x002F, bytes(4)), label).status, "encrypted")


class PowerPointTests(unittest.TestCase):
    def test_text_atoms_in_nested_containers(self) -> None:
        """[MS-PPT] 2.3.1 RecordHeader: recVer 0xF is a container; 2.9.43 TextCharsAtom is UTF-16LE and
        2.9.42 TextBytesAtom one byte per character (high byte 0)."""

        def record(version: int, kind: int, data: bytes, instance: int = 0) -> bytes:
            return struct.pack("<HHI", version | instance << 4, kind, len(data)) + data

        slide = record(0xF, 0x0FF0, record(0, 0x0FA8, b"caf\xe9") + record(0, 0x03F3, struct.pack("<HHI", 0, 0x0FA8, 2) + b"no"), instance=1)
        notes = record(0xF, 0x03F0, record(0, 0x0FA0, utf16("발표자 노트"), instance=2))
        data = record(0xF, 0x03E8, slide + notes)
        self.assertEqual(read(extract_ppt_text, build_ole({"PowerPoint Document": data})).text, "caf\u00e9\n발표자 노트")
        self.assertEqual(read(extract_ppt_text, build_ole({"PowerPoint Document": data[:-2]})).text, "caf\u00e9\n발표자 노")
        self.assertEqual(read(extract_ppt_text, build_ole({"PowerPoint Document": data, "EncryptedSummary": b"x"})).status, "encrypted")
        self.assertEqual(read(extract_ppt_text, build_ole({"Current User": b"x"})).status, "unsupported")

    def test_encrypted_presentation_without_an_encrypted_summary(self) -> None:
        """[MS-PPT] 2.3.7: with fDocProps the summary streams stay plain, so only the session container, or the token
        0xF3D1C4DF of the CurrentUserAtom, tells. PowerPoint 2002 writes the token of a plain file (note 11)."""
        bare = struct.pack("<HHI", 0xF, 0x2F14, 60) + b"\x9b" * 60
        plain = struct.pack("<HHI", 0, 0x0FA8, 4) + b"text"
        for name, streams, status in (
            ("token", encrypted_ppt(), "encrypted"),
            ("PowerPoint 2002", encrypted_ppt(token=0xE391C05F), "encrypted"),
            ("no current user", {"PowerPoint Document": bare}, "encrypted"),
            ("text read before the container", {"PowerPoint Document": plain + bare}, "encrypted"),
            ("plain file with a session field", encrypted_ppt(token=0xE391C05F, session=0x03E8, text=b"text"), "ok"),
            ("cut current user", {"PowerPoint Document": plain, "Current User": b"\x00" * 12}, "ok"),
            ("edit offset behind the end", {"PowerPoint Document": plain, "Current User": struct.pack("<HHIIII", 0, 0x0FF6, 24, 0x14, 0xE391C05F, 0xFFFFFFF0)}, "ok"),
        ):
            with self.subTest(name=name):
                data = build_ole(streams)
                found = read(extract_ppt_text, data)
                self.assertEqual((found.status, found.encrypted, bool(found.text)), (status, status == "encrypted", status == "ok"))
                if name in ("token", "PowerPoint 2002", "plain file with a session field"):
                    with tempfile.TemporaryDirectory() as tmp:
                        path = Path(tmp) / "a.ppt"
                        path.write_bytes(build_cfb(streams))
                        self.assertEqual(ole_document_profile(path, ".ppt")["encryption"]["encrypted"], status == "encrypted")


def encrypted_ppt(*, token: int = 0xF3D1C4DF, session: int = 0x2F14, text: bytes = b"\x9b\x07\xa1\x42") -> dict[str, bytes]:
    """[MS-PPT] 2.3.2 CurrentUserAtom, 2.3.3 UserEditAtom with encryptSessionPersistIdRef, 2.3.4 PersistDirectoryAtom:
    an encrypted object, the encryption session (persist object 2, its header in the clear) and the unencrypted edit."""
    hidden = struct.pack("<HHI", 0, 0x0FA8, 4) + text
    container = struct.pack("<HHI", 0xF, session, 24) + struct.pack("<HHI", 0, 0, 16) + b"\x33" * 16
    directory = struct.pack("<HHI", 0, 0x1772, 12) + struct.pack("<III", 1 | 2 << 20, 0, len(hidden))
    at = len(hidden) + len(container)
    edit = struct.pack("<HHI", 0, 0x0FF5, 0x20) + struct.pack("<IIIIIIHHI", 0, 0, 0, at, 1, 2, 0, 0, 2)[:32]
    user = struct.pack("<HHI", 0, 0x0FF6, 24) + struct.pack("<IIIHHI", 0x14, token, at + len(directory), 0, 0x03F4, 3) + bytes(4)
    return {"PowerPoint Document": hidden + container + directory + edit, "Current User": user}


def directory_entry(name: str, kind: int, start: int, size: int, *, child: int = FREE, right: int = FREE) -> bytes:
    """[MS-CFB] 2.6.1 compound file directory entry."""
    encoded = utf16(name + "\x00")
    raw = encoded.ljust(64, b"\x00") + struct.pack("<HBBIII", len(encoded), kind, 1, FREE, right, child) + bytes(36)
    return raw + struct.pack("<IQ", start, size)


def header(*, version: int, shift: int, directory: int, fat: list[int], difat: int = END) -> bytes:
    """[MS-CFB] 2.2 compound file header with the 109-entry DIFAT array."""
    first = OLE_SIGNATURE + bytes(16) + struct.pack("<HHHHH", 0x3E, version, 0xFFFE, shift, 6) + bytes(6)
    counts = struct.pack("<IIIII", 1 if version == 4 else 0, 1, directory, 0, 4096)
    return first + counts + struct.pack("<IIII", END, 0, difat, 0 if difat == END else 2) + struct.pack("<109I", *(fat + [FREE] * 109)[:109])


class CompoundFileTests(unittest.TestCase):
    """The 5,120-byte payload is above the 4,096-byte mini stream cutoff ([MS-CFB] 2.2)."""

    PAYLOAD = bytes(range(256)) * 20

    def test_version_4_file_with_a_scattered_stream(self) -> None:
        """[MS-CFB] 2.2: major version 4 has 4,096-byte sectors, sector #0 starts at 4,096; the FAT gives 2 -> 4."""
        size = 4096
        fat = struct.pack("<5I", 0xFFFFFFFD, END, 4, FREE, END).ljust(size, b"\xff")
        directory = (directory_entry("Root Entry", 5, END, 0, child=1) + directory_entry("Data", 2, 2, len(self.PAYLOAD))).ljust(size, b"\x00")
        image = header(version=4, shift=12, directory=1, fat=[0]).ljust(size, b"\x00") + fat + directory + self.PAYLOAD[:size] + b"\xee" * size + self.PAYLOAD[size:]
        self.assertEqual(OleFile(image).read("data"), self.PAYLOAD)

    def test_fat_sector_named_only_by_the_difat_chain(self) -> None:
        """[MS-CFB] 2.5.1: a DIFAT sector holds 127 FAT sector numbers and the next DIFAT sector (512-byte sectors).
        Sectors 0 and 13 are the DIFAT, 1 the FAT, 2 the directory, 3 to 12 the stream."""
        size = 512
        chain = [0xFFFFFFFC, 0xFFFFFFFD, END] + [index + 1 for index in range(3, 12)] + [END, 0xFFFFFFFC]
        first, last = struct.pack("<128I", *[FREE] * 127, 13), struct.pack("<128I", 1, *[FREE] * 126, END)
        fat = struct.pack(f"<{len(chain)}I", *chain).ljust(size, b"\xff")
        directory = (directory_entry("Root Entry", 5, END, 0, child=1) + directory_entry("Data", 2, 3, len(self.PAYLOAD))).ljust(size, b"\x00")
        image = header(version=3, shift=9, directory=2, fat=[], difat=0) + first + fat + directory + self.PAYLOAD + last
        self.assertEqual(OleFile(image).read("Data"), self.PAYLOAD)

    def test_short_streams_come_from_the_mini_stream(self) -> None:
        """[MS-CFB] 2.4: a stream below 4,096 bytes is a chain of 64-byte mini sectors inside the root entry's stream."""
        streams = {"One": b"1" * 65, "Two": b"2" * 64, "Three": bytes(range(200))}
        ole = OleFile(build_cfb(streams))
        self.assertEqual({name: ole.read(name) for name in streams}, streams)
        self.assertEqual(ole.list_streams(), ["one", "three", "two"])
        with self.assertRaises(OleError):
            ole.read("Four")

    def test_storages_that_contain_each_other(self) -> None:
        """[MS-CFB] 4.1: a corrupted directory can hold cycles and several trees that name one entry. Twenty storages
        whose child is the first of them are walked once; the streams keep their place at the root level."""
        names = [f"S{index:02}" for index in range(20)]
        image = bytearray(build_ole({**{f"{name}/x": b"in" for name in names}, "Data": self.PAYLOAD, "Last": b"last"}))
        for index in range(20):
            struct.pack_into("<I", image, image.find(utf16(names[index] + "\x00")) + 0x4C, 1 if index < 19 else 41)
        ole = OleFile(bytes(image))
        self.assertEqual(ole.list_streams(), ["data", "last"])
        self.assertEqual((ole.read("Data"), ole.read("Last")), (self.PAYLOAD, b"last"))
        self.assertEqual(len(ole.paths), 22)

    def test_difat_sector_that_points_to_itself(self) -> None:
        """[MS-CFB] 2.5.1: the last entry of a DIFAT sector is the next DIFAT sector; 4.1: a loop must not run on."""
        size = 512
        image = bytearray(header(version=3, shift=9, directory=2, fat=[1], difat=0))
        struct.pack_into("<I", image, 0x48, 100_000)
        fat = struct.pack("<3I", 0xFFFFFFFC, 0xFFFFFFFD, END).ljust(size, b"\xff")
        directory = (directory_entry("Root Entry", 5, END, 0, child=1) + directory_entry("Data", 2, END, 0)).ljust(size, b"\x00")
        struct.pack_into("<I", image, 0x2C, 0)
        ole = OleFile(bytes(image) + struct.pack("<128I", *[FREE] * 126, 1, 0) + fat + directory)
        self.assertEqual((len(ole.fat), ole.list_streams()), (2 * 128, ["data"]))

    def test_looping_and_cut_files(self) -> None:
        """[MS-CFB] 2.3: a chain whose third sector points back to the first ends there instead of running forever."""
        image = bytearray(build_ole({"Data": self.PAYLOAD}))
        fat_start = 512 + struct.unpack_from("<I", image, 0x4C)[0] * 512
        struct.pack_into("<I", image, fat_start + 4 * 2, 0)
        self.assertEqual(OleFile(bytes(image)).read("Data"), self.PAYLOAD[: 3 * 512])
        for size in (0, 511):
            with self.subTest(size=size), self.assertRaises(OleError):
                OleFile(bytes(image[:size]))
        odd = bytearray(image)
        struct.pack_into("<H", odd, 0x1E, 10)
        with self.assertRaises(OleError):
            OleFile(bytes(odd))


if __name__ == "__main__":
    unittest.main()
