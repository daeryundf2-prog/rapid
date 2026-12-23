"""Metadata of HWPX, ODF and OLE documents: property names, value types, times and encryption markers."""

from __future__ import annotations

import datetime as dt
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.generic.documents import collect_document_metadata_risk
from rapidtriage.artifacts.generic.ole import (
    SUMMARY_INFORMATION_PIDS,
    biff_filepass_encryption,
    ole_document_profile,
    parse_hwp_file_header,
    parse_property_set,
    property_set_metadata,
    word_fib_encryption,
)
from rapidtriage.artifacts.generic.zip_document import zip_document_profile
from rapidtriage.core.rules.text_extract import extract_text_for_rule_matching
from tests.test_parser_quality_apps_docsmem import (
    build_cfb,
    build_property_set,
    filetime,
    ft_value,
    hwp_file_header,
    lpstr,
    lpwstr,
)

ODF_META = """<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta>
<meta:initial-creator>홍길동</meta:initial-creator><dc:creator>김철수</dc:creator>
<meta:creation-date>2024-03-04T05:06:07.000000000</meta:creation-date><dc:date>2024-03-05T01:02:03Z</dc:date>
<meta:print-date>2024-03-06T01:02:03Z</meta:print-date><meta:editing-cycles>7</meta:editing-cycles>
<meta:editing-duration>P1DT2H3M4S</meta:editing-duration><dc:title>계약 초안</dc:title><meta:keyword>계약</meta:keyword>
<meta:generator>LibreOffice/7.4.2.3$Windows_X86_64</meta:generator></office:meta></office:document-meta>"""

HWPX_CONTENT = """<?xml version="1.0" encoding="UTF-8" standalone="yes" ?>
<opf:package xmlns:opf="http://www.idpf.org/2007/opf/"><opf:metadata><opf:title>분기 보고서</opf:title><opf:language>ko</opf:language>
<opf:meta name="creator" content="text">홍길동</opf:meta><opf:meta name="subject" content="text"/>
<opf:meta name="description" content="text">검토용</opf:meta><opf:meta name="lastsaveby" content="text">김철수</opf:meta>
<opf:meta name="CreatedDate" content="text">2024-03-04T05:06:07Z</opf:meta>
<opf:meta name="ModifiedDate" content="text">2024-03-05T01:02:03Z</opf:meta>
<opf:meta name="date" content="text">2024년 3월 4일 월요일 오후 2:06:07</opf:meta></opf:metadata>
<opf:manifest><opf:item id="header" href="Contents/header.xml" media-type="application/xml"/></opf:manifest></opf:package>"""


def damage_member(path: Path, name: str) -> None:
    """Overwrite the start of one member's stored bytes; RFC 1951 3.2.3 has no block type 11 (0xFF & 7)."""
    with zipfile.ZipFile(path) as archive:
        start = archive.getinfo(name).header_offset
    data = bytearray(path.read_bytes())
    data[start + 30 + sum(struct.unpack_from("<HH", data, start + 26))] = 0xFF
    path.write_bytes(data)


def zip_profile(suffix: str, members: dict[str, str]) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"a{suffix}"
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return zip_document_profile(path, suffix)


def ole_profile(suffix: str, streams: dict[str, bytes]) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"a{suffix}"
        path.write_bytes(build_cfb(streams))
        return ole_document_profile(path, suffix)


class ZipDocumentTests(unittest.TestCase):
    def test_hwpx_author_saver_and_times(self) -> None:
        """KS X 6101 (OWPML): Hancom Office writes the package metadata as opf:meta elements of Contents/content.hpf."""
        profile = zip_profile(".hwpx", {"mimetype": "application/hwp+zip", "Contents/content.hpf": HWPX_CONTENT})
        self.assertEqual((profile["container_format"], profile["encryption"]), ("hwpx-zip", {"encrypted": False}))
        self.assertEqual(
            profile["normalized_metadata"],
            {
                "title": "분기 보고서",
                "author": "홍길동",
                "last_modified_by": "김철수",
                "comments": "검토용",
                "created_at": "2024-03-04T05:06:07Z",
                "modified_at": "2024-03-05T01:02:03Z",
                "date_string": "2024년 3월 4일 월요일 오후 2:06:07",
            },
        )

    def test_hwpx_with_damaged_metadata_is_still_an_hwpx_document(self) -> None:
        profile = zip_profile(".hwpx", {"Contents/content.hpf": HWPX_CONTENT[:400], "Scripts/headerScripts.js": "x"})
        self.assertEqual((profile["analysis_status"], profile["container_format"], profile["normalized_metadata"]), ("parsed", "hwpx-zip", {}))
        self.assertEqual(profile["macro_profile"]["macro_paths"], ["Scripts/headerScripts.js"])

    def test_odf_creator_is_the_last_editor_and_initial_creator_the_author(self) -> None:
        """OpenDocument 1.3 part 3, 4.3.2: meta:initial-creator created the document, dc:creator / dc:date is the
        last modification; meta:editing-duration P1DT2H3M4S is 93,784 s. A time without zone is disclosed."""
        found = zip_profile(".odt", {"mimetype": "application/vnd.oasis.opendocument.text", "meta.xml": ODF_META})["normalized_metadata"]
        self.assertEqual((found["author"], found["last_modified_by"]), ("홍길동", "김철수"))
        self.assertEqual(
            (found["created_at"], found["modified_at"], found["last_printed_at"]),
            ("2024-03-04T05:06:07.000000000", "2024-03-05T01:02:03Z", "2024-03-06T01:02:03Z"),
        )
        self.assertEqual(found["timestamps_without_zone"], ["created_at"])
        self.assertEqual((found["total_edit_time_seconds"], found["total_edit_time"], found["revision"]), (93784, "PT26H3M4S", "7"))

    def test_people_and_times_of_odf_and_hwpx_are_candidates(self) -> None:
        """OpenDocument 1.3 part 3, 4.3.2: initial-creator, creator, creation-date, date and print-date; generator is the
        program, not a person. OWPML content.hpf: creator, lastsaveby, CreatedDate, ModifiedDate and the date text."""
        odf = zip_profile(".odt", {"meta.xml": ODF_META})
        self.assertEqual(odf["author_candidates"], ["\ud64d\uae38\ub3d9", "\uae40\ucca0\uc218"])
        self.assertEqual(
            odf["timestamp_candidates"],
            {"creation-date": "2024-03-04T05:06:07.000000000", "date": "2024-03-05T01:02:03Z", "print-date": "2024-03-06T01:02:03Z"},
        )
        hwpx = zip_profile(".hwpx", {"Contents/content.hpf": HWPX_CONTENT})
        self.assertEqual(hwpx["author_candidates"], ["\ud64d\uae38\ub3d9", "\uae40\ucca0\uc218"])
        self.assertEqual(
            hwpx["timestamp_candidates"],
            {"CreatedDate": "2024-03-04T05:06:07Z", "ModifiedDate": "2024-03-05T01:02:03Z", "date": "2024\ub144 3\uc6d4 4\uc77c \uc6d4\uc694\uc77c \uc624\ud6c4 2:06:07"},
        )
        for found in (odf, hwpx):
            self.assertLessEqual({"document-author-metadata", "document-timestamp-metadata"}, set(found["risk_flags"]))
        nameless = zip_profile(".odt", {"meta.xml": "<a><generator>LibreOffice/7.4</generator></a>"})
        self.assertEqual((nameless["author_candidates"], nameless["normalized_metadata"]), ([], {"application": "LibreOffice/7.4"}))

    def test_package_encryption_is_read_from_the_manifest(self) -> None:
        """OpenDocument 1.3 part 2, 4.4: an encrypted entry has a manifest:encryption-data element."""
        entry = '<m:manifest xmlns:m="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><m:file-entry m:full-path="content.xml">%s</m:file-entry></m:manifest>'
        for suffix, body in ((".odt", "meta.xml"), (".hwpx", "Contents/section0.xml")):
            for inner, encrypted in (("<m:encryption-data m:checksum='x'/>", True), ("", False)):
                with self.subTest(suffix=suffix, encrypted=encrypted):
                    profile = zip_profile(suffix, {body: "\x00encrypted", "META-INF/manifest.xml": entry % inner})
                    self.assertEqual(profile["encryption"]["encrypted"], encrypted)
                    self.assertEqual("document-encrypted" in profile["risk_flags"], encrypted)


    def test_damaged_member_costs_only_itself(self) -> None:
        """RFC 1951 3.2.3: a deflate block of type 11 is an error. The other parts of the package and the other
        documents of the folder are still read, and the row names the part that was not."""
        core = "<a><creator>" + "kim " * 50 + "</creator></a>"
        app = "<a><Company>Example</Company>" + "<b/>" * 50 + "</a>"
        rels = '<a><Relationship TargetMode="External" Target="https://example.invalid/t.dotm"/></a>'
        packages = {
            ".docx": ({"[Content_Types].xml": "<a/>", "docProps/core.xml": core, "docProps/app.xml": app, "_rels/.rels": rels}, ["docProps/core.xml"]),
            ".xlsx": ({"[Content_Types].xml": "<a/>", "docProps/app.xml": app, "_rels/.rels": rels}, ["_rels/.rels"]),
            ".odt": ({"meta.xml": ODF_META, "META-INF/manifest.xml": core}, ["META-INF/manifest.xml", "meta.xml"]),
            ".hwpx": ({"Contents/content.hpf": HWPX_CONTENT, "docProps/core.xml": core}, ["Contents/content.hpf"]),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for suffix, (members, damaged) in packages.items():
                path = Path(tmp) / f"a{suffix}"
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                    for name, data in members.items():
                        archive.writestr(name, data)
                for name in damaged:
                    damage_member(path, name)
            with zipfile.ZipFile(Path(tmp) / "z.docx", "w") as archive:
                archive.writestr("[Content_Types].xml", "<a/>")
                archive.writestr("docProps/core.xml", "<a><creator>lee</creator></a>")
            rows = {Path(record.path).name: record.details for record in collect_document_metadata_risk(Path(tmp))}
            broken_body = Path(tmp) / "body.docx"
            with zipfile.ZipFile(broken_body, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("word/document.xml", core)
            damage_member(broken_body, "word/document.xml")
            self.assertEqual(extract_text_for_rule_matching(broken_body), [""])
        self.assertEqual(sorted(rows), ["a.docx", "a.hwpx", "a.odt", "a.xlsx", "z.docx"])
        for suffix, (_members, damaged) in packages.items():
            with self.subTest(suffix=suffix):
                row = rows[f"a{suffix}"]
                self.assertEqual(sorted(row["metadata_profile"]["unreadable_parts"]), damaged)
                self.assertIn("document-parse-failed", row["risk_flags"])
        self.assertEqual((rows["a.docx"]["company"], len(rows["a.docx"]["external_reference_candidates"])), ("Example", 1))
        self.assertEqual((rows["a.xlsx"]["company"], rows["z.docx"]["author"]), ("Example", "lee"))
        self.assertNotIn("unreadable_parts", rows["z.docx"]["metadata_profile"])
        self.assertNotIn("document-parse-failed", rows["z.docx"]["risk_flags"])

    def test_wrong_checksum_does_not_drop_the_document(self) -> None:
        """APPNOTE.TXT 4.4.7: the CRC-32 of a member. A stored part whose bytes changed fails it.
        4.4.3: a file whose entry needs a newer reader cannot be opened, and does not stop the ones after it."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.docx"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("docProps/app.xml", "<a><Company>Example</Company></a>")
                archive.writestr("docProps/core.xml", "<a><creator>kim</creator></a>")
            path.write_bytes(path.read_bytes().replace(b"kim", b"kin"))
            newer = bytearray(path.read_bytes())
            newer[newer.rfind(b"PK\x01\x02") + 6] = 250
            (Path(tmp) / "0.docx").write_bytes(newer)
            rows = [record.details for record in collect_document_metadata_risk(Path(tmp))]
        self.assertEqual([(row["company"], row["metadata_profile"]["unreadable_parts"]) for row in rows], [("Example", ["docProps/core.xml"])])


class PropertySetTests(unittest.TestCase):
    def test_value_types(self) -> None:
        """[MS-OLEPS] 2.15 TypedPropertyValue: signedness, VARIANT_BOOL (0xFFFF = true) and unknown types."""
        values = parse_property_set(
            build_property_set(
                [
                    (2, 0x02, struct.pack("<h", -2)),
                    (3, 0x03, struct.pack("<i", -3)),
                    (4, 0x13, struct.pack("<I", 0xFFFFFFFD)),
                    (5, 0x0B, b"\xff\xff"),
                    (6, 0x0B, b"\x00\x00"),
                    (7, 0x05, struct.pack("<d", 1.5)),
                    (8, 0x40, struct.pack("<Q", 116444736000000000)),
                    (9, 0x48, bytes(16)),
                ]
            )
        )
        self.assertEqual(values, [{2: -2, 3: -3, 4: 0xFFFFFFFD, 5: True, 6: False, 7: 1.5, 8: ("filetime", 116444736000000000)}])

    def test_byte_strings_use_the_code_page_property(self) -> None:
        """[MS-OLEPS] 2.18.2 CodePage: 949 / 932 / 65001 / 1200 (VT_LPSTR is UTF-16LE with code page 1200)."""
        for codepage, text, codec in ((949, "똠방각하", "cp949"), (932, "見積書", "cp932"), (65001, "계약", "utf-8"), (1200, "Kim 계약", "utf-16le")):
            with self.subTest(codepage=codepage):
                raw = text.encode(codec) + b"\x00\x00"
                section = parse_property_set(build_property_set([(4, 0x1E, struct.pack("<I", len(raw)) + raw)], codepage=codepage))[0]
                self.assertEqual(property_set_metadata([section], SUMMARY_INFORMATION_PIDS), {"author": text})

    def test_times_and_the_edit_duration(self) -> None:
        """[MS-OLEPS] 2.25.1: PIDSI_EDITTIME counts 100 ns units; a FILETIME outside the calendar stays raw."""
        moment = dt.datetime(2024, 3, 5, 1, 2, 3, tzinfo=dt.timezone.utc)
        section = parse_property_set(
            build_property_set([(10, 0x40, ft_value(3_661 * 10_000_000 + 9)), (12, 0x40, ft_value(filetime(moment))), (13, 0x40, ft_value(5)), (11, 0x40, ft_value(0))])
        )
        self.assertEqual(
            property_set_metadata(section, SUMMARY_INFORMATION_PIDS),
            {"total_edit_time_seconds": 3661, "total_edit_time": "PT1H1M1S", "created_at": moment.isoformat(), "modified_at_raw_filetime": 5},
        )

    def test_damaged_stream_keeps_the_properties_before_the_damage(self) -> None:
        """[MS-OLEPS] 2.21: ByteOrder is stored FE FF, the section offset at 44; the section at 48 counts its properties at 52.
        A FILETIME that lost its high half, a wrong count and an offset past the end lose nothing else."""
        stream = build_property_set([(2, 0x1F, lpwstr("제목")), (4, 0x1E, lpstr("홍길동")), (12, 0x40, ft_value(116444736000000000))], codepage=949)
        self.assertEqual(parse_property_set(stream[:-4]), [{2: "제목", 4: "홍길동"}])
        self.assertEqual(parse_property_set(b"\xff\xfe" + stream[2:]), [])
        many = bytearray(stream)
        struct.pack_into("<I", many, 52, 0xFFFFFFFF)
        self.assertEqual(parse_property_set(bytes(many))[0].get(2), "제목")
        far = bytearray(stream)
        struct.pack_into("<I", far, 44, len(stream))
        self.assertEqual(parse_property_set(bytes(far)), [])

    def test_property_9_is_a_revision_in_word_and_a_program_version_in_hangul(self) -> None:
        """[MS-OLEPS] 2.25.1 PIDSI_REVNUMBER; 2.25.2 PIDDSI_MANAGER 14 and PIDDSI_COMPANY 15."""
        for stream, key in (("\x05SummaryInformation", "revision"), ("\x05HwpSummaryInformation", "application_version")):
            found = ole_profile(".doc", {stream: build_property_set([(9, 0x1F, lpwstr("11, 0, 0, 2129"))])})
            self.assertEqual(found["normalized_metadata"], {key: "11, 0, 0, 2129"})
        company = ole_profile(".doc", {"\x05DocumentSummaryInformation": build_property_set([(15, 0x1F, lpwstr("Example")), (14, 0x1F, lpwstr("Lee"))])})
        self.assertEqual((company["normalized_metadata"], company["author_candidates"]), ({"company": "Example", "manager": "Lee"}, ["Example", "Lee"]))


class EncryptionMarkerTests(unittest.TestCase):
    def test_hwp_header_version_and_flags(self) -> None:
        """HWP 5.0 format, FileHeader: version 0xMMnnPPrr at 32, properties at 36 (bit 1 password, 2 distribution, 8 certificate)."""
        found = parse_hwp_file_header(b"HWP Document File".ljust(32, b"\x00") + struct.pack("<II", 0x0501020A, 0b1_0000_0011))
        self.assertEqual(found["version"], "5.1.2.10")
        self.assertEqual({name for name, value in found["flags"].items() if value}, {"compressed", "password_encrypted", "public_key_encrypted"})
        self.assertEqual(found["encrypted_reasons"], ["hwp-password-encrypted", "hwp-public-key-encrypted"])
        plain = ole_profile(".hwp", {"FileHeader": hwp_file_header(1)})
        self.assertEqual((plain["container_format"], plain["encryption"]), ("hwp5-cfb", {"encrypted": False}))
        self.assertEqual(ole_profile(".hwp", {"FileHeader": hwp_file_header(4)})["encryption"], {"encrypted": True, "encryption_reason": "hwp-distribution-document"})

    def test_word_flag_words(self) -> None:
        """[MS-DOC] 2.5.2 FibBase: fEncrypted 0x0100 and fObfuscated 0x8000 of the word at offset 0x0A."""
        for flags, expected in ((0x0100, "word-fib-fEncrypted"), (0x8100, "word-fib-fObfuscated-xor"), (0x8200, None)):
            with self.subTest(flags=hex(flags)):
                found = word_fib_encryption(struct.pack("<HHHHHH", 0xA5EC, 0xC1, 0, 0, 0, flags))
                self.assertEqual((found["encrypted"], found.get("encryption_reason")), (expected is not None, expected))

    def test_excel_filepass_only_counts_in_the_globals_substream(self) -> None:
        """[MS-XLS] 2.4.117 FilePass: wEncryptionType 0 XOR, 1 RC4; it belongs before the first EOF record."""
        bof, eof = struct.pack("<HH", 0x0809, 16) + bytes(16), struct.pack("<HH", 0x000A, 0)
        for kind, scheme in ((0, "xor-obfuscation"), (1, "rc4")):
            filepass = struct.pack("<HHHHH", 0x002F, 6, kind, 1, 1)
            self.assertEqual(biff_filepass_encryption(bof + filepass + eof)["encryption_scheme"], scheme)
            self.assertFalse(biff_filepass_encryption(bof + eof + bof + filepass)["encrypted"])
        self.assertFalse(biff_filepass_encryption(bof + struct.pack("<HH", 0x00FC, 8) + struct.pack("<HHI", 0x002F, 2, 0) + eof)["encrypted"])

    def test_office_encryption_containers(self) -> None:
        """[MS-OFFCRYPTO] 2.3.4.5 standard x.2, 2.3.4.6 extensible x.3, 2.3.4.10 agile 4.4."""
        for version, scheme in (((4, 4), "agile"), ((3, 2), "standard"), ((4, 2), "standard"), ((3, 3), "extensible"), ((4, 3), "extensible")):
            with self.subTest(version=version):
                found = ole_profile(".xlsx", {"EncryptionInfo": struct.pack("<HHI", *version, 0x40), "EncryptedPackage": bytes(64)})
                self.assertEqual((found["container_format"], found["encryption"]["encryption_scheme"]), ("ole2-encrypted-ooxml", scheme))
        slides = ole_profile(".ppt", {"PowerPoint Document": bytes(8), "EncryptedSummary": bytes(8)})
        self.assertTrue(slides["encryption"]["encrypted"])
        self.assertFalse(ole_profile(".ppt", {"PowerPoint Document": bytes(8)})["encryption"]["encrypted"])

    def test_vba_storage_and_cut_container(self) -> None:
        found = ole_profile(".doc", {"_VBA_PROJECT_CUR/x": b"x", "WordDocument": struct.pack("<HHHHHH", 0xA5EC, 0, 0, 0, 0, 0)})
        self.assertTrue(found["macro_profile"]["macro_present"])
        self.assertIn("document-macro-present", found["risk_flags"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cut.doc"
            path.write_bytes(build_cfb({"WordDocument": b"x"})[:900])
            self.assertEqual(ole_document_profile(path, ".doc")["analysis_status"], "ole-parse-failed")


if __name__ == "__main__":
    unittest.main()
