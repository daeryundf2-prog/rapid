"""Values that the collectors skipped: ZIP directory encryption, IPTC dates, ODF tracked changes, DOC DDE fields."""

from __future__ import annotations

import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.generic.archive import (
    archive_inventory_profile,
    collect_archive_inventory,
)
from rapidtriage.artifacts.generic.documents import collect_document_metadata_risk
from rapidtriage.artifacts.generic.ole import ole_document_profile
from rapidtriage.artifacts.generic.zip_document import zip_document_profile
from tests.test_audit_rule_conclusions import run_rows
from tests.test_parser_quality_apps_docsmem import build_cfb


def plain_zip() -> bytearray:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("a.txt", "x")
    return bytearray(buffer.getvalue())


def encrypted_directory_zip(*, masked_local_header: bool) -> bytes:
    """A ZIP with an encrypted central directory, built from PKWARE APPNOTE 6.3.10 (4.3.7, 4.3.14, 7.3.4)."""
    flags = 0x2041 if masked_local_header else 0x0041
    local = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 62, flags, 8, 0, 0, 0, 16, 16, 1, 0) + b"1" + b"\x99" * 16
    directory = b"\xa5" * 64
    record = struct.pack("<HHIIQQQQ", 62, 62, 0, 0, 1, 1, len(directory), len(local))
    record += struct.pack("<HQQHHHHH", 8, 64, 46, 0x6610, 256, 1, 0x8004, 0)
    zip64 = struct.pack("<4sQ", b"PK\x06\x06", len(record)) + record
    locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, len(local) + len(directory), 1)
    end = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(directory), len(local), 0)
    return local + directory + zip64 + locator + end


class ZipDirectoryTests(unittest.TestCase):
    def profile(self, data: bytes) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.zip"
            path.write_bytes(data)
            return archive_inventory_profile(path)

    def test_encrypted_central_directory_is_reported(self) -> None:
        for masked in (True, False):
            profile = self.profile(encrypted_directory_zip(masked_local_header=masked))
            self.assertIs(profile.get("header_encrypted"), True)
            self.assertEqual(profile["analysis_status"], "zip-central-directory-encrypted")

    def test_a_damaged_zip_is_not_called_encrypted(self) -> None:
        profile = self.profile(b"PK\x03\x04" + b"\x00" * 40)
        self.assertNotIn("header_encrypted", profile)
        self.assertEqual(profile["analysis_status"], "zip-open-failed")
        self.assertIn("BadZipFile", str(profile["open_error"]))

    def test_one_damaged_zip_does_not_end_the_archive_collector(self) -> None:
        """A bad UTF-8 name (bit 11, APPNOTE 4.4.4) and "version needed 9.9" both failed outside the handler."""
        bad_name, bad_version = plain_zip(), plain_zip()
        entry = bad_name.rfind(b"PK\x01\x02")
        struct.pack_into("<H", bad_name, entry + 8, 0x0800)
        bad_name[entry + 46] = 0xFF
        bad_version[entry + 6] = 99
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in (("a.zip", bad_name), ("b.zip", bad_version), ("c.zip", plain_zip())):
                (Path(tmp) / name).write_bytes(data)
            rows = {Path(row.path).name: row.details for row in collect_archive_inventory(Path(tmp))}
        self.assertEqual(rows["c.zip"]["archive_inventory_profile"]["entry_count"], 1)
        for name, error in (("a.zip", "UnicodeDecodeError"), ("b.zip", "NotImplementedError")):
            self.assertIn(error, rows[name]["archive_inventory_profile"]["open_error"])


def iim(*datasets: tuple[int, str]) -> bytes:
    """IPTC-IIM 4.2 datasets of record 2: ``1C 02``, dataset, 2-byte length, data."""
    return b"".join(b"\x1c\x02" + bytes([number]) + struct.pack(">H", len(text)) + text.encode() for number, text in datasets)


def resource(data: bytes, resource_id: int = 0x0404) -> bytes:
    return b"8BIM" + struct.pack(">H", resource_id) + b"\x00\x00" + struct.pack(">I", len(data)) + data + b"\x00" * (len(data) % 2)


def jpeg_with(*segments: tuple[int, bytes]) -> bytes:
    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buffer, "JPEG")
    body = b"".join(b"\xff" + bytes([marker]) + struct.pack(">H", len(data) + 2) + data for marker, data in segments)
    return b"\xff\xd8" + body + buffer.getvalue()[2:]


class ImageDateTests(unittest.TestCase):
    def details(self, data: bytes) -> dict[str, object]:
        from rapidtriage.artifacts.media.structure import scan_image_structure

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.jpg"
            path.write_bytes(data)
            return dict(scan_image_structure(path)["embedded_dates"])  # type: ignore[call-overload]

    def test_iptc_and_xmp_dates_of_a_jpeg(self) -> None:
        """IPTC-IIM 4.2 2:55/2:60 and 2:62/2:63; Adobe XMP specification part 3 (JPEG APP1, APP13)."""
        photoshop = resource(b"\x01\x02\x03", 0x03ED) + resource(iim((55, "20210304"), (60, "050607+0900"), (62, "20210305")))
        xmp = b'<x:xmpmeta><rdf:Description xmp:CreateDate="2021-03-04T05:06:07+09:00" xmp:CreatorTool="Tool 1"/></x:xmpmeta>'
        # WHY: the format allows APP13 data to be cut anywhere between two segments.
        self.assertEqual(
            self.details(
                jpeg_with(
                    (0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + xmp),
                    (0xED, b"Photoshop 3.0\x00" + photoshop[:20]),
                    (0xED, b"Photoshop 3.0\x00" + photoshop[20:]),
                )
            ),
            {
                "xmp_creator_tool": "Tool 1",
                "xmp_create_date": "2021-03-04T05:06:07+09:00",
                "iptc_date_created": "2021-03-04T05:06:07+09:00",
                "iptc_digital_creation_date": "2021-03-05",
            },
        )

    def test_unknown_and_damaged_iptc_dates_are_not_guessed(self) -> None:
        def dates(*datasets: tuple[int, str]) -> dict[str, object]:
            return self.details(jpeg_with((0xED, b"Photoshop 3.0\x00" + resource(iim(*datasets)))))

        self.assertEqual(dates((55, "00000000")), {})
        self.assertEqual(dates((55, "20210000")), {"iptc_date_created": "20210000"})
        self.assertEqual(dates((55, "20210304"), (60, "256199")), {"iptc_date_created": "2021-03-04"})
        self.assertEqual(self.details(jpeg_with((0xED, b"Photoshop 3.0\x00" + resource(iim((55, "20210304")))[:-6]))), {})

    def test_the_conflict_rule_compares_iptc_dates(self) -> None:
        def conflicts(*iptc: str) -> list[int]:
            rows = [
                {
                    "artifact_type": "media-image",
                    "path": f"C:/{index}.jpg",
                    "details": {"exif_datetime_original": "2021:03:04 05:06:07", "iptc_date_created": value},
                }
                for index, value in enumerate(iptc)
            ]
            flags, _ = run_rows({"media-image": rows})
            return [int(flag["index"]) for flag in flags.get("media.metadata_conflict", [])]

        self.assertEqual(conflicts("2021-03-04", "2021-03-04T05:06:07+00:00", "20210000"), [])
        self.assertEqual(conflicts("2021-03-05", "2021-03-04T07:06:07+09:00"), [0, 1])


class DocumentFactTests(unittest.TestCase):
    CONTENT = (
        '<office:document-content><office:body><office:text><text:tracked-changes><text:changed-region xml:id="ct1">'
        "<text:insertion><office:change-info><dc:creator>Kim &amp; Lee</dc:creator><dc:date>2024-01-02T03:04:05</dc:date>"
        "</office:change-info></text:insertion></text:changed-region></text:tracked-changes>"
        '<text:p>x<office:annotation office:name="1"><dc:creator>Reviewer</dc:creator><dc:date>2024-01-03T00:00:00</dc:date>'
        "</office:annotation></text:p>{extra}</office:text></office:body></office:document-content>"
    )

    def odf(self, content: str) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.odt"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
                archive.writestr("content.xml", content)
            return zip_document_profile(path, ".odt")

    def test_odf_change_and_comment_authors(self) -> None:
        """ODF 1.3 part 3, 5.5 (tracked changes), 14.1 (annotation), 14.3 (change-info)."""
        profile = self.odf(self.CONTENT.format(extra=""))
        self.assertEqual(profile["tracked_change_authors"], ["Kim & Lee"])
        self.assertEqual(profile["comment_authors"], ["Reviewer"])
        self.assertEqual((profile["ole_object_count"], profile["dde_present"]), (0, False))

    def test_odf_ole_object_and_dde_source(self) -> None:
        """ODF 1.3 part 3, 10.4.6.2 (draw:object-ole) and 14.6 (text:dde-connection-decl)."""
        extra = '<draw:object-ole xlink:href="./Object 1"/><text:dde-connection-decl office:dde-application="soffice"/>'
        profile = self.odf(self.CONTENT.format(extra=extra))
        self.assertEqual((profile["ole_object_count"], profile["dde_present"]), (1, True))

    def doc(self, fields: list[tuple[int, int]], *, table_name: str = "1Table", encrypted: bool = False) -> dict[str, object]:
        """[MS-DOC] 2.5.1 (FIB), 2.8.25 (Plcfld): the field table of the main text, fc/lcb pair 16."""
        table = b"\x00" * 8 + b"".join(struct.pack("<I", n) for n in range(len(fields) + 1)) + b"".join(bytes(f) for f in fields)
        word = bytearray(0x9A + 93 * 8)
        struct.pack_into("<HH", word, 0, 0xA5EC, 0x00C1)
        struct.pack_into("<H", word, 0x0A, (0x0200 if table_name == "1Table" else 0) | (0x0100 if encrypted else 0))
        struct.pack_into("<H", word, 0x98, 93)
        struct.pack_into("<II", word, 0x9A + 16 * 8, 8, len(table) - 8)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.doc"
            path.write_bytes(build_cfb({"WordDocument": bytes(word), table_name: table}))
            return ole_document_profile(path, ".doc")

    def test_doc_dde_fields(self) -> None:
        """[MS-DOC] 2.9.90 flt: 0x2D DDE, 0x2E DDEAUTO, 0x58 HYPERLINK; the separator byte is not a type."""
        for kind in (0x2D, 0x2E):
            for table_name in ("1Table", "0Table"):
                self.assertIs(self.doc([(0x13, kind), (0x14, 0), (0x15, 0x80)], table_name=table_name)["dde_present"], True)
        self.assertIs(self.doc([(0x13, 0x58), (0x14, 0x2D), (0x15, 0x80)])["dde_present"], False)
        self.assertNotIn("dde_present", self.doc([(0x13, 0x2D)], encrypted=True))

    def test_new_facts_reach_the_document_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(Path(tmp) / "a.odt", "w") as archive:
                archive.writestr("content.xml", self.CONTENT.format(extra='<text:dde-connection-decl office:name="n"/>'))
            rows = [
                {"artifact_type": row.artifact_type, "path": row.path, "details": row.details}
                for row in collect_document_metadata_risk(Path(tmp))
            ]
        self.assertEqual(rows[0]["details"]["tracked_change_authors"], ["Kim & Lee"])
        flags, _ = run_rows({"document": rows})
        self.assertIs(flags["documents.macro_or_ole"][0]["evidence"]["dde"], True)
