"""Carving walkers against the format specifications, with archives of Python's ``zipfile`` as the independent encoder.

Sources: PKWARE APPNOTE 6.3.10 (4.3.12, 4.3.14, 4.3.15, 4.4.16, 4.5.3); ISO/IEC 23008-12 (HEIF) brands.
"""

from __future__ import annotations

import io
import struct
import unittest
import unittest.mock
import zipfile

from rapidtriage.core import carving_formats as formats

CONTENT_TYPES = (
    b'<Types><Override PartName="/word/document.xml" '
    b'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
)
PARTS = {"[Content_Types].xml": CONTENT_TYPES, "_rels/.rels": b"<Relationships/>", "word/document.xml": b"<w:document/>" * 50}


def archive(*, zip64_sizes: bool = False, zip64_end: bool = False, reverse_directory: bool = False) -> bytes:
    """A small docx; ``zip64_*`` as large or streamed archives have them, ``reverse_directory`` = directory in another order."""
    buffer = io.BytesIO()
    limit = 0 if zip64_end else zipfile.ZIP_FILECOUNT_LIMIT
    with unittest.mock.patch.object(zipfile, "ZIP_FILECOUNT_LIMIT", limit), zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as target:
        for name, content in PARTS.items():
            with target.open(name, "w", force_zip64=zip64_sizes) as member:
                member.write(content)
        if reverse_directory:
            target.filelist.reverse()
        starts = [entry.header_offset for entry in target.filelist]
    content = bytearray(buffer.getvalue())
    if zip64_sizes:
        # WHY: ZIP format 4.5.3: with the 64-bit sizes in the extra field the 32-bit ones are 0xFFFFFFFF; some versions of zipfile keep them.
        for start in starts:
            struct.pack_into("<II", content, start + 18, 0xFFFFFFFF, 0xFFFFFFFF)
    return bytes(content)


class ZipWalkTests(unittest.TestCase):
    def test_every_layout_ends_at_its_end_record(self) -> None:
        slack = b"\x00" * 700 + b"PK\x03\x04 next file"
        cases = {
            "plain": archive(),
            "64-bit sizes in the local headers": archive(zip64_sizes=True),
            "64-bit end record": archive(zip64_end=True),
            "both": archive(zip64_sizes=True, zip64_end=True),
            "directory in another order": archive(reverse_directory=True),
        }
        self.assertIn(b"PK\x06\x06", cases["64-bit end record"])
        self.assertEqual(struct.unpack_from("<I", cases["both"], 18)[0], 0xFFFFFFFF)
        for name, content in cases.items():
            with self.subTest(name):
                window = content + slack
                self.assertIsNone(formats.zip_container_validator("docx")(window[: formats.ZIP_CONTAINER_PROBE]))
                self.assertEqual(formats.walk_zip_container("docx")(window), (len(content), formats.STATUS_FOOTER_VALIDATED, "zip-eocd"))

    def test_member_inside_an_archive_is_still_no_start(self) -> None:
        for content in (archive(), archive(reverse_directory=True), archive(zip64_end=True)):
            second = content.index(b"PK\x03\x04", 4)
            self.assertEqual(formats.walk_zip(content[second:]), "no-structure:zip-member-inside-archive")


class BmffBrandTests(unittest.TestCase):
    def test_heif_image_is_not_a_video(self) -> None:
        for brand in (b"avci", b"avcs", b"hevx", b"hevm", b"hevs", b"mif2"):
            with self.subTest(brand):
                box = struct.pack(">I", 20) + b"ftyp" + brand + bytes(4) + b"mif1" + struct.pack(">I", 8) + b"mdat"
                self.assertEqual(formats.validate_mp4(box), f"other-subtype:{brand.decode()}")


if __name__ == "__main__":
    unittest.main()
