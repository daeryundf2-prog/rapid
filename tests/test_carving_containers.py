"""Complete Office archives are classified using their content types and application part."""

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.core.carving import SIGNATURES, _scan_source
from rapidtriage.core.carving_formats import ZIP_CONTAINER_PROBE
from tests.carving_r3_fixtures import ooxml
from tests.test_carving_boundaries import carve


class Stream(io.BytesIO):
    def seek(self, *args):
        raise io.UnsupportedOperation


class OfficeTests(unittest.TestCase):
    def test_utf16_content_types(self):
        for kind in ("docx", "xlsx", "pptx"):
            with zipfile.ZipFile(io.BytesIO(ooxml(kind))) as source:
                out = io.BytesIO()
                with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
                    for name in source.namelist():
                        data = source.read(name)
                        if name == "[Content_Types].xml":
                            data = data.decode().replace("UTF-8", "UTF-16").encode("utf-16")
                        archive.writestr(name, data)
            data = out.getvalue()
            self.assertEqual(carve(data, kind), [(0, len(data), "footer-validated")])

    def test_large_directory_and_streamed_stored_members(self):
        for out in (io.BytesIO(), Stream()):
            with zipfile.ZipFile(io.BytesIO(ooxml("xlsx"))) as source, zipfile.ZipFile(out, "w") as archive:
                if not isinstance(out, Stream):
                    for i in range(260):
                        archive.writestr(f"xl/worksheets/sheet{i}.xml", b"<sheet/>")
                for name in source.namelist():
                    archive.writestr(name, source.read(name))
            data = out.getvalue()
            self.assertEqual(carve(data, "xlsx"), [(0, len(data), "footer-validated")])

    def test_required_parts_after_a_large_member(self):
        for streamed, gap in ((True, 1000), (False, 1000), (False, 0), (False, -12), (False, -37)):
            out = Stream() if streamed else io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(ooxml("xlsx"))) as source, zipfile.ZipFile(out, "w") as archive:
                if not streamed:
                    archive.writestr("[Content_Types].xml", source.read("[Content_Types].xml"))
                name = "docProps/thumbnail.jpeg"
                archive.writestr(name, bytes(ZIP_CONTAINER_PROBE + gap - out.tell() - 30 - len(name)))
                for name in source.namelist():
                    if name not in archive.namelist():
                        archive.writestr(name, source.read(name))
            data = out.getvalue()
            self.assertEqual(carve(data, "xlsx"), [(0, len(data), "footer-validated")])

    def test_a_small_carve_cap_cannot_turn_a_streamed_zip_into_office(self):
        out = Stream()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("image.jpg", bytes(ZIP_CONTAINER_PROBE + 1))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "stream.bin"
            size = path.write_bytes(out.getvalue())
            entries, _ = _scan_source(
                path, read_limit=size, source_root=path.parent, output_dir=path.parent, extract=False,
                max_carve_bytes=65536, remaining=50, signatures=SIGNATURES,
            )
        self.assertEqual([(row["kind"], row["size"]) for row in entries], [("zip", 65536)])

    def test_declared_encoding_does_not_hide_the_ascii_types(self):
        for declared in ("utf-16", "x-user-defined", "UTF-8"):
            with zipfile.ZipFile(io.BytesIO(ooxml("docx"))) as source:
                out = io.BytesIO()
                with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
                    for name in source.namelist():
                        data = source.read(name)
                        if name == "[Content_Types].xml":
                            data = data.replace(b"UTF-8", declared.encode()).replace(b"</Types>", "<!-- 한글 --></Types>".encode("cp949"))
                        archive.writestr(name, data)
            data = out.getvalue()
            self.assertEqual(carve(data, "docx"), [(0, len(data), "footer-validated")])

    def test_a_long_document_without_its_directory_is_still_a_document(self):
        out = io.BytesIO(ooxml("pptx"))
        with zipfile.ZipFile(out, "a") as archive:
            for i in range(300):
                archive.writestr(f"ppt/slides/slide{i}.xml", b"<slide/>")
        data = out.getvalue()
        data = data[: data.index(b"PK\x01\x02")]
        self.assertEqual(carve(data, "pptx"), [(0, len(data), "bounded-no-footer")])
