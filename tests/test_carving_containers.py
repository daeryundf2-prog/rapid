"""Complete Office archives are classified using their content types and application part."""

import io
import unittest
import zipfile

from tests.carving_r3_fixtures import ooxml
from tests.test_carving_boundaries import carve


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
        class Stream(io.BytesIO):
            def seek(self, *args):
                raise io.UnsupportedOperation

        for out in (io.BytesIO(), Stream()):
            with zipfile.ZipFile(io.BytesIO(ooxml("xlsx"))) as source, zipfile.ZipFile(out, "w") as archive:
                if not isinstance(out, Stream):
                    for i in range(260):
                        archive.writestr(f"xl/worksheets/sheet{i}.xml", b"<sheet/>")
                for name in source.namelist():
                    archive.writestr(name, source.read(name))
            data = out.getvalue()
            self.assertEqual(carve(data, "xlsx"), [(0, len(data), "footer-validated")])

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
