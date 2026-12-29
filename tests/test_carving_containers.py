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
