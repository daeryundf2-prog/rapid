"""Console image decoding on a web-only install: Pillow in the [web] extra, 썸네일 꺼짐 without it.

The web-only install has no OpenCV, so media.cv2 is the PillowCv2Compat shim; these tests pin
that shape with patches instead of uninstalling packages.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from rapidtriage.api.app.image import build_image_preview
from rapidtriage.api.app.thumbnail import render_thumbnail_jpeg
from rapidtriage.artifacts import media
from rapidtriage.artifacts.media import PillowCv2Compat, build_image_record
from rapidtriage.core.doctor import OK, WARN, check_thumbnail_support

try:
    from PIL import Image
except ModuleNotFoundError:
    Image = None  # type: ignore[assignment]

OFF_LABEL = "썸네일 꺼짐(Pillow 없음)"
# A PIL import while these are None raises ModuleNotFoundError, as on an install without Pillow.
NO_PILLOW = {"PIL": None, "PIL.Image": None}


@unittest.skipIf(Image is None, "Pillow is required (it ships in the web and test extras)")
class WebOnlyImageDecodingTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.photo = Path(temp.name) / "photo.jpg"
        Image.new("RGB", (40, 20), (200, 40, 40)).save(self.photo, format="JPEG")

    def test_preview_decodes_with_pillow_installed_after_the_server_started(self) -> None:
        # media.py was imported without Pillow (Image=None); Pillow is importable now. The thumbnail
        # endpoint imports Pillow per request and answered 200 while the preview still said
        # decoded=false until a restart.
        with patch.object(media, "cv2", PillowCv2Compat()), patch.object(media, "Image", None):
            self.assertTrue(render_thumbnail_jpeg(self.photo, 16))
            preview = build_image_preview(self.photo, image_url="/x")
        image = preview["image"]
        self.assertTrue(image["decoded"], image.get("error"))
        self.assertEqual((image["width"], image["height"]), (40, 20))
        self.assertEqual(preview["viewer_metadata"]["preview_status"], "available")

    def test_without_any_decoder_the_image_is_metadata_only_and_says_thumbnails_are_off(self) -> None:
        with patch.object(media, "cv2", PillowCv2Compat()), patch.object(media, "Image", None), patch.dict(
            sys.modules, NO_PILLOW
        ):
            record = build_image_record(self.photo)
            preview = build_image_preview(self.photo, image_url="/x")
        details = record.details
        # Not "unreadable" and not "possibly damaged": the server simply has no decoder.
        self.assertEqual(record.artifact_type, "media-image")
        self.assertFalse(details["decoded"])
        self.assertEqual(details["decode_status"], "decoder-unavailable")
        self.assertEqual(details["coverage_status"], "container-metadata-only")
        self.assertIn(OFF_LABEL, str(details["decode_reason"]))
        self.assertNotIn("손상·절단 가능성", str(details["decode_reason"]))
        # Hashes come from the bytes, never from a decoder.
        self.assertEqual(len(str(details["hashes"]["sha256"])), 64)
        self.assertEqual(preview["image"]["decode_status"], "decoder-unavailable")

    def test_a_corrupt_image_with_a_decoder_is_still_decode_failed(self) -> None:
        broken = self.photo.with_name("broken.jpg")
        broken.write_bytes(self.photo.read_bytes()[:40])
        with patch.object(media, "cv2", PillowCv2Compat()):
            record = build_image_record(broken)
        self.assertEqual(record.details["decode_status"], "decode-failed")
        self.assertEqual(record.artifact_type, "media-image-unreadable")

    def test_thumbnail_endpoint_without_pillow_answers_503_thumbnails_off(self) -> None:
        with patch.dict(sys.modules, NO_PILLOW), self.assertRaises(HTTPException) as raised:
            render_thumbnail_jpeg(self.photo, 64)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn(OFF_LABEL, str(raised.exception.detail))
        self.assertIn("rapidtriage[web]", str(raised.exception.detail))


class DoctorThumbnailCheckTests(unittest.TestCase):
    def test_doctor_warns_thumbnails_off_without_pillow(self) -> None:
        with patch.dict(sys.modules, NO_PILLOW):
            check = check_thumbnail_support().to_dict()
        self.assertEqual(check["status"], WARN)
        self.assertEqual(check["category"], "web")
        self.assertTrue(str(check["summary"]).startswith(OFF_LABEL))
        self.assertIn("rapidtriage[web]", str(check["remediation"]))

    @unittest.skipIf(Image is None, "Pillow is required")
    def test_doctor_reports_thumbnails_on_with_pillow(self) -> None:
        check = check_thumbnail_support().to_dict()
        self.assertEqual(check["status"], OK)
        self.assertTrue(check["details"]["version"])


if __name__ == "__main__":
    unittest.main()
