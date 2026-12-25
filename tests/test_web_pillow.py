"""Console image decoding on a web-only install: Pillow in the [web] extra, 썸네일 꺼짐 without it.

The web-only install has no OpenCV, so media.cv2 is the PillowCv2Compat shim; these tests pin
that shape with patches instead of uninstalling packages.
"""

from __future__ import annotations

import io
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException

from rapidtriage.api.app.image import build_image_preview
from rapidtriage.api.app.thumbnail import render_thumbnail_jpeg
from rapidtriage.artifacts import media
from rapidtriage.artifacts.media import PillowCv2Compat, build_image_record
from rapidtriage.core.archive_entry import entry_image_size, resolve_archive_entry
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
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "Image", None):
            self.assertTrue(render_thumbnail_jpeg(self.photo, 16))
            preview = build_image_preview(self.photo, image_url="/x")
        image = preview["image"]
        self.assertTrue(image["decoded"], image.get("error"))
        self.assertEqual((image["width"], image["height"]), (40, 20))
        self.assertEqual(preview["viewer_metadata"]["preview_status"], "available")
        # WHY: The evidence profile must verify the header even when Pillow was unavailable at startup.
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "Image", None):
            record = build_image_record(self.photo, media_hash_profile="evidence")
        self.assertTrue(record.details["decoded"], record.details.get("decode_reason"))
        self.assertNotIn("perceptual_hash_status", record.details)

    def test_without_any_decoder_the_image_is_metadata_only_and_says_thumbnails_are_off(self) -> None:
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "Image", None), patch.dict(
            sys.modules, NO_PILLOW
        ):
            record = build_image_record(self.photo)
            preview = build_image_preview(self.photo, image_url="/x")
        details = record.details
        # Not "unreadable": the server simply has no decoder — and integrity is unknown, not "undamaged".
        self.assertEqual(record.artifact_type, "media-image")
        self.assertFalse(details["decoded"])
        self.assertEqual(details["decode_status"], "decoder-unavailable")
        self.assertEqual(details["coverage_status"], "container-metadata-only")
        self.assertIn(OFF_LABEL, str(details["decode_reason"]))
        self.assertNotIn("손상·절단 가능성", str(details["decode_reason"]))
        self.assertIn("픽셀 무결성(손상 여부)은 검사하지 않았습니다", str(details["decode_reason"]))
        self.assertNotIn("무관", str(details["decode_reason"]))
        # Hashes come from the bytes, never from a decoder.
        self.assertEqual(len(str(details["hashes"]["sha256"])), 64)
        self.assertEqual(preview["image"]["decode_status"], "decoder-unavailable")

    def test_a_corrupt_image_with_a_decoder_is_still_decode_failed(self) -> None:
        broken = self.photo.with_name("broken.jpg")
        broken.write_bytes(self.photo.read_bytes()[:40])
        with patch.object(media.pixels, "cv2", PillowCv2Compat()):
            record = build_image_record(broken)
        self.assertEqual(record.details["decode_status"], "decode-failed")
        self.assertEqual(record.artifact_type, "media-image-unreadable")

    def test_thumbnail_endpoint_without_pillow_answers_503_thumbnails_off(self) -> None:
        with patch.dict(sys.modules, NO_PILLOW), self.assertRaises(HTTPException) as raised:
            render_thumbnail_jpeg(self.photo, 64)
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn(OFF_LABEL, str(raised.exception.detail))
        self.assertIn("rapidtriage[web]", str(raised.exception.detail))

    def test_without_a_decoder_a_truncated_container_stays_unreadable_and_says_why(self) -> None:
        # Review #116 P2-a: the structure scan's finding is not hidden behind "no decoder".
        truncated = self.photo.with_name("trunc.jpg")
        truncated.write_bytes(self.photo.read_bytes()[:-2])  # EOI removed
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "Image", None), patch.dict(
            sys.modules, NO_PILLOW
        ):
            record = build_image_record(truncated)
        details = record.details
        self.assertEqual(details["decode_status"], "decoder-unavailable")
        self.assertEqual(record.artifact_type, "media-image-unreadable")
        self.assertIn("컨테이너 구조 검사: eoi-missing", str(details["decode_reason"]))

    def test_one_decompression_bomb_does_not_drop_the_other_media_records(self) -> None:
        # Review #116 P1: a DecompressionBombError from the EXIF fallback stopped the whole collector.
        root = self.photo.parent
        Image.new("L", (100, 100)).save(root / "bomb.png")  # 10,000 px > 2 × the patched 1,000
        Image.new("RGB", (20, 20)).save(root / "small.png")
        for profile, status in (("full", "decoder-pixel-limit"), ("evidence", "skipped-too-large")):
            with self.subTest(profile=profile), patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(
                Image, "MAX_IMAGE_PIXELS", 1000
            ):
                records = list(media.MediaImageProvider(profile).collect(root))
                by_name = {Path(record.path).name: record for record in records}
                self.assertEqual(set(by_name), {"photo.jpg", "bomb.png", "small.png"})
                self.assertEqual(by_name["bomb.png"].details["decode_status"], status)
                self.assertEqual(by_name["bomb.png"].artifact_type, "media-image")
                # Re-review P3: the size still comes from the header, even past Pillow's bomb check.
                bomb = by_name["bomb.png"].details
                self.assertEqual((bomb["width"], bomb["height"]), (100, 100))
                self.assertTrue(by_name["small.png"].details["decoded"])

    def test_images_over_the_pixel_ceiling_are_not_decoded(self) -> None:
        # Review #116 P2-b: a small file with a huge canvas cost ~1.5 GB per decode.
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "IMAGE_MAX_PIXELS", 100):
            record = build_image_record(self.photo)
        details = record.details
        self.assertFalse(details["decoded"])
        self.assertEqual(details["decode_status"], "decoder-pixel-limit")
        self.assertEqual(details["coverage_status"], "container-metadata-only")
        self.assertIn("40×20", str(details["decode_reason"]))
        self.assertEqual(len(str(details["hashes"]["sha256"])), 64)
        self.assertEqual((details["width"], details["height"], details["dimension_source"]), (40, 20, "image-header"))

    def test_png_exif_fallback_does_not_decode_pixels_over_the_ceiling(self) -> None:
        # Re-review P2: PNG getexif() loads the whole canvas when eXIf is not ahead of the pixels.
        from PIL import PngImagePlugin

        png = self.photo.with_name("wide.png")
        Image.new("RGBA", (40, 20)).save(png)
        real_load = PngImagePlugin.PngImageFile.load
        with patch.object(media.pixels, "IMAGE_MAX_PIXELS", 100), patch.object(
            PngImagePlugin.PngImageFile, "load", autospec=True, side_effect=real_load
        ) as load:
            self.assertIsNone(media.pillow_exif_gps_profile(png))
        self.assertEqual(load.call_count, 0)

    def test_webp_sizes_come_from_the_riff_header(self) -> None:
        # Re-review 2 P2: VP8 (lossy), VP8L (lossless) and VP8X (lossy + alpha) read without Pillow.
        from rapidtriage.core.image_io import webp_size_from_prefix

        cases = {
            "lossy.webp": (Image.new("RGB", (37, 23), (9, 90, 200)), {"quality": 60}),
            "lossless.webp": (Image.new("RGB", (37, 23), (9, 90, 200)), {"lossless": True}),
            "alpha.webp": (Image.new("RGBA", (37, 23), (9, 90, 200, 128)), {"quality": 60}),
        }
        chunks = set()
        for name, (image, options) in cases.items():
            path = self.photo.with_name(name)
            image.save(path, format="WEBP", **options)
            chunks.add(path.read_bytes()[12:16])
            self.assertEqual(webp_size_from_prefix(path.read_bytes()[:30]), (37, 23), name)
        self.assertEqual(chunks, {b"VP8 ", b"VP8L", b"VP8X"})
        self.assertIsNone(webp_size_from_prefix(self.photo.read_bytes()[:30]))

    def test_a_webp_over_the_ceiling_is_never_opened_by_pillow(self) -> None:
        # Re-review 2 P2: Pillow's WebP opener commits the W×H×4 canvas (3 KB 9000×9000 → ~650 MB).
        from PIL import WebPImagePlugin

        from rapidtriage.api.app import thumbnail

        webp = self.photo.with_name("wide.webp")
        Image.new("RGB", (40, 20)).save(webp, format="WEBP", lossless=True)
        real_open = WebPImagePlugin.WebPImageFile._open
        with patch.object(media.pixels, "cv2", PillowCv2Compat()), patch.object(media.pixels, "IMAGE_MAX_PIXELS", 100), patch.object(
            thumbnail, "THUMBNAIL_MAX_PIXELS", 100
        ), patch.object(WebPImagePlugin.WebPImageFile, "_open", autospec=True, side_effect=real_open) as opened:
            details = build_image_record(webp).details
            with self.assertRaises(HTTPException) as raised:
                render_thumbnail_jpeg(webp, 64)
        self.assertEqual(opened.call_count, 0)
        self.assertEqual(details["decode_status"], "decoder-pixel-limit")
        self.assertEqual((details["width"], details["height"]), (40, 20))
        self.assertEqual(raised.exception.status_code, 413)

    def test_a_renamed_non_decodable_format_is_refused(self) -> None:
        # Review #116 P3: Image.open is limited to the formats Rapid decodes.
        renamed = self.photo.with_name("renamed.jpg")
        Image.new("1", (8, 8)).save(renamed, format="XBM")
        with self.assertRaises(HTTPException) as raised:
            render_thumbnail_jpeg(renamed, 64)
        self.assertEqual(raised.exception.status_code, 415)

    def test_a_photo_recovered_without_its_end_still_has_a_thumbnail(self) -> None:
        buffer = io.BytesIO()
        Image.linear_gradient("L").resize((800, 600)).convert("RGB").save(buffer, "JPEG", quality=95)
        path = self.photo.parent / "cut.jpg"
        path.write_bytes(buffer.getvalue()[: len(buffer.getvalue()) // 2])
        with Image.open(io.BytesIO(render_thumbnail_jpeg(path, 160))) as thumb:
            self.assertEqual(thumb.size, (160, 120))
            self.assertLess(thumb.getpixel((80, 2))[0], 20)
        path.write_bytes(buffer.getvalue()[:20])
        with self.assertRaises(HTTPException) as raised:
            render_thumbnail_jpeg(path, 160)
        self.assertEqual(raised.exception.status_code, 415)

    def test_a_16_bit_grey_picture_is_not_a_white_thumbnail(self) -> None:
        samples = b"".join((x * 257).to_bytes(2, "little") for _y in range(64) for x in range(256))
        path = self.photo.parent / "scan.png"
        Image.frombytes("I;16", (256, 64), samples).save(path)
        with Image.open(io.BytesIO(render_thumbnail_jpeg(path, 256))) as thumb:
            shades = [thumb.getpixel((x, 32))[0] for x in (16, 128, 240)]
        for shade, expected in zip(shades, (16, 128, 240)):
            self.assertAlmostEqual(shade, expected, delta=4)

    def test_archived_webp_size_and_thumbnail_check_the_header_before_open(self) -> None:
        payload = io.BytesIO()
        Image.new("RGB", (40, 20)).save(payload, format="WEBP", lossless=True)
        archive_path = self.photo.with_name("images.zip")
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("image.webp", payload.getvalue())
        entry = resolve_archive_entry(archive_path, "image.webp")

        with patch.object(Image, "MAX_IMAGE_PIXELS", 500), patch.object(Image, "open", wraps=Image.open) as opened:
            self.assertEqual(entry_image_size(entry), {"width": 40, "height": 20})
            with self.assertRaises(HTTPException) as raised:
                render_thumbnail_jpeg(entry, 16)
            self.assertEqual(raised.exception.status_code, 413)
            opened.assert_not_called()
        jpeg = render_thumbnail_jpeg(entry, 16)
        with Image.open(io.BytesIO(jpeg)) as thumb:
            self.assertEqual((thumb.format, thumb.size), ("JPEG", (16, 8)))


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
