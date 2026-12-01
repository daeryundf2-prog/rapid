"""Media colour signatures preserve grayscale intensity in every supported sample representation (#128)."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st
from PIL import Image

from rapidtriage.artifacts import media


def quadrant_samples(values):
    return [values[(y // 4) * 2 + x // 4] for y in range(8) for x in range(8)]


class GrayscaleProperties(unittest.TestCase):
    @settings(max_examples=20, derandomize=True, database=None, deadline=None)
    @given(values=st.lists(st.integers(0, 255), min_size=4, max_size=4))
    def test_grayscale_signature_keeps_each_quadrants_rgb_intensity(self, values):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eight.png"
            Image.frombytes("L", (8, 8), bytes(quadrant_samples(values))).save(path)
            signature = media.build_image_record(path).details["color_signature"]
        self.assertEqual(signature, "".join(f"{level:02x}" * 3 for level in values))

    @unittest.skipUnless(
        hasattr(media, "pillow_8bit_gray"), "PR #128 scales 16-bit grayscale before Pillow conversion"
    )
    @settings(max_examples=24, derandomize=True, database=None, deadline=None)
    @given(values=st.lists(st.integers(0, 65535), min_size=4, max_size=4))
    def test_16bit_grayscale_preserves_quadrants_across_decoders_and_byte_orders(self, values):
        scaled = [round(value / 257) for value in values]
        for mode, order in (("I;16", "little"), ("I;16L", "little"), ("I;16B", "big"), ("I;16N", sys.byteorder)):
            encoded = b"".join(value.to_bytes(2, order) for value in values)
            image = Image.frombytes(mode, (4, 1), encoded)
            self.assertEqual(media.pillow_8bit_gray(image).tobytes(), bytes(scaled), mode)
        # Older Pillow decoders identify 16-bit PNGs as 32-bit I.
        legacy = Image.new("I", (4, 1))
        legacy.putdata(values)
        legacy.format = "PNG"
        self.assertEqual(media.pillow_8bit_gray(legacy).tobytes(), bytes(scaled))

        signature = "".join(f"{level:02x}" * 3 for level in scaled)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sixteen.png"
            raw = b"".join(value.to_bytes(2, "little") for value in quadrant_samples(values))
            Image.frombytes("I;16", (8, 8), raw).save(path)
            image, error = media.pillow_decode_as_bgr(path)
            self.assertEqual(error, "")
            self.assertEqual(media.color_signature(image), signature)
            with patch.object(media, "cv2", media.PillowCv2Compat()):
                self.assertEqual(media.build_image_record(path).details["color_signature"], signature)
