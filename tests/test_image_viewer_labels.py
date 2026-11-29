"""메이린 adversarial review ④ (2026-11-29): an equal pHash is not a duplicate.

A blue and a red copy of one gradient share the brightness-only pHash; the derived colour
signature tells them apart, and the similar-media endpoint labels every pHash match with it.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.media_similar import MediaEntry, MediaIndex, similar_media
from rapidtriage.artifacts import media
from rapidtriage.core.image_color import colors_agree, parse_color_signature

try:
    from PIL import Image
except ModuleNotFoundError:
    Image = None  # type: ignore[assignment]


def gradient(path: Path, size: int, channel: int) -> Path:
    image = Image.new("RGB", (size, size))
    pixels = image.load()
    for x in range(size):
        for y in range(size):
            colour = [0, 0, 0]
            colour[channel] = min(255, x * 256 // size)
            pixels[x, y] = tuple(colour)
    image.save(path)
    return path


@unittest.skipIf(Image is None, "Pillow is required")
class ColourSignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.blue = gradient(root / "blue.png", 64, 2)
        self.red = gradient(root / "red.png", 32, 0)
        self.red_big = gradient(root / "red-big.png", 64, 0)

    def details(self, path: Path) -> dict[str, object]:
        return media.build_image_record(path).details

    def test_opposite_colours_share_the_phash_but_not_the_colour_signature(self) -> None:
        blue, red = self.details(self.blue), self.details(self.red)
        self.assertEqual(blue["perceptual_hash"], red["perceptual_hash"])
        self.assertEqual(blue["similarity_bucket"], red["similarity_bucket"])
        self.assertFalse(colors_agree(str(blue["color_signature"]), str(red["color_signature"])))
        # A resized copy keeps its colours.
        self.assertTrue(colors_agree(str(red["color_signature"]), str(self.details(self.red_big)["color_signature"])))

    def test_signature_is_the_same_through_the_pillow_shim(self) -> None:
        opencv = self.details(self.blue)["color_signature"]
        with patch.object(media, "cv2", media.PillowCv2Compat()):
            pillow = self.details(self.blue)["color_signature"]
        self.assertEqual(opencv, pillow)
        self.assertEqual(len(str(pillow)), 24)


class SimilarMediaLabelTests(unittest.TestCase):
    BLUE = "00003e0000be00003e0000be"
    RED = "3c0000bc00003c0000bc0000"

    def similar(self, ref_color: str, other_color: str, *, same_sha: bool = False) -> dict[str, object]:
        ref = MediaEntry(0, "C:/a/blue.png", "media-image", 0x0F0F0F0F0F0F0F0F, "a" * 64, "", "", ref_color)
        other = MediaEntry(
            1, "C:/b/red.png", "media-image", 0x0F0F0F0F0F0F0F0F, "a" * 64 if same_sha else "b" * 64, "", "", other_color
        )
        index = MediaIndex(key=("r",), entries=[ref, other], with_phash=2)
        return similar_media(index, ref, max_distance=8, limit=10)["items"][0]

    def test_equal_phash_with_opposite_colours_is_not_a_match(self) -> None:
        item = self.similar(self.BLUE, self.RED)
        self.assertEqual(item["distance"], 0)
        self.assertIs(item["color_match"], False)
        self.assertEqual(item["similarity"], "phash-color-differs")

    def test_labels_for_agreeing_unknown_and_identical(self) -> None:
        self.assertEqual(self.similar(self.RED, self.RED)["similarity"], "phash-and-color")
        unknown = self.similar(self.BLUE, "")
        self.assertIsNone(unknown["color_match"])
        self.assertEqual(unknown["similarity"], "phash-only")
        self.assertEqual(self.similar(self.BLUE, self.RED, same_sha=True)["similarity"], "same-hash")

    def test_malformed_signatures_read_as_unknown(self) -> None:
        self.assertEqual(parse_color_signature("zz" * 12), "")
        self.assertEqual(parse_color_signature(self.BLUE.upper()), self.BLUE)
        self.assertIsNone(colors_agree(parse_color_signature(None), self.BLUE))


if __name__ == "__main__":
    unittest.main()
