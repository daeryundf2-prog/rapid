"""메이린 adversarial review ④ (2026-11-29): an equal pHash is not a duplicate.

A blue and a red copy of one gradient share the brightness-only pHash; the derived colour
signature tells them apart, and the similar-media endpoint labels every pHash match with it.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app.media_similar import MediaEntry, MediaIndex, similar_media
from rapidtriage.artifacts import media
from rapidtriage.core.image_color import colors_agree, parse_color_signature
from rapidtriage.core.triage_rules.engine import (
    FLAGS_FILE_NAME,
    TriageInputs,
    run_triage_flags,
)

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
        with patch.object(media.pixels, "cv2", media.PillowCv2Compat()):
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


class PhashFlagEvidenceTests(unittest.TestCase):
    """#117 review P1-b: a pHash pair is never dropped on colour; the colour reading is evidence."""

    def color_checks(self, signatures: dict[str, str]) -> dict[str, str]:
        rows = []
        for index, (name, signature) in enumerate(signatures.items()):
            path = f"C:\\Users\\a\\folder{index}\\{name}"
            details = {"source_path": path, "perceptual_hash": "c3a5f00f1e2d3c4b", "width": 800, "height": 600}
            if signature:
                details["color_signature"] = signature
            rows.append({"artifact_type": "media-image", "path": path, "details": details})
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            payload = root / "artifacts_media-image.json"
            payload.write_text(json.dumps({"artifacts": rows, "record_count": len(rows)}), encoding="utf-8")
            run_triage_flags(TriageInputs(output_dir=root, artifact_payloads={"media-image": payload}), root / "out", source_label="test")
            found: dict[str, str] = {}
            for line in (root / "out" / FLAGS_FILE_NAME).read_text(encoding="utf-8").splitlines():
                entry = json.loads(line)
                for flag in entry["flags"]:
                    if flag["id"] == "media.phash_dup_cross_folder":
                        found[list(signatures)[entry["record_index"]]] = str(flag["evidence"]["color_check"])
        return found

    def test_a_greyscale_copy_stays_flagged_and_says_the_colours_differ(self) -> None:
        grey = "5a5a5a5a5a5a5a5a5a5a5a5a"
        colour = "c04020" * 4
        checks = self.color_checks({"orig.jpg": colour, "grey.jpg": grey})
        self.assertEqual(set(checks), {"orig.jpg", "grey.jpg"})
        self.assertTrue(checks["grey.jpg"].startswith("색 분포 다름"))
        self.assertIn("검증 필요", checks["grey.jpg"])

    def test_agreeing_or_unknown_colours_still_read_as_needing_review(self) -> None:
        page = "f8f8f8f8f8f8f8f8f8f8f8f8"
        same = self.color_checks({"docA.png": page, "docB.png": page})
        self.assertTrue(all(text.startswith("색 분포 일치") and "검증 필요" in text for text in same.values()))
        unknown = self.color_checks({"old1.jpg": "", "old2.jpg": ""})
        self.assertEqual(set(unknown.values()), {"색 미비교(pHash만, 검증 필요)"})


if __name__ == "__main__":
    unittest.main()
