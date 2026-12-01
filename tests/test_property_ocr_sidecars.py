"""OCR sidecar attribution for a single image and for colliding stems (PR #165)."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts import media
from rapidtriage.core.ocr_queue import build_ocr_queue


class OcrSidecarProperties(unittest.TestCase):
    @settings(max_examples=20, derandomize=True, database=None)
    @given(
        stem=st.sampled_from(["frame", "clip.01", "자료"]),
        suffix=st.sampled_from([".ocr.txt", ".txt", ".vtt", ".srt"]),
        ext=st.sampled_from([".png", ".JPEG", ".tif"]),
        exact=st.booleans(),
    )
    def test_an_exact_sidecar_wins_over_a_unique_stem(self, stem, suffix, ext, exact):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            image = root / (stem + ext)
            image.write_bytes(b"synthetic input")
            (root / (stem + ".hocr")).write_bytes(b"unrelated output")
            expected = root / (stem + suffix)
            expected.write_text("stem text", encoding="utf-8")
            if exact:
                expected = root / (image.name + ".ocr.txt")
                expected.write_text("exact text", encoding="utf-8")
            item, = build_ocr_queue(root)["items"]
            self.assertEqual(item["status"], "sidecar-imported")
            self.assertEqual(Path(item["sidecar"]["path"]), expected.resolve())
            self.assertEqual(item["sidecar"]["sha256"], hashlib.sha256(expected.read_bytes()).hexdigest())

    @unittest.skipUnless(hasattr(media, "stem_shared_with_sibling"), "PR #165 adds ambiguous-stem detection")
    @settings(max_examples=20, derandomize=True, database=None)
    @given(
        extensions=st.lists(st.sampled_from([".png", ".JPEG", ".tif", ".bmp"]), min_size=2, unique=True),
        suffix=st.sampled_from([".ocr.txt", ".txt", ".vtt", ".srt"]),
        exact=st.sets(st.sampled_from([".png", ".JPEG", ".tif", ".bmp"])),
    )
    def test_new_siblings_disqualify_only_stem_level_matches(self, extensions, suffix, exact):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shared = root / ("sample" + suffix)
            shared.write_text("ambiguous", encoding="utf-8")
            (root / ("sample" + extensions[0])).write_bytes(b"first")
            first, = build_ocr_queue(root)["items"]
            self.assertEqual(Path(first["sidecar"]["path"]), shared.resolve())

            expected = {}
            for ext in extensions:
                name = "sample" + ext
                (root / name).write_bytes(b"image")
                expected[name] = None
                if ext in exact:
                    sidecar = root / (name + ".ocr.txt")
                    sidecar.write_text(name, encoding="utf-8")
                    expected[name] = str(sidecar.resolve())
            items = build_ocr_queue(root)["items"]
            actual = {item["source_name"]: item["sidecar"].get("path") for item in items}
            self.assertEqual(actual, expected)
