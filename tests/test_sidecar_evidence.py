import unittest


class EvidenceTests(unittest.TestCase):

    def test_metadata_needs_an_unambiguous_image(self):
        import tempfile
        from pathlib import Path

        from rapidtriage.core.ocr_queue.sidecars import load_ocr_sidecar_with_metadata

        with tempfile.TemporaryDirectory() as d:
            image = Path(d) / "scan.png"
            image.touch()
            image.with_suffix(".jpg").touch()
            image.with_suffix(".png.ocr.txt").write_text("종결")
            image.with_suffix(".ocr.json").write_text('{"language":"en"}')
            self.assertEqual(load_ocr_sidecar_with_metadata(image)["metadata"], {})

    def test_metadata_bom_and_unreadable_candidate(self):
        import tempfile
        from pathlib import Path

        from rapidtriage.core.ocr_queue.sidecars import load_ocr_metadata

        with tempfile.TemporaryDirectory() as d:
            image = Path(d) / "scan.png"
            image.with_suffix(".png.ocr.txt.json").write_bytes(b"\xff")
            image.with_suffix(".png.ocr.json").write_bytes('{"language":"ko"}'.encode("utf-16"))
            self.assertEqual(load_ocr_metadata(image, image.with_suffix(".png.ocr.txt"))["language"], "ko")

    def test_queue_and_review_skip_blank_candidates_and_decode_bom(self):
        import tempfile
        from pathlib import Path

        from rapidtriage.artifacts.media.image_review import (
            build_ocr_and_classifier_validation,
        )
        from rapidtriage.core.ocr_queue.queue import build_ocr_queue_item

        with tempfile.TemporaryDirectory() as d:
            image = Path(d) / "scan.png"
            image.touch()
            image.with_suffix(".png.ocr.txt").write_text("  ")
            image.with_suffix(".ocr.txt").write_bytes("보류".encode("utf-16"))
            image.with_suffix(".png.translation.txt").write_bytes(b"")
            image.with_suffix(".png.en.txt").write_bytes("Pending".encode("utf-32"))
            queue = build_ocr_queue_item(image, previous_by_path={}, retry_failures=False)
            review = build_ocr_and_classifier_validation(image)
            self.assertEqual(queue["sidecar"]["text"], "보류")
            self.assertEqual(review["ocr_sidecar"]["language_hint"], "ko")
            for item in (queue, review):
                self.assertEqual(item["translation_sidecar"]["text"], "Pending")
                self.assertEqual(item["translation_sidecar"]["source_language"], "ko")
                self.assertEqual(item["translation_sidecar"]["target_language"], "en")
                self.assertEqual(len(item["sidecar_warnings"]), 2)
