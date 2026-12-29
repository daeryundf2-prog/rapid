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
