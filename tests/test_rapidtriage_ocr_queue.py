from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.cli import build_parser, main
from rapidtriage.core.ocr_queue import (
    build_ocr_queue,
)


class RapidTriageOcrQueueTests(unittest.TestCase):
    def test_parser_exposes_ocr_queue_command(self) -> None:
        commands = build_parser()._subparsers._group_actions[0].choices

        self.assertIn("ocr-queue", commands)
        self.assertIn("--retry-failures", commands["ocr-queue"].format_help())

    def test_build_ocr_queue_imports_sidecars_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            image_path = root / "screen.png"
            image_path.write_bytes(b"\x89PNG\r\n\x1a\nfake")
            image_path.with_name("screen.ocr.txt").write_text("한글 OCR password", encoding="utf-8")
            image_path.with_name("screen.ocr.json").write_text(
                json.dumps({"language": "ko+en", "confidence": 0.91, "engine": "external"}),
                encoding="utf-8",
            )
            image_path.with_name("screen.translation.txt").write_text("Korean OCR password", encoding="utf-8")

            payload = build_ocr_queue(root)

            self.assertEqual(payload["command"], "ocr-queue")
            self.assertEqual(payload["summary"]["candidate_count"], 1)
            self.assertEqual(payload["summary"]["sidecar_imported_count"], 1)
            item = payload["items"][0]
            self.assertEqual(item["status"], "sidecar-imported")
            self.assertEqual(item["language_hint"], "ko+en")
            self.assertAlmostEqual(item["confidence"], 0.91)
            self.assertEqual(item["sidecar"]["metadata"]["engine"], "external")
            self.assertEqual(item["translation_status"], "sidecar-imported")
            self.assertEqual(item["translation_sidecar"]["target_language"], "en")
            self.assertTrue(item["quality_metrics"]["korean_text_present"])

    def test_ocr_queue_never_gives_one_stem_sidecar_to_two_images(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "solo.png").write_bytes(b"png")
            (root / "solo.hocr").write_bytes(b"x")  # not an image: no ambiguity
            (root / "solo.txt").write_text("solo text", encoding="utf-8")
            for name in ("sample.png", "sample.jpg"):
                (root / name).write_bytes(b"img")
            (root / "sample.txt").write_text("Synthetic inventory note", encoding="utf-8")
            (root / "sample.jpg.ocr.txt").write_text("jpg ocr", encoding="utf-8")

            items = {Path(str(item["source_path"])).name: item for item in build_ocr_queue(root)["items"]}

            self.assertEqual(items["solo.png"]["status"], "sidecar-imported")
            self.assertEqual(items["sample.jpg"]["status"], "sidecar-imported")
            self.assertEqual(items["sample.jpg"]["sidecar"]["text"], "jpg ocr")
            self.assertNotEqual(items["sample.png"]["status"], "sidecar-imported")

    def test_ocr_queue_cli_writes_json_and_requeues_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            image_path = root / "failed.jpg"
            image_path.write_bytes(b"\xff\xd8fake\xff\xd9")
            previous = root / "previous.json"
            previous.write_text(
                json.dumps(
                    {
                        "items": [
                            {
                                "source_path": str(image_path.resolve()),
                                "status": "failed",
                                "attempt_count": 1,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            output = root / "queue.json"

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "ocr-queue",
                        str(root),
                        "--previous",
                        str(previous),
                        "--retry-failures",
                        "--output",
                        str(output),
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertTrue(output.is_file())
            self.assertEqual(payload["summary"]["failed_retry_queued_count"], 1)
            self.assertEqual(payload["items"][0]["status"], "failed-retry-queued")
            self.assertEqual(payload["items"][0]["attempt_count"], 2)

if __name__ == "__main__":
    unittest.main()
