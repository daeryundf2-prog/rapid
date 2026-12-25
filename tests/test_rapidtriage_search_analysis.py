from __future__ import annotations

import json
import random
import re
import struct
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from rapidtriage.core.keyword_packs import resolve_keyword_packs
from rapidtriage.core.search import (
    SearchError,
    filter_matches,
    run_unified_search,
    search_docs,
    search_ocr,
)
from rapidtriage.core.search.matching import _nearest_distance
from rapidtriage.core.search_index.regex_guard import GuardedRegex


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


class RapidTriageUnifiedSearchTests(unittest.TestCase):
    def make_matches(self) -> list[dict[str, object]]:
        return [
            {
                "source": "documents",
                "kind": "txt",
                "path": "/cases/CASE-1/notes/passwords.txt",
                "title": "passwords.txt",
                "matched_keywords": ["password"],
                "preview": "alice@example.com reset password at https://example.com/reset",
                "pointer": "/results/0",
                "metadata": {
                    "modified_at": "2026-04-25T01:02:03+00:00",
                    "details": {"user": "alice", "contact_name": "Alice Example"},
                },
            },
            {
                "source": "web",
                "kind": "browser",
                "path": "/cases/CASE-1/Chrome/History",
                "title": "Chrome visit",
                "matched_keywords": ["password"],
                "preview": "Visited https://example.com/reset from 203.0.113.10",
                "pointer": "/artifacts/0",
                "metadata": {"details": {"visited_at": "2026-04-25T01:05:00+00:00"}},
            },
            {
                "source": "web",
                "kind": "browser",
                "path": "/cases/CASE-1/Chrome/History",
                "title": "Chrome visit",
                "matched_keywords": ["password"],
                "preview": "Visited https://example.com/reset from 203.0.113.10",
                "pointer": "/artifacts/1",
                "metadata": {"details": {"visited_at": "2026-04-25T01:05:00+00:00"}},
            },
            {
                "source": "timeline",
                "kind": "eventlog-security",
                "path": "/cases/CASE-1/Security.evtx",
                "title": "PowerShell command",
                "matched_keywords": ["powershell"],
                "preview": "PowerShell contacted https://evil.example.xyz/a",
                "pointer": "/events/0",
                "metadata": {"timestamp": "2026-04-25T01:10:00+00:00"},
            },
        ]

    def test_search_docs_surfaces_document_extraction_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            evidence_path = root / "broken.pdf"
            write_json(
                docs_path,
                {
                    "candidates": [{"path": str(evidence_path), "kind": "pdf"}],
                    "results": [{"path": str(evidence_path)}],
                },
            )

            with patch("rapidtriage.core.search.sources.extract_text", side_effect=OSError("cannot read pdf")):
                matches, errors = search_docs({"docs": str(docs_path)}, ["secret"], limit=10)

            self.assertEqual(matches, [])
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0]["path"], str(evidence_path))
            self.assertEqual(errors[0]["kind"], "pdf")
            self.assertIn("OSError: cannot read pdf", errors[0]["error"])

    def test_search_docs_uses_recorded_extraction_errors_as_partial_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            skipped_path = root / "huge.mbox"
            searchable_path = root / "notes.txt"
            searchable_path.write_text("secret remains searchable after skipped mailbox", encoding="utf-8")
            write_json(
                docs_path,
                {
                    "candidates": [
                        {"path": str(skipped_path), "kind": "mbox"},
                        {"path": str(searchable_path), "kind": "txt"},
                    ],
                    "results": [{"path": str(searchable_path)}],
                    "extraction_errors": [
                        {
                            "path": str(skipped_path),
                            "kind": "mbox",
                            "size": 9000000000,
                            "reason": "input-too-large",
                            "error_type": "TextExtractionTooLarge",
                            "message": "document extraction input is capped",
                            "recoverable": True,
                            "effect": "document-skipped-search-continues",
                        }
                    ],
                },
            )

            matches, errors = search_docs({"docs": str(docs_path)}, ["secret"], limit=10)

            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0]["path"], str(searchable_path))
            self.assertEqual(len(errors), 1)
            self.assertEqual(errors[0]["path"], str(skipped_path))
            self.assertEqual(errors[0]["reason"], "input-too-large")
            self.assertEqual(errors[0]["effect"], "document-skipped-search-continues")

    def test_filter_matches_fast_path_preserves_copy_semantics(self) -> None:
        matches = self.make_matches()

        filtered = filter_matches(matches, sources=set(), extensions=set(), path_fragment="")

        self.assertEqual(filtered, matches)
        self.assertIsNot(filtered[0], matches[0])

    def test_filter_matches_combines_source_extension_and_path_filters(self) -> None:
        matches = self.make_matches()

        filtered = filter_matches(matches, sources={"documents"}, extensions={".txt"}, path_fragment="notes")

        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["source"], "documents")
        self.assertEqual(filtered[0]["path"], "/cases/CASE-1/notes/passwords.txt")

    def test_filter_matches_path_fragment_is_case_insensitive(self) -> None:
        matches = self.make_matches()

        filtered = filter_matches(matches, sources=set(), extensions=set(), path_fragment="security.evtx")

        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0]["source"], "timeline")

    def test_run_unified_search_reports_document_error_counts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            summary_path = root / "summary.json"
            evidence_path = root / "broken.docx"
            write_json(
                docs_path,
                {
                    "candidates": [{"path": str(evidence_path), "kind": "docx"}],
                    "results": [{"path": str(evidence_path)}],
                },
            )
            write_json(summary_path, {"outputs": {"summary": str(summary_path), "docs": str(docs_path)}})

            with patch("rapidtriage.core.search.sources.extract_text", side_effect=ValueError("corrupt document")):
                payload = run_unified_search(summary_path, ["secret"])

            self.assertEqual(payload["summary"]["document_error_count"], 1)
            self.assertEqual(payload["documents"]["errors"][0]["kind"], "docx")
            self.assertIn("ValueError: corrupt document", payload["documents"]["errors"][0]["error"])

    def test_run_unified_search_reports_recorded_document_extraction_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            summary_path = root / "summary.json"
            skipped_path = root / "huge.pdf"
            write_json(
                docs_path,
                {
                    "candidates": [{"path": str(skipped_path), "kind": "pdf"}],
                    "results": [],
                    "extraction_errors": [
                        {
                            "path": str(skipped_path),
                            "kind": "pdf",
                            "size": 7000000000,
                            "reason": "input-too-large",
                            "error_type": "TextExtractionTooLarge",
                            "message": "document extraction input is capped",
                            "recoverable": True,
                            "effect": "document-skipped-search-continues",
                        }
                    ],
                },
            )
            write_json(summary_path, {"outputs": {"summary": str(summary_path), "docs": str(docs_path)}})

            payload = run_unified_search(summary_path, ["secret"])

            self.assertEqual(payload["summary"]["match_count"], 0)
            self.assertEqual(payload["summary"]["document_error_count"], 1)
            self.assertEqual(payload["documents"]["errors"][0]["reason"], "input-too-large")
            self.assertEqual(payload["documents"]["errors"][0]["effect"], "document-skipped-search-continues")

    def test_unified_search_uses_ocr_sidecars_without_requiring_ocr_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            image_path = root / "screen.png"
            sidecar_path = root / "screen.png.ocr.txt"
            files_path = root / "rapidtriage-files.json"
            summary_path = root / "rapidtriage-run-summary.json"
            image_path.write_bytes(b"\x89PNG\r\n\x1a\n")
            sidecar_path.write_text("invoice password visible in screenshot", encoding="utf-8")
            write_json(
                files_path,
                {
                    "command": "files",
                    "generated_at": "2026-04-25T00:00:00+00:00",
                    "root": str(root),
                    "filters": {},
                    "summary": {"candidate_count": 1},
                    "candidates": [
                        {
                            "path": str(image_path),
                            "name": image_path.name,
                            "extension": ".png",
                            "size": image_path.stat().st_size,
                            "modified_at": "2026-04-25T00:00:00+00:00",
                            "modified_epoch": 1777075200,
                            "categories": ["images"],
                            "reasons": {"categories": ["images"]},
                        }
                    ],
                },
            )
            write_json(
                summary_path,
                {
                    "command": "run",
                    "outputs": {
                        "summary": str(summary_path),
                        "files": str(files_path),
                    },
                },
            )

            payload = run_unified_search(summary_path, ["password"], include_ocr=True)

            self.assertEqual(payload["summary"]["match_count"], 1)
            self.assertEqual(payload["matches"][0]["source"], "ocr")
            self.assertEqual(payload["matches"][0]["metadata"]["ocr_source"], "sidecar")
            self.assertEqual(payload["matches"][0]["metadata"]["ocr_sidecar_path"], str(sidecar_path))

    def test_live_ocr_skips_images_it_cannot_size_or_that_exceed_the_pixel_limit(self) -> None:
        def png(width: int, height: int) -> bytes:
            def chunk(kind: bytes, data: bytes) -> bytes:
                return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

            header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
            return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff")) + chunk(b"IEND", b"")

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            small, huge = root / "small.png", root / "huge.png"
            small.write_bytes(png(1, 1))
            # WHY: the IHDR claims 9000×9000 (81M pixels > 64M); only one pixel of data bytes follows.
            huge.write_bytes(png(9000, 9000))
            # WHY: OpenCV picks its decoder by content bytes; a Radiance HDR renamed .jpg has no size header_pixel_size reads.
            radiance = root / "radiance.jpg"
            radiance.write_bytes(b"#?RADIANCE\nFORMAT=32-bit_rle_rgbe\n\n-Y 9000 +X 9000\n" + b"\x02\x02\x23\x28" * 4)
            files_path = root / "rapidtriage-files.json"
            write_json(files_path, {"candidates": [{"path": str(path)} for path in (small, huge, radiance)]})
            decoded: list[str] = []
            fake_cv2 = SimpleNamespace(imread=lambda path, *args: decoded.append(Path(path).name) or object())
            fake_tesseract = SimpleNamespace(get_tesseract_version=lambda: "5", image_to_string=lambda image: "password here")
            with patch.dict(sys.modules, {"cv2": fake_cv2, "pytesseract": fake_tesseract}):
                matches, errors = search_ocr({"files": str(files_path)}, ["password"], limit=10)

        self.assertEqual(decoded, ["small.png"])
        self.assertEqual([Path(str(match["path"])).name for match in matches], ["small.png"])
        self.assertEqual([Path(error["path"]).name for error in errors], ["huge.png", "radiance.jpg"])
        self.assertIn("9000×9000", errors[0]["error"])
        self.assertIn("형식", errors[1]["error"])

    def test_unified_search_supports_fuzzy_regex_proximity_and_keyword_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            summary_path = root / "rapidtriage-run-summary.json"
            evidence_path = root / "notes.txt"
            evidence_path.write_text("The passwrod note also says password near a token during PowerShell execution.", encoding="utf-8")
            write_json(
                docs_path,
                {
                    "command": "docs",
                    "generated_at": "2026-04-25T00:00:00+00:00",
                    "root": str(root),
                    "keywords": ["password"],
                    "summary": {"candidate_count": 1, "match_count": 1},
                    "manifest": {},
                    "candidates": [
                        {
                            "path": str(evidence_path),
                            "kind": "txt",
                            "size": evidence_path.stat().st_size,
                            "modified_at": "2026-04-25T00:00:00+00:00",
                        }
                    ],
                    "results": [],
                },
            )
            write_json(
                summary_path,
                {
                    "command": "run",
                    "outputs": {
                        "summary": str(summary_path),
                        "docs": str(docs_path),
                    },
                },
            )

            fuzzy = run_unified_search(
                summary_path,
                ["password", "token"],
                include_ocr=False,
                search_mode="fuzzy",
                fuzzy_distance=2,
                proximity_window=5,
            )
            regex = run_unified_search(summary_path, [r"PowerShell\s+execution"], include_ocr=False, search_mode="regex")
            packed = resolve_keyword_packs([], pack_names=["credentials"])

            self.assertEqual(fuzzy["summary"]["match_count"], 1)
            self.assertEqual(fuzzy["query_validation"][0]["query"], "password")
            self.assertEqual(fuzzy["matches"][0]["search_match"]["mode"], "fuzzy")
            self.assertTrue(fuzzy["matches"][0]["search_match"]["proximity"]["matched"])
            self.assertEqual(fuzzy["matches"][0]["search_result_id"], "search-hit-000001")
            # WHY: A docs.json candidate outside ``results`` is still a located source record (/candidates/0).
            self.assertEqual(fuzzy["matches"][0]["pointer"], "/candidates/0")
            self.assertEqual(regex["summary"]["match_count"], 1)
            self.assertEqual(regex["query_validation"][0]["valid"], True)
            invalid_regex = run_unified_search(summary_path, [r"PowerShell("], include_ocr=False, search_mode="regex")
            self.assertEqual(invalid_regex["summary"]["match_count"], 0)
            self.assertEqual(invalid_regex["query_validation"][0]["valid"], False)
            self.assertIn("invalid-regex-pattern-will-match-nothing", invalid_regex["query_validation"][0]["warnings"])
            self.assertIn("password", packed)


    def test_legacy_regex_search_rejects_catastrophic_patterns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            docs_path = root / "rapidtriage-docs.json"
            summary_path = root / "summary.json"
            evidence_path = root / "a.txt"
            evidence_path.write_text("a" * 18 + "! PowerShell", encoding="utf-8")
            write_json(docs_path, {"candidates": [{"path": str(evidence_path), "kind": "txt"}], "results": []})
            write_json(summary_path, {"outputs": {"summary": str(summary_path), "docs": str(docs_path)}})

            started = time.monotonic()
            with self.assertRaises(SearchError) as caught:
                run_unified_search(summary_path, [r"(a+)+$"], include_ocr=False, search_mode="regex")
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertIn("정규식이 너무 복잡합니다", str(caught.exception))
            benign = run_unified_search(summary_path, [r"power[s]hell"], include_ocr=False, search_mode="regex")
            self.assertEqual(benign["summary"]["match_count"], 1)

    def test_a_common_regex_keeps_the_time_limit_and_reports_unchecked_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            texts = {
                "long-run.txt": "A" * 300_000,
                "mail.txt": "word " * 20_000 + "kim@mail.example.com",
                "far.txt": "BEGIN" + " x" * 40_000 + "END",
            }
            for name, text in texts.items():
                (root / name).write_text(text, encoding="utf-8")
            docs_path = root / "docs.json"
            write_json(docs_path, {"candidates": [{"path": str(root / name), "kind": "txt"} for name in texts], "results": []})
            summary = {"output_dir": str(root), "outputs": {"docs": str(docs_path)}}

            def search(keywords: list[str], **options: object) -> tuple[dict, float]:
                started = time.monotonic()
                result = run_unified_search(summary, keywords, include_ocr=False, sources=["documents"], **options)
                return result, time.monotonic() - started

            result, elapsed = search([r"\w+@\w+\.example"], search_mode="regex", scan_budget_seconds=8)
            self.assertLess(elapsed, 8)
            self.assertEqual([match["title"] for match in result["matches"]], ["mail.txt"])
            self.assertTrue(result["truncated"])
            self.assertEqual(result["scanned"]["documents"]["unchecked_rows"], 1)
            self.assertFalse(result["scanned"]["documents"]["complete"])
            self.assertTrue(any("시간 제한" in warning for warning in result["warnings"]))
            result, _ = search([r"BEGIN[^~]+END"], search_mode="regex", scan_budget_seconds=8)
            self.assertEqual([match["title"] for match in result["matches"]], ["far.txt"])
            self.assertFalse(result["truncated"])

            (root / "far.txt").write_text("invoice transfer " * 20_000, encoding="utf-8")
            result, elapsed = search(["invoice", "transfer"], proximity_window=5, scan_budget_seconds=8)
            self.assertLess(elapsed, 8)
            self.assertEqual(result["matches"][0]["search_match"]["proximity"]["nearest_distance"], 1)

    def test_bounded_matching_agrees_with_the_regex_itself(self) -> None:
        generator = random.Random(1224)
        patterns = [r"a\w*b", r"^b.*a$", r"\bab\b", r"b+(?=a)", r"(?<!a)b\s+a", r"a[^b]*\n", r"(ab|ba)a{2,}", r"b.{1,40}?a\b"]
        for case in range(400):
            text = "".join(generator.choices("ab \nx", weights=(3, 3, 1, 1, 8), k=generator.randint(0, 3000)))
            compiled = re.compile(generator.choice(patterns), re.IGNORECASE | re.MULTILINE)
            with self.subTest(case=case, pattern=compiled.pattern):
                self.assertEqual(GuardedRegex(compiled).matches_by(text, time.monotonic() + 30), compiled.search(text) is not None)

    def test_nearest_distance_is_the_minimum_over_all_pairs(self) -> None:
        generator = random.Random(1224)
        for case in range(300):
            left, right = (sorted(generator.sample(range(60), generator.randint(1, 12))) for _ in range(2))
            with self.subTest(case=case):
                self.assertEqual(_nearest_distance(left, right), min(abs(a - b) for a in left for b in right))

if __name__ == "__main__":
    unittest.main()
