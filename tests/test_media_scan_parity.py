"""Byte-level parity of the bounded media profiles on generated files."""

from __future__ import annotations

import hashlib
import io
import json
import math
import os
import random
import sys
import tempfile
import unittest
import zipfile
from collections import Counter
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.artifacts import media
from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import files, mediascan_engine, run
from rapidtriage.core.collection_index import native_file_handle

PREFIX = media.MEDIA_SUSPICION_PREFIX_BYTES
TAIL = media.MEDIA_SUSPICION_TAIL_BYTES
ZIP_HEADER = b"PK\x03\x04"
ENGINE = "RAPIDTRIAGE_MEDIASCAN_ENGINE"


def zip_trailer() -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(zipfile.ZipInfo("readme.txt"), b"synthetic")
    return stream.getvalue()


def original_entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    counts = Counter(blob)
    size = len(blob)
    return -sum((counts[b] / size) * math.log2(counts[b] / size) for b in sorted(counts))


class PythonMediaReferenceTests(unittest.TestCase):
    def check_python_tail_reads(self, failures, expected_opens, authenticity_status):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {ENGINE: "python"}):
            path = Path(tmp) / "sample.jpg"
            path.write_bytes(b"gimp" + bytes(TAIL))
            original_open = Path.open
            opens = []

            def open_image(image, *args, **kwargs):
                stream = original_open(image, *args, **kwargs)
                opens.append(image)
                if len(opens) <= failures:
                    read = stream.read

                    def fail_on_tail(size):
                        if stream.tell():
                            raise OSError(5, "synthetic tail read")
                        return read(size)

                    stream.read = fail_on_tail
                return stream

            with patch.object(Path, "open", open_image):
                stego, authenticity = media.image_byte_profiles(
                    path, width=1, height=1, structure={}, classification={},
                )
        self.assertEqual(stego["status"], "scan-failed-or-empty" if failures else "completed")
        self.assertEqual(authenticity["status"], authenticity_status)
        hits = authenticity["editing_tool_metadata_candidates"]
        self.assertEqual([hit["absolute_offset"] for hit in hits], [0] if authenticity_status == "completed" else [])
        self.assertEqual(opens, [path] * expected_opens)

    def test_transient_tail_error_preserves_authenticity_clues(self):
        self.check_python_tail_reads(1, 2, "completed")

    def test_persistent_tail_error_fails_both_profiles(self):
        self.check_python_tail_reads(2, 2, "scan-failed-or-empty")

    def test_successful_profiles_share_one_read(self):
        self.check_python_tail_reads(0, 1, "completed")

    def test_profile_bytes_match_original_public_functions(self) -> None:
        # WHY: Pins the digest of the two original public functions at 720a1ce, including key order.
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {ENGINE: "python"}):
            path = Path(tmp) / "sample.jpg"
            path.write_bytes(b"\xff\xd8\xff\xd9PK\x03\x04gImP")
            pair = media.image_byte_profiles(
                path, width=7, height=5, structure=media.scan_image_structure(path), classification={"label": "합성"},
            )
        digest = hashlib.sha256(json.dumps(pair, ensure_ascii=False).encode()).hexdigest()
        self.assertEqual(digest, "0f81e2682207d1b7b9d5ca9c413a055cbf84a63d539ddd1531327448ba249e13")


class MediaScanParityTests(unittest.TestCase):
    def setUp(self) -> None:
        with patch.dict(os.environ, {ENGINE: "rust"}):
            self.module = mediascan_engine.selected_module()
        if self.module is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail("Build rapid-collect with scripts/build-native-accel.py for media scan parity")
            self.skipTest("rapid-collect media scanner is not staged")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def check_profiles(self, path: Path, structure: dict | None = None):
        if structure is None:
            structure = media.scan_image_structure(path)
        options = dict(width=7, height=5, structure=structure, classification={"label": "합성"})
        with patch.dict(os.environ, {ENGINE: "python"}):
            with patch.object(media.byte_scan, "read_prefix_tail", wraps=media.read_prefix_tail) as reference_read:
                expected = media.image_byte_profiles(path, **options)
            reference_read.assert_called()
        with patch.dict(os.environ, {ENGINE: "rust"}):
            with patch.object(media.byte_scan, "read_prefix_tail", side_effect=AssertionError("fell back to Python")):
                actual = media.image_byte_profiles(path, **options)
        # WHY: Compare the JSON bytes so key order, float representation and Unicode all count.
        self.assertEqual(json.dumps(actual, ensure_ascii=False).encode(), json.dumps(expected, ensure_ascii=False).encode())
        return actual

    def test_image_headers_and_real_zip_trailer(self) -> None:
        headers = {
            "jpeg": b"\xff\xd8\xff\xd9",
            "png": b"\x89PNG\r\n\x1a\n" + b"\0\0\0\0IEND\xaeB`\x82",
            "heif": b"\0\0\0\x18ftypmif1\0\0\0\0mif1miaf",
        }
        for fmt, header in headers.items():
            with self.subTest(format=fmt):
                path = self.root / f"sample.{fmt}"
                path.write_bytes(header + bytes(40) + zip_trailer() + b"gImP GENERATED By aI")
                stego, authenticity = self.check_profiles(path)
                self.assertEqual(stego["source_format"], fmt)
                self.assertEqual(stego["embedded_signature_candidates"][0]["absolute_offset"], len(header) + 40)
                self.assertEqual(len(authenticity["ai_generation_metadata_candidates"]), 1)
                self.assertEqual(len(authenticity["editing_tool_metadata_candidates"]), 1)

    def test_empty_and_tiny_profiles(self) -> None:
        path = self.root / "tiny"
        for data in (b"", b"\xff", ZIP_HEADER, b"MZ" + bytes(30)):
            with self.subTest(data=data):
                path.write_bytes(data)
                stego, _ = self.check_profiles(path)
                self.assertEqual(stego["status"], "completed" if data else "scan-failed-or-empty")
                if data:
                    self.assertEqual(stego["embedded_signature_candidates"], [])

    def test_standalone_public_profiles_match_the_paired_scan(self) -> None:
        path = self.root / "sample.jpg"
        path.write_bytes(b"\xff\xd8\xff\xd9" + zip_trailer() + b"gImP")
        structure = media.scan_image_structure(path)
        classification = {"label": "합성"}
        with patch.dict(os.environ, {ENGINE: "python"}):
            expected = media.image_byte_profiles(
                path, width=7, height=5, structure=structure, classification=classification,
            )
        with (
            patch.dict(os.environ, {ENGINE: "rust"}),
            patch.object(media.byte_scan, "read_prefix_tail", side_effect=AssertionError("fell back to Python")),
        ):
            actual = (
                media.steganography_suspicion_profile(path, width=7, height=5),
                media.media_authenticity_profile(path, classification=classification),
            )
        self.assertEqual(json.dumps(actual).encode(), json.dumps(expected).encode())

    def test_run_receipt_identifies_the_executed_native_build(self) -> None:
        source = self.root / "source"
        source.mkdir()
        (source / "sample.jpg").write_bytes(b"\xff\xd8\xff\xd9" + zip_trailer())
        output = self.root / "output"
        with (
            patch.dict(run.RUN_PROFILES, {"fraud": replace(run.RUN_PROFILES["fraud"], artifacts_kinds=("media-image",))}),
            patch.dict(os.environ, {ENGINE: "auto", "RAPIDTRIAGE_COLLECTION_INDEX": "0"}),
        ):
            run.run_triage_mode(source, mode="fraud", output_dir=output, read_only=True, case_db=False)
        audit = json.loads((output / "rapidtriage-run-audit.json").read_bytes())
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        entry = next(item for item in engines if item["engine"] == "mediascan")
        self.assertEqual((entry["requested"], entry["selected"], entry["executed"]), ("auto", "rust", "rust"))
        self.assertEqual(entry["executed_fallback_reason"], "")
        self.assertEqual(entry["source_digest"], self.module.SOURCE_DIGEST)
        self.assertEqual(entry["sha256"], hashlib.sha256(Path(self.module.__file__).read_bytes()).hexdigest())

    def run_image_stage(self, engine):
        source = self.root / "source"
        output = self.root / "output"
        profile = replace(run.RUN_PROFILES["fraud"], artifacts_kinds=("media-image",))
        with patch.dict(run.RUN_PROFILES, {"fraud": profile}), patch.dict(os.environ, {ENGINE: engine}):
            run.run_triage_mode(
                source, mode="fraud", output_dir=output, read_only=True, case_db=False, resume=output.exists(),
            )
        audit = json.loads((output / "rapidtriage-run-audit.json").read_bytes())
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        return next(entry for entry in engines if entry["engine"] == "mediascan")

    def test_an_unchanged_resume_keeps_the_fallback_and_a_changed_one_names_the_build_that_read_every_image(self):
        source = self.root / "source"
        source.mkdir()
        original = source / "first.jpg"
        original.write_bytes(b"\xff\xd8\xff\xd9")
        with patch.object(media.byte_scan, "_media_scanner") as scanner:
            scanner.return_value.scan.side_effect = OSError("synthetic read error")
            first = self.run_image_stage("rust")
        self.assertEqual(first["executed"], "python")
        with patch.object(media.records, "image_byte_profiles", wraps=media.image_byte_profiles) as scan:
            reused = self.run_image_stage("rust")
            scan.assert_not_called()
        self.assertEqual((reused["selected"], reused["executed"]), ("rust", "python"))
        self.assertEqual(reused["executed_fallback_reason"], "read-error: OSError")
        self.assertEqual(reused["row_builds"], first["row_builds"])
        self.assertIsNone(reused["executed_this_run"])

        (source / "second.jpg").write_bytes(b"\xff\xd8\xff\xd9gimp")
        reread = self.run_image_stage("rust")
        # WHY: provenance: the first image was read again, so no row rests on the scanner that failed.
        self.assertEqual((reread["executed"], reread["executed_this_run"], reread["executed_fallback_reason"]), ("rust", "rust", ""))
        [rust_build] = reread["row_builds"]
        self.assertEqual((rust_build["engine"], rust_build["row_count"]), ("rust", 2))
        self.assertEqual(rust_build["sha256"], hashlib.sha256(Path(self.module.__file__).read_bytes()).hexdigest())

        # WHY: provenance: unchanged evidence keeps its rows, so the receipt names their build, not the engine chosen now.
        surviving = self.run_image_stage("python")
        self.assertEqual((surviving["selected"], surviving["executed"], surviving["executed_fallback_reason"]),
                         ("python", "rust", ""))
        self.assertEqual(surviving["row_builds"], [rust_build])
        # WHY: Replay compares the producing binary digest even if the resume host loaded a different build.
        resumed = dict(surviving, sha256="a" * 64)
        current = {"engine": "mediascan", "selected": "rust", "sha256": rust_build["sha256"]}
        self.assertEqual(replay_engine_differences([resumed], [current]), [])
        self.assertIn("SHA-256", replay_engine_differences([resumed], [dict(current, sha256="a" * 64)])[0])

        original.unlink()
        fewer = self.run_image_stage("python")
        self.assertEqual((fewer["executed"], [(b["engine"], b["row_count"]) for b in fewer["row_builds"]]), ("python", [("python", 1)]))

        (source / "second.jpg").unlink()
        (source / "audio.wav").write_bytes(b"RIFF" + bytes(40))
        empty = self.run_image_stage("python")
        self.assertIsNone(empty["executed"])
        self.assertEqual(empty["row_builds"], [])
        self.assertEqual(replay_engine_differences([empty], [current]), [])

    def test_a_resume_on_changed_images_names_only_the_build_that_read_them(self):
        source = self.root / "source"
        source.mkdir()
        path = source / "first.jpg"
        path.write_bytes(b"\xff\xd8\xff\xd9")
        # WHY: The real scanner runs with synthetic import receipts for two binary revisions.
        with patch.object(mediascan_engine, "loaded_build_sha256", return_value="a" * 64):
            self.run_image_stage("rust")
        with patch.object(mediascan_engine, "loaded_build_sha256", return_value="b" * 64):
            (source / "second.jpg").write_bytes(b"\xff\xd8\xff\xd9")
            both = self.run_image_stage("rust")
            self.assertEqual(both["executed"], "rust")
            self.assertEqual([(b["sha256"], b["row_count"]) for b in both["row_builds"]], [("b" * 64, 2)])
            path.write_bytes(b"\xff\xd8\xff\xd9changed")
            replaced = self.run_image_stage("rust")
            self.assertEqual([(b["sha256"], b["row_count"]) for b in replaced["row_builds"]], [("b" * 64, 2)])

    def test_legacy_media_checkpoint_is_recollected_before_attributing_its_rows(self):
        source = self.root / "source"
        source.mkdir()
        (source / "sample.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        self.run_image_stage("python")
        checkpoint = self.root / "output/artifacts/rapidtriage-artifacts-media-image.json"
        payload = json.loads(checkpoint.read_bytes())
        original_id = payload["artifacts"][0]["artifact_record"]["artifact_id"]
        payload.pop("media_scan_builds", None)
        checkpoint.write_text(json.dumps(payload), encoding="utf-8")
        with patch.object(media.records, "image_byte_profiles", wraps=media.image_byte_profiles) as scan:
            receipt = self.run_image_stage("rust")
            scan.assert_called_once()
        self.assertEqual(receipt["executed"], "rust")
        self.assertEqual(receipt["row_builds"][0]["row_count"], 1)
        refreshed = json.loads(checkpoint.read_bytes())
        self.assertEqual(refreshed["artifacts"][0]["artifact_record"]["artifact_id"], original_id)

    def test_resume_checks_the_media_row_stream_and_producer_map(self):
        source = self.root / "source"
        source.mkdir()
        (source / "first.jpg").write_bytes(b"\xff\xd8\xff\xd9")
        (source / "second.jpg").write_bytes(b"\xff\xd8\xff\xd9gimp")
        self.run_image_stage("python")
        checkpoint = self.root / "output/artifacts/rapidtriage-artifacts-media-image.json"
        records = checkpoint.with_suffix(".jsonl")
        # WHY: A writer unaware of producer references can rewrite artifact rows while copying the map.
        records.write_bytes(records.read_bytes().splitlines(keepends=True)[0])
        for damage in ("short-stream", "missing-reference", "legacy-array", "malformed-array"):
            with self.subTest(damage=damage):
                if damage != "short-stream":
                    payload = json.loads(checkpoint.read_bytes())
                    payload["media_scan_builds"] = {"missing-reference": {}, "legacy-array": [], "malformed-array": [{}]}[damage]
                    checkpoint.write_text(json.dumps(payload), encoding="utf-8")
                with patch.object(media.records, "image_byte_profiles", wraps=media.image_byte_profiles) as scan:
                    receipt = self.run_image_stage("rust")
                self.assertEqual(scan.call_count, 2)
                self.assertEqual([(b["engine"], b["row_count"]) for b in receipt["row_builds"]], [("rust", 2)])

    def test_native_read_error_retries_python_and_records_fallback(self) -> None:
        path = self.root / "fallback"
        path.write_bytes(bytes(32) + ZIP_HEADER + b"gImP")
        options = dict(width=None, height=None, structure={}, classification={})
        with patch.dict(os.environ, {ENGINE: "python"}):
            expected = media.image_byte_profiles(path, **options)
        with patch.dict(os.environ, {ENGINE: "rust"}):
            files.enable_evidence_path_cache()
            self.addCleanup(files.disable_evidence_path_cache)
            with patch.object(media.byte_scan, "_media_scanner") as factory:
                factory.return_value.scan.side_effect = OSError("synthetic descriptor read failure", str(path))
                actual = media.image_byte_profiles(path, **options)
            factory.return_value.scan.assert_called_once()
            outcome = mediascan_engine.execution_outcome()["mediascan"]
        self.assertEqual(json.dumps(actual), json.dumps(expected))
        self.assertEqual(outcome, {"engine": "python", "fallback_reason": "read-error: OSError"})

    def test_native_panic_retries_python_and_keyboard_interrupt_propagates(self) -> None:
        class PanicException(BaseException):
            pass

        path = self.root / "panic.jpg"
        path.write_bytes(b"\xff\xd8\xff\xd9")
        options = dict(width=None, height=None, structure={}, classification={})
        with patch.dict(os.environ, {ENGINE: "python"}):
            expected = media.image_byte_profiles(path, **options)
        with patch.dict(os.environ, {ENGINE: "rust"}), patch.object(media.byte_scan, "_media_scanner") as factory:
            factory.return_value.scan.side_effect = PanicException("synthetic panic")
            self.assertEqual(json.dumps(media.image_byte_profiles(path, **options)), json.dumps(expected))
            factory.return_value.scan.side_effect = KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):
                media.image_byte_profiles(path, **options)

    def test_changed_snapshot_discards_completed_native_scan(self) -> None:
        path = self.root / "changed.jpg"
        path.write_bytes(bytes(32) + ZIP_HEADER + b"gImP")
        env = {ENGINE: "rust", "RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}
        with patch.dict(os.environ, env):
            files.enable_evidence_path_cache(self.root)
            self.addCleanup(files.disable_evidence_path_cache, self.root)
            snapshot = next(files.iter_evidence_files(self.root))
            scanner = media._media_scanner(self.module)

            def change_after_read(*args):
                result = scanner.scan(*args)
                with path.open("ab") as stream:
                    stream.write(b"x")
                return result

            with patch.object(media.byte_scan, "_media_scanner", return_value=SimpleNamespace(scan=change_after_read)):
                stego, authenticity = media.image_byte_profiles(
                    snapshot, width=None, height=None, structure={}, classification={},
                )
            outcome = mediascan_engine.execution_outcome()["mediascan"]
        self.assertEqual(stego["status"], "scan-failed-or-empty")
        self.assertEqual(authenticity["status"], "scan-failed-or-empty")
        self.assertEqual(authenticity["editing_tool_metadata_candidates"], [])
        self.assertEqual(outcome, {"engine": "python", "fallback_reason": "read-error: ChangedDuringCollectionError"})

    def test_overlap_and_window_thresholds(self) -> None:
        # WHY: A hint/signature inside both physical windows is reported once per window, at its byte offset.
        path = self.root / "windows"
        marker = ZIP_HEADER + b"gImP"
        for size in (TAIL, TAIL + 1, PREFIX, PREFIX + 1, PREFIX + TAIL):
            with self.subTest(size=size):
                offset = max(32, size - TAIL)
                with path.open("wb") as stream:
                    stream.truncate(size)
                    stream.seek(offset)
                    stream.write(marker)
                stego, authenticity = self.check_profiles(path, {})
                windows = []
                if offset + len(marker) <= PREFIX:
                    windows.append("prefix")
                if size > TAIL:
                    windows.append("tail")
                for hits in (stego["embedded_signature_candidates"], authenticity["editing_tool_metadata_candidates"]):
                    self.assertEqual([hit["scan_window"] for hit in hits], windows)
                self.assertEqual(stego["scan_bytes"], min(size, PREFIX) + (TAIL if size > TAIL else 0))

    def test_large_sparse_file_ignores_middle_and_preserves_absolute_offsets(self) -> None:
        path = self.root / "sparse"
        size = 128 * 1024 * 1024
        with path.open("wb") as stream:
            stream.truncate(size)
            stream.seek(PREFIX - 2)
            stream.write(ZIP_HEADER)  # WHY: cut off at the prefix byte boundary
            stream.seek(size // 2)
            stream.write(ZIP_HEADER + b"gImP")
            stream.seek(size - 17)
            stream.write(ZIP_HEADER + b"gImP")
        stego, authenticity = self.check_profiles(path, {})
        self.assertEqual(stego["scan_bytes"], PREFIX + TAIL)
        self.assertEqual([row["absolute_offset"] for row in stego["embedded_signature_candidates"]], [size - 17])
        self.assertEqual([row["absolute_offset"] for row in authenticity["editing_tool_metadata_candidates"]], [size - 13])

    def test_signatures_follow_catalog_order_and_global_cap(self) -> None:
        path = self.root / "signatures"
        path.write_bytes(bytes(32) + b"%PDF-" + ZIP_HEADER * 19 + b"%PDF-" * 3)
        stego, _ = self.check_profiles(path, {})
        hits = stego["embedded_signature_candidates"]
        self.assertEqual([row["absolute_offset"] for row in hits], [37 + i * 4 for i in range(19)] + [32])

    def test_first_hint_offsets_follow_catalog_order_within_each_category(self) -> None:
        needles = [needle for needle, _, _ in reversed(media.MEDIA_AUTHENTICITY_TEXT_HINTS)]
        # WHY: Multiple appearances with distinct casing, and a non-ASCII boundary byte.
        data = b"\xff".join(needle.upper() + b"|" + needle for needle in needles)
        path = self.root / "hints"
        path.write_bytes(data)
        _, authenticity = self.check_profiles(path, {})
        for category, field in (
            ("ai-generation", "ai_generation_metadata_candidates"), ("editing-tool", "editing_tool_metadata_candidates"),
        ):
            expected = [
                (label, data.index(needle.upper())) for needle, label, group in media.MEDIA_AUTHENTICITY_TEXT_HINTS
                if group == category
            ]
            self.assertEqual([(row["hint"], row["absolute_offset"]) for row in authenticity[field]], expected)

    def test_pe_pointer_and_unknown_image_end(self) -> None:
        path = self.root / "candidates"
        data = bytearray(320)
        data[31:35] = ZIP_HEADER  # WHY: below the unknown-end byte cutoff
        data[48:50] = b"MZ"       # WHY: no PE pointer offset
        data[128:130] = b"MZ"
        data[188:192] = (64).to_bytes(4, "little")
        data[192:196] = b"PE\0\0"
        data[-2:] = b"MZ"         # WHY: PE pointer offset truncated at EOF
        path.write_bytes(data)
        for end, offsets in ((None, [128]), (31, [31, 128]), (129, [])):
            with self.subTest(end=end):
                stego, _ = self.check_profiles(path, {"image_end_offset": end})
                self.assertEqual([row["absolute_offset"] for row in stego["embedded_signature_candidates"]], offsets)

    def test_invalid_native_handles_raise_oserror(self) -> None:
        scanner = media._media_scanner(self.module)
        handles = [-1]
        if os.name == "posix" and sys.maxsize > 2**32:
            handles.append((1 << 32) + 3)
        for handle in handles:
            with self.subTest(handle=handle), self.assertRaises(OSError):
                scanner.scan(handle, 0, 32, PREFIX, TAIL)

    def test_histograms_match_original_entropy_before_rounding(self) -> None:
        signatures = [pattern for pattern, _ in media.EMBEDDED_PAYLOAD_SIGNATURES]
        hints = [pattern for pattern, _, _ in media.MEDIA_AUTHENTICITY_TEXT_HINTS]
        scanner = self.module.MediaScanner(signatures, signatures.index(b"MZ"), hints)
        rng = random.Random(1616)
        path = self.root / "entropy"
        for blob in (b"", bytes(100), bytes(range(256)), rng.randbytes(TAIL + 21), rng.randbytes(PREFIX + 19)):
            with self.subTest(size=len(blob)):
                path.write_bytes(blob)
                with path.open("rb") as stream:
                    size, front, back, _, _ = scanner.scan(native_file_handle(stream), len(blob), 32, PREFIX, TAIL)
                self.assertEqual(size, len(blob))
                for counts, window in ((front, blob[:PREFIX]), (front if back is None else back, blob[-TAIL:])):
                    reference = Counter(window)
                    self.assertEqual(list(counts), [reference[i] for i in range(256)])
                    actual = media.entropy_from_counts(counts)
                    self.assertEqual(actual.hex(), original_entropy(window).hex())


if __name__ == "__main__":
    unittest.main()
