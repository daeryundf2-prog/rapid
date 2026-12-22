"""Prefetch MAM decoder selection and byte-for-byte parity on synthetic streams."""

from __future__ import annotations

import os
import struct
import unittest
from unittest.mock import Mock, patch

from rapidtriage.artifacts.windows import prefetch
from rapidtriage.core import memscan
from tests.xpress_huffman_encoder import mam


class PrefetchEngineTests(unittest.TestCase):
    def setUp(self):
        budget = patch.object(prefetch.mam, "MAM_RUN_BUDGET", prefetch.MamRunBudget())
        budget.start()
        self.addCleanup(budget.stop)

    def test_selection_calls_kernel_and_preserves_status(self):
        plain = b"SCCA" * 1024
        source = mam(plain)
        module = Mock()
        module.xpress_huffman_decompress.return_value = plain
        with patch.object(memscan, "load_memscan_extension", return_value=(module, "")) as load:
            with patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "python"}):
                reference = prefetch.decompress_mam_prefetch(source)
            load.assert_not_called()
            for choice in ("auto", "rust"):
                with self.subTest(choice=choice), patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: choice}):
                    self.assertEqual(prefetch.decompress_mam_prefetch(source), reference)
                    module.xpress_huffman_decompress.assert_called_once_with(source[8:], len(plain))
                    module.xpress_huffman_decompress.reset_mock()

    def test_engine_unavailable_or_failed_uses_reference(self):
        plain = b"SCCA" * 1024
        source = mam(plain)
        module = Mock()
        module.xpress_huffman_decompress.side_effect = RuntimeError("kernel failed")
        with patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}):
            for extension in ((None, "missing"), (module, "")):
                with self.subTest(extension=extension), patch.object(memscan, "load_memscan_extension", return_value=extension):
                    target, status = prefetch.decompress_mam_prefetch(source)
                    self.assertEqual(target, plain)
                    self.assertEqual(status["status"], "decompressed")
        module.xpress_huffman_decompress.assert_called_once_with(source[8:], len(plain))

    def test_corrupt_stream_is_reported_without_retry(self):
        source = b"MAM\x04" + struct.pack("<I", 64) + bytes(256)
        with patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "python"}):
            reference = prefetch.decompress_mam_prefetch(source)
        self.assertEqual(reference[1]["status"], "decompress-error")
        module = Mock()
        module.xpress_huffman_decompress.side_effect = ValueError(reference[1]["error"])
        with (
            patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}),
            patch.object(memscan, "load_memscan_extension", return_value=(module, "")),
            patch.object(prefetch.mam, "python_xpress_huffman_decompress") as python_decode,
        ):
            self.assertEqual(prefetch.decompress_mam_prefetch(source), reference)
            python_decode.assert_not_called()

    def test_size_guard_precedes_engine_selection(self):
        with patch.object(memscan, "resolve_memscan_engine") as resolve:
            data = b"MAM\x04" + struct.pack("<I", prefetch.MAX_OUTPUT_BYTES + 1) + bytes(256)
            self.assertEqual(prefetch.decompress_mam_prefetch(data)[1]["status"], "declared-size-out-of-bounds")
            resolve.assert_not_called()

    def test_staged_kernel_matches_reference_on_multiblock_and_corrupt_sources(self):
        module, problem = memscan.load_memscan_extension()
        if module is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail(problem)
            self.skipTest(problem)
        source = mam(bytes(range(256)) * 600)
        streams = [source, source[:-20], source[:8] + bytes(len(source) - 8)]
        with patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "python"}):
            expected = [prefetch.decompress_mam_prefetch(s) for s in streams]
        self.assertEqual(expected[0][0], bytes(range(256)) * 600)
        self.assertEqual(expected[-1][1]["status"], "decompress-error")
        with (
            patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust"}),
            patch.object(prefetch.mam, "python_xpress_huffman_decompress", side_effect=AssertionError("unexpected fallback")),
        ):
            self.assertEqual([prefetch.decompress_mam_prefetch(s) for s in streams], expected)

    def test_missing_staged_kernel_fails_in_required_mode(self):
        case = PrefetchEngineTests("test_staged_kernel_matches_reference_on_multiblock_and_corrupt_sources")
        with (
            patch.dict(os.environ, {"RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES": "1"}),
            patch.object(memscan, "load_memscan_extension", return_value=(None, "synthetic-missing")),
        ):
            result = case.run()
        self.assertEqual(len(result.failures), 1)
        self.assertIn("synthetic-missing", result.failures[0][1])
