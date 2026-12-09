"""Selection and run-level provenance of the media byte scanner."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import collect_engine, mediascan_engine, native_engines, run
from rapidtriage.core.collection_scope import CollectionScope, scopes
from rapidtriage.core.run import run_tool_build_identity


class MediaScanEngineTests(unittest.TestCase):
    def test_doctor_identifies_original_build_when_shared_scanner_is_missing(self):
        name = collect_engine.NATIVE_MODULE
        package = ModuleType("rapidtriage.native")
        source = (
            f"ABI_VERSION = {collect_engine.ABI_VERSION}\n"
            f"SOURCE_DIGEST = {native_engines.checkout_source_digest('rapid-collect')!r}\n"
            f"def engine_version(): return {collect_engine.ENGINE_VERSION!r}\n"
            "def list_entries(*args): return []\n"
            "def scan_files(*args): return []\n"
        ).encode()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(sys.modules, {package.__name__: package}),
            patch.dict(native_engines._loaded_sha256),
        ):
            package.__path__ = [directory]
            sys.modules.pop(name, None)
            collect_engine.load_collect_extension.cache_clear()
            self.addCleanup(collect_engine.load_collect_extension.cache_clear)
            path = Path(directory) / "rapid_collect_native.py"
            path.write_bytes(source)
            self.assertEqual(mediascan_engine.load_mediascan_extension(), (None, "missing-function: MediaScanner"))
            replacement = path.with_suffix(".staging")
            replacement.write_bytes(source + b"# replacement\n")
            replacement.replace(path)
            statuses = {entry["engine"]: entry for entry in native_engines.engine_statuses(diagnostics=True)}
        for key in ("collect", "mediascan"):
            self.assertEqual(statuses[key]["sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(statuses[key]["path"], str(path))
        self.assertTrue(statuses["collect"]["loaded"])
        self.assertFalse(statuses["mediascan"]["loaded"])

    def test_old_collection_extension_remains_usable_for_collection_only(self):
        module = ModuleType("rapid_collect_native")
        with patch.object(collect_engine, "load_collect_extension", return_value=(module, "")):
            self.assertEqual(native_engines.load_engine("collect"), (module, ""))
            self.assertEqual(native_engines.load_engine("mediascan"), (None, "missing-function: MediaScanner"))
            module.MediaScanner = type("MediaScanner", (), {})
            self.assertEqual(native_engines.load_engine("mediascan"), (None, "missing-function: MediaScanner.scan"))

    def test_selection_and_doctor_ignore_the_collection_index_setting(self):
        module = ModuleType("rapid_collect_native")
        module.MediaScanner = type("MediaScanner", (), {"scan": lambda *args: ()})
        module.engine_version = lambda: "0.1.0"
        with patch.object(collect_engine, "load_collect_extension", return_value=(module, "")):
            for requested, expected in (("python", None), ("auto", module), ("rust", module), ("unknown", None)):
                env = {mediascan_engine.ENGINE_ENV: requested, "RAPIDTRIAGE_COLLECTION_INDEX": "0"}
                with self.subTest(requested=requested), patch.dict(os.environ, env):
                    self.assertIs(mediascan_engine.selected_module(), expected)
                    status = next(s for s in native_engines.engine_statuses(diagnostics=True) if s["engine"] == "mediascan")
                    self.assertEqual(status["active"], "rust" if expected else "python")
                    self.assertEqual(status["env_value"], requested)
                    self.assertEqual(status["crate"], "rapid-collect")
                    self.assertEqual(bool(status["fallback_reason"]), expected is None)

    def test_run_receipt_captures_provider_thread_fallback(self):
        class BrokenScanner:
            def __init__(self, *_args):
                pass

            def scan(self, *_args):
                raise ValueError("synthetic failure")

        module = ModuleType("synthetic_build")
        module.engine_version = lambda: "0.1.0"
        module.MediaScanner = BrokenScanner
        profile = replace(run.RUN_PROFILES["fraud"], artifacts_kinds=("media-image",))
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(run.RUN_PROFILES, {"fraud": profile}),
            patch.dict(os.environ, {mediascan_engine.ENGINE_ENV: "rust"}),
            patch.object(mediascan_engine, "load_mediascan_extension", return_value=(module, "")),
        ):
            root = Path(directory) / "source"
            root.mkdir()
            (root / "small.jpg").write_bytes(b"\xff\xd8\xff\xd9")
            output = Path(directory) / "output"
            run.run_triage_mode(root, mode="fraud", output_dir=output, read_only=True, case_db=False)
            audit = json.loads((output / "rapidtriage-run-audit.json").read_bytes())
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        entry = next(s for s in engines if s["engine"] == "mediascan")
        self.assertEqual((entry["selected"], entry["executed"], entry["executed_fallback_reason"]),
                         ("rust", "python", "engine-error: ValueError"))

    def test_receipt_records_mixed_execution_and_isolates_nested_run_scopes(self):
        module = ModuleType("rapid_collect_native")
        module.engine_version = lambda: "0.1.0"
        scope = CollectionScope(None, legacy=True)
        token = scopes.set((scope,))
        self.addCleanup(scopes.reset, token)
        with patch.object(native_engines, "load_engine", return_value=(module, "")), patch.dict(
            os.environ, {mediascan_engine.ENGINE_ENV: "rust"}
        ):
            self.assertEqual(mediascan_engine.execution_outcome(), {})
            mediascan_engine.record_execution("rust")
            child = scopes.set((scope, CollectionScope(None, legacy=True)))
            try:
                mediascan_engine.record_execution("python")
                self.assertEqual(mediascan_engine.execution_outcome()["mediascan"]["engine"], "python")
            finally:
                scopes.reset(child)
            self.assertEqual(mediascan_engine.execution_outcome()["mediascan"]["engine"], "rust")
            mediascan_engine.record_execution("python", "engine-error: OSError")
            modes = run_tool_build_identity(executed=mediascan_engine.execution_outcome())["native_engines"]
            entry = next(s for s in modes if s["engine"] == "mediascan")
        self.assertEqual((entry["selected"], entry["executed"], entry["executed_fallback_reason"]),
                         ("rust", "mixed", "engine-error: OSError"))
        self.assertNotIn("active", entry)
        diff = replay_engine_differences([dict(entry, sha256="1" * 64)], [dict(entry, sha256="2" * 64)])
        self.assertIn("SHA-256", diff[0])
