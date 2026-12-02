"""Doctor describes installed binaries independently of which parser produces run rows."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from rapidtriage.core import doctor, indicator_kernel, native_engines


class DoctorEngineBuildTests(unittest.TestCase):
    def test_rejected_and_foreign_binaries_are_built_but_not_loaded(self):
        built, checkout = "a" * 40, "b" * 40
        registry = ModuleType("rapid_registry_native")
        registry.ABI_VERSION = 8
        registry.BUILD_COMMIT = built
        registry.SOURCE_DIGEST = "1" * 64
        with tempfile.TemporaryDirectory() as dirname:
            staged = Path(dirname)
            registry.__file__ = str(staged / "rapid_registry_native.so")
            Path(registry.__file__).write_bytes(b"registry")
            foreign = staged / "rapid_ntfs_native.foreign.pyd"
            foreign.write_bytes(b"foreign")
            with (
                patch.dict(sys.modules, {registry.__name__: registry, "rapid_ntfs_native": None}),
                patch.object(native_engines, "load_engine", return_value=(None, "abi-mismatch")),
                patch.object(native_engines, "NATIVE_DIR", staged),
                patch.object(native_engines, "checkout_commit", return_value=checkout),
                patch.object(indicator_kernel, "worker_path", return_value=None),
                patch.dict(os.environ, {"RAPIDTRIAGE_REGISTRY_ENGINE": "rust"}),
            ):
                entries = {e["engine"]: e for e in doctor.check_native_engines().details["engines"]}
                audit = native_engines.engine_statuses()
        self.assertEqual(set(entries), {"evtx", "indicators", "ntfs", "registry", "e01-extract", "memscan", "collect", "carve"})
        entry = entries["registry"]
        self.assertEqual((entry["env_value"], entry["requested"], entry["active"]), ("rust", "rust", "python"))
        self.assertEqual((entry["built"], entry["loaded"], entry["abi_version"]), (True, False, 8))
        self.assertEqual((entry["build_commit"], entry["checkout_commit"], entry["commit_matches"]), (built, checkout, False))
        self.assertEqual((entry["source_digest"], entry["fallback_reason"]), (registry.SOURCE_DIGEST, "abi-mismatch"))
        ntfs = entries["ntfs"]
        self.assertEqual((ntfs["path"], ntfs["built"], ntfs["loaded"]), (str(foreign), True, False))
        self.assertIsNone(ntfs["build_commit"])
        self.assertIsNone(ntfs["commit_matches"])
        self.assertEqual({item["engine"] for item in audit}, set(entries) - {"indicators"})
        self.assertNotIn("build_commit", audit[0])

    def test_indicator_worker_probe_matches_opt_in_and_supports_legacy_builds(self):
        worker = Path("example-bin") / "rapid-indicators"
        commit, digest = "c" * 40, "d" * 64
        result = subprocess.CompletedProcess([], 0, stdout=f"0.1.0\n{commit}\n{digest}\n")
        with (
            patch.object(indicator_kernel, "worker_path", return_value=worker),
            patch.object(indicator_kernel, "scan_batch") as probe,
            patch.object(indicator_kernel.subprocess, "run", return_value=result) as metadata,
            patch.dict(os.environ, {indicator_kernel.WORKER_ENV: "0"}),
        ):
            disabled = indicator_kernel.worker_diagnostics()
            self.assertEqual((disabled["built"], disabled["loaded"], disabled["active"]), (True, False, "python"))
            probe.assert_not_called()
            metadata.assert_not_called()
            os.environ[indicator_kernel.WORKER_ENV] = "1"
            enabled = indicator_kernel.worker_diagnostics()
            self.assertEqual((enabled["active"], enabled["abi_version"], enabled["build_commit"]), ("rust", "RIND2", commit))
            self.assertEqual(enabled["source_digest"], digest)
            metadata.side_effect = subprocess.CalledProcessError(1, "rapid-indicators")
            legacy = indicator_kernel.worker_diagnostics()
            self.assertEqual((legacy["active"], legacy["loaded"], legacy["build_commit"]), ("rust", True, None))
            probe.side_effect = subprocess.TimeoutExpired("rapid-indicators", 3)
            broken = indicator_kernel.worker_diagnostics()
            self.assertEqual((broken["active"], broken["fallback_reason"]), ("python", "worker-timeout"))
