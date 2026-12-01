"""A staged engine can change while the process still uses its first import."""

import hashlib
import importlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core import memscan, native_engines


class NativeBuildReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.module_name = "fixture_memscan_build"
        self.path = Path(tmp.name) / (self.module_name + ".py")
        self.addCleanup(sys.modules.pop, self.module_name, None)
        self.enter_patch(patch.object(sys, "path", [tmp.name, *sys.path]))
        self.enter_patch(patch.object(memscan, "MEMSCAN_NATIVE_MODULE", self.module_name))
        self.enter_patch(patch.object(memscan, "_extension", None))
        spec = next(spec for spec in native_engines.ENGINES if spec.key == "memscan")
        self.enter_patch(patch.object(native_engines, "ENGINES", (spec,)))
        self.source = (
            f"ABI_VERSION = {memscan.MEMSCAN_NATIVE_ABI_VERSION}\n"
            f"SOURCE_DIGEST = {native_engines.checkout_source_digest('rapid-memscan')!r}\n"
            f"def engine_version(): return {memscan.MEMSCAN_NATIVE_VERSION!r}\n"
        ).encode()

    def enter_patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def stage(self, label):
        build = self.source + f"BUILD = '{label}'\n".encode()
        staging = self.path.with_suffix(".staging")
        staging.write_bytes(build)
        staging.replace(self.path)
        return hashlib.sha256(build).hexdigest()

    def test_receipt_identifies_the_loaded_build_even_at_first_status_query(self):
        original = self.stage("original")
        module, problem = memscan.load_memscan_extension()
        self.assertEqual(problem, "")
        replacement = self.stage("replacement")
        self.assertNotEqual(original, replacement)
        self.assertEqual(module.BUILD, "original")
        self.assertEqual(native_engines.engine_statuses()[0]["sha256"], original)

    def test_preimported_build_has_no_verified_file_hash(self):
        self.stage("original")
        module = importlib.import_module(self.module_name)
        self.stage("replacement")
        self.assertIs(memscan.load_memscan_extension()[0], module)
        self.assertIsNone(native_engines.engine_statuses()[0]["sha256"])

    def test_file_replaced_during_import_has_no_verified_hash(self):
        self.stage("replacement")
        self.path.replace(self.path.with_suffix(".new"))
        self.source += (
            b"from pathlib import Path\n"
            b"Path(__file__).with_suffix('.new').replace(__file__)\n"
        )
        self.stage("original")
        module, problem = memscan.load_memscan_extension()
        self.assertEqual(problem, "")
        self.assertEqual(module.BUILD, "original")
        self.assertIsNone(native_engines.engine_statuses()[0]["sha256"])
