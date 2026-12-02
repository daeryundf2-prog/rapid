import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from rapidtriage.core import doctor, native_engines, textdup_engine


class TextdupDoctorTests(unittest.TestCase):
    def test_stale_packaged_build_keeps_its_imported_identity(self):
        module = ModuleType(textdup_engine.NATIVE_MODULE)
        module.ABI_VERSION = textdup_engine.ABI_VERSION
        module.BUILD_COMMIT = "a" * 40
        module.SOURCE_DIGEST = "b" * 64
        module.engine_version = lambda: textdup_engine.ENGINE_VERSION
        module.sequence_ratios = module.near_duplicate_pairs = lambda *args: None
        textdup_engine.load_textdup_extension.cache_clear()
        self.addCleanup(textdup_engine.load_textdup_extension.cache_clear)
        with tempfile.TemporaryDirectory() as tmp:
            module.__file__ = str(Path(tmp) / "rapid_textdup_native.so")
            Path(module.__file__).write_bytes(b"synthetic build")
            with (
                patch.dict(sys.modules, {module.__name__: module}),
                patch.object(native_engines, "NATIVE_DIR", Path(tmp)),
                patch.object(native_engines, "checkout_source_digest", return_value="0" * 64),
            ):
                entry = next(e for e in doctor.check_native_engines().details["engines"] if e["engine"] == "textdup")
        self.assertTrue(entry["built"])
        self.assertFalse(entry["loaded"])
        self.assertIn("stale-build", entry["load_problem"])
        self.assertEqual(entry["source_digest"], module.SOURCE_DIGEST)
        self.assertEqual(entry["build_commit"], module.BUILD_COMMIT)
        self.assertEqual(entry["version"], module.engine_version())
        self.assertEqual(entry["abi_version"], module.ABI_VERSION)
