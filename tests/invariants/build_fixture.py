"""A small importable stand-in for an optional native extension's on-disk build."""

import hashlib
import importlib
import sys
from contextlib import contextmanager
from unittest.mock import patch

from rapidtriage.core import native_engines


@contextmanager
def installed_test_module(directory, name, source):
    """Load known bytes and let the actual import-time attestation capture their SHA."""
    path = directory / f"{name}.py"
    path.write_text(source, encoding="utf-8")
    expected_digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if name in sys.modules:
        raise AssertionError(f"fixture module already imported: {name}")
    with patch.object(sys, "path", [str(directory), *sys.path]):
        importlib.invalidate_caches()
        try:
            with native_engines.capture_native_import(name):
                module = importlib.import_module(name)
            yield module, expected_digest
        finally:
            module = sys.modules.pop(name, None)
            native_engines._loaded_sha256.pop(module, None)
