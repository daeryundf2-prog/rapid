"""Select the collection backend. The run audit and doctor report its build and fallback reason."""

from __future__ import annotations

import importlib
import os
from functools import cache
from types import ModuleType

from .native_engines import (
    AUTO,
    COLLECT_DEFAULT,
    RUST,
    capture_native_import,
    collection_index_enabled,
    requested_engine,
    stale_build_problem,
)

ENGINE_ENV = "RAPIDTRIAGE_COLLECT_ENGINE"
NATIVE_MODULE = "rapidtriage.native.rapid_collect_native"
ABI_VERSION = 1
ENGINE_VERSION = "0.1.0"


@cache
def load_collect_extension() -> tuple[ModuleType | None, str]:
    """Load the extension staged for this interpreter and check its collection contract."""
    try:
        with capture_native_import(NATIVE_MODULE):
            module = importlib.import_module(NATIVE_MODULE)
    except (ImportError, OSError) as exc:
        return None, f"import-failed: {exc}"
    abi = getattr(module, "ABI_VERSION", None)
    if abi != ABI_VERSION:
        return None, f"abi-mismatch: built {abi}, expected {ABI_VERSION}"
    try:
        version = module.engine_version()
    except Exception as exc:
        return None, f"version-check-failed: {exc}"
    if version != ENGINE_VERSION:
        return None, f"stale-build: built {version}, expected {ENGINE_VERSION}"
    for function in ("list_entries", "scan_files"):
        if not callable(getattr(module, function, None)):
            return None, f"missing-function: {function}"
    problem = stale_build_problem("rapid-collect", module)
    return (None, problem) if problem else (module, "")


def selected_module() -> ModuleType | None:
    """Return the backend for a new collection index, or None for pure Python."""
    if collection_index_enabled() and requested_engine(os.environ.get(ENGINE_ENV), default=COLLECT_DEFAULT) in (AUTO, RUST):
        return load_collect_extension()[0]
    return None
