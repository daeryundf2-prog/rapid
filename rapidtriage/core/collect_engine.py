"""Select the collection backend. The run audit and doctor report its build and fallback reason."""

from __future__ import annotations

import os
from functools import cache
from types import ModuleType

from .native_engines import (
    AUTO,
    COLLECT_DEFAULT,
    RUST,
    collection_index_enabled,
    load_extension,
    requested_engine,
)

ENGINE_ENV = "RAPIDTRIAGE_COLLECT_ENGINE"
NATIVE_MODULE = "rapidtriage.native.rapid_collect_native"
ABI_VERSION = 1
ENGINE_VERSION = "0.1.0"


@cache
def load_collect_extension() -> tuple[ModuleType | None, str]:
    """Load the extension staged for this interpreter and check its collection contract."""
    return load_extension(
        NATIVE_MODULE, crate="rapid-collect", abi_version=ABI_VERSION, engine_version=ENGINE_VERSION,
        functions=("list_entries", "scan_files"),
    )


def selected_module() -> ModuleType | None:
    """Return the backend for a new collection index, or None for pure Python."""
    if collection_index_enabled() and requested_engine(os.environ.get(ENGINE_ENV), default=COLLECT_DEFAULT) in (AUTO, RUST):
        return load_collect_extension()[0]
    return None
