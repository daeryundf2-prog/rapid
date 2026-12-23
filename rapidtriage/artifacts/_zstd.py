"""Zstandard, when this Python can decode it (``compression.zstd`` of Python 3.14, or its ``backports.zstd`` package)."""

from __future__ import annotations

import importlib
from types import ModuleType


def zstd_module() -> ModuleType | None:
    for name in ("compression.zstd", "backports.zstd"):
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    return None
