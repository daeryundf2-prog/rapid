"""Registry hive reader engine selection.

The hive-reading layer (``NativeRegistryHive``) has two interchangeable engines:

- ``python``: the pure-Python reader in ``registry.py`` (the reference);
- ``rust``: the ``rapid_registry_native`` PyO3 extension built from
  ``engines/rust/crates/rapid-registry`` (``python scripts/build-native-accel.py --crate rapid-registry``).

Select with ``RAPIDTRIAGE_REGISTRY_ENGINE`` or the CLI's ``--registry-engine``; unset means ``auto``
(see :mod:`rapidtriage.core.native_engines`): Rust when the extension loads, else Python with a
warning logged once and the rows of ``python``. Both engines produce identical rows
(``tests/test_registry_rust_differential.py``). When ``rust`` is requested but the extension is
missing or built for another contract or from other sources (a stale build), or the value is
unknown, the Python engine is used and a Korean notice is logged once; the run audit records why
(``tool_build.native_engines``). The notice stays out of the rows: the same evidence and code give
the same rows whatever this installation's builds are. The ``native_registry_engine*`` fields (the
engine that read the hive and the one requested, present whenever the Rust engine ran or a requested
one could not) are on each ``registry-hive`` row and on the rows decoded from a hive by the
ShellBags, execution (Amcache, ShimCache, BAM/DAM, UserAssist), SAM account and media-player
collectors (:func:`with_registry_engine_fields`).
"""

from __future__ import annotations

import importlib
import logging
import os
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

from ...core.native_engines import (
    AUTO,
    ENGINE_CHOICES,
    capture_native_import,
    loaded_build_sha256,
    record_native_producer,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
)

REGISTRY_ENGINE_ENV = "RAPIDTRIAGE_REGISTRY_ENGINE"
REGISTRY_ENGINES = ENGINE_CHOICES
REGISTRY_NATIVE_MODULE = "rapid_registry_native"
# Must equal ABI_VERSION in engines/rust/crates/rapid-registry/src/lib.rs.
REGISTRY_NATIVE_ABI_VERSION = 1
REGISTRY_NATIVE_BUILD_HINT = "python scripts/build-native-accel.py --crate rapid-registry"
NATIVE_DIR = Path(__file__).resolve().parents[2] / "native"
LOGGER = logging.getLogger(__name__)

_extension: tuple[ModuleType | None, str] | None = None
_logged_notices: set[str] = set()


def load_registry_extension() -> tuple[ModuleType | None, str]:
    """(module, problem): the staged extension when importable and contract-compatible."""
    global _extension
    if _extension is None:
        if str(NATIVE_DIR) not in sys.path:
            sys.path.insert(0, str(NATIVE_DIR))
        try:
            with capture_native_import(REGISTRY_NATIVE_MODULE):
                module: ModuleType | None = importlib.import_module(REGISTRY_NATIVE_MODULE)
            problem = ""
        except ImportError as exc:
            module, problem = None, f"import-failed: {exc}"
        if module is not None and getattr(module, "ABI_VERSION", None) != REGISTRY_NATIVE_ABI_VERSION:
            problem = f"abi-mismatch: built {getattr(module, 'ABI_VERSION', None)}, expected {REGISTRY_NATIVE_ABI_VERSION}"
            module = None
        if module is not None:
            problem = stale_build_problem("rapid-registry", module)
            module = None if problem else module
        _extension = (module, problem)
    return _extension


def registry_engine_status() -> dict[str, str]:
    """``requested`` / ``active`` engine and the Korean fallback notice (empty when none)."""
    requested = requested_engine(os.environ.get(REGISTRY_ENGINE_ENV))
    if requested == "python":
        return {"requested": "python", "active": "python", "notice_ko": ""}
    if requested not in REGISTRY_ENGINES:
        notice = (
            f"알 수 없는 레지스트리 엔진 값({REGISTRY_ENGINE_ENV}={requested!r})이어서 Python 엔진으로 처리했습니다"
            f"(사용 가능: {', '.join(REGISTRY_ENGINES)})."
        )
        return _fallback(requested, notice)
    module, problem = load_registry_extension()
    if module is None and requested == AUTO:
        warn_auto_fallback("레지스트리", problem)
        return {"requested": AUTO, "active": "python", "notice_ko": ""}
    if module is None:
        notice = (
            f"Rust 레지스트리 엔진({REGISTRY_NATIVE_MODULE})을 사용할 수 없어 Python 엔진으로 처리했습니다"
            f"({problem}). `{REGISTRY_NATIVE_BUILD_HINT}`로 빌드하십시오."
        )
        return _fallback(requested, notice)
    return {"requested": requested, "active": "rust", "notice_ko": ""}


def registry_engine_row_fields(status: dict[str, str]) -> dict[str, str]:
    """Provenance fields for a ``registry-hive`` row (engine used and requested); empty when Python
    runs as requested. The fallback notice is not a row field (logged, and in the run audit).
    Rows read by the Rust engine also name its build as a producer of the output being written
    (:func:`~rapidtriage.core.native_engines.record_native_producer`); the rows stay build-free."""
    if status.get("active", "python") == "python" and not status.get("notice_ko"):
        return {}
    if status.get("active") == "rust":
        record_native_producer("registry", loaded_build_sha256(load_registry_extension()[0]))
    return {
        "native_registry_engine": status.get("active", "python"),
        "native_registry_engine_requested": status.get("requested", ""),
    }


def with_registry_engine_fields(records: Iterable[Any], status: dict[str, str]) -> Iterator[Any]:
    """``records`` (``ArtifactRecord``) decoded from one hive, each given the provenance fields of the
    engine that read the hive (``status``: its ``NativeRegistryHive.engine_status``)."""
    fields = registry_engine_row_fields(status)
    for record in records:
        record.details.update(fields)
        yield record


def _fallback(requested: str, notice: str) -> dict[str, str]:
    if notice not in _logged_notices:
        _logged_notices.add(notice)
        LOGGER.warning(notice)
    return {"requested": requested, "active": "python", "notice_ko": notice}
