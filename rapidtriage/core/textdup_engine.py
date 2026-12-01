"""Engine of the files stage's near-duplicate text comparison (``RAPIDTRIAGE_TEXTDUP_ENGINE``).

``files.python_near_duplicate_pairs`` is the reference; ``rapid_textdup_native`` (crate
``engines/rust/crates/rapid-textdup``) returns the same pairs and budget accounting
(tests/test_textdup_rust_parity.py). The stage records the engine that compared the pairs in
``fuzzy_text_duplicate_profile`` (``engine``, ``engine_requested``), never in the group rows; the
run audit and ``rapidtriage doctor`` report the build and why Python runs.
"""

from __future__ import annotations

import importlib
import logging
import os
from dataclasses import dataclass
from functools import cache
from types import ModuleType

from .native_engines import (
    AUTO,
    ENGINE_CHOICES,
    PYTHON,
    RUST,
    capture_native_import,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
    warn_fallback_notice,
)

ENGINE_ENV = "RAPIDTRIAGE_TEXTDUP_ENGINE"
NATIVE_MODULE = "rapidtriage.native.rapid_textdup_native"
# Must equal ABI_VERSION in engines/rust/crates/rapid-textdup/src/lib.rs.
ABI_VERSION = 1
# engines/rust/crates/rapid-textdup version this package was checked against; bump both together.
ENGINE_VERSION = "0.1.0"
LABEL = "근사 중복 텍스트"
MAX_DEFAULT_THREADS = 8
LOGGER = logging.getLogger(__name__)


@cache
def load_textdup_extension() -> tuple[ModuleType | None, str]:
    """Load the extension staged for this interpreter and check its contract."""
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
    for function in ("near_duplicate_pairs", "sequence_ratios"):
        if not callable(getattr(module, function, None)):
            return None, f"missing-function: {function}"
    problem = stale_build_problem("rapid-textdup", module)
    return (None, problem) if problem else (module, "")


@dataclass(frozen=True)
class TextdupEngine:
    requested: str
    active: str
    module: ModuleType | None = None


def resolve_textdup_engine() -> TextdupEngine:
    """Engine of the comparison from ``RAPIDTRIAGE_TEXTDUP_ENGINE`` (default ``auto``)."""
    requested = requested_engine(os.environ.get(ENGINE_ENV))
    if requested == PYTHON:
        return TextdupEngine(requested, PYTHON)
    if requested not in ENGINE_CHOICES:
        warn_fallback_notice(
            f"알 수 없는 {LABEL} 엔진 값({ENGINE_ENV}={requested!r})이어서 Python 엔진으로 처리합니다"
            f"(사용 가능: {', '.join(ENGINE_CHOICES)})."
        )
        return TextdupEngine(requested, PYTHON)
    module, problem = load_textdup_extension()
    if module is None:
        if requested == AUTO:
            warn_auto_fallback(LABEL, problem)
        else:
            warn_fallback_notice(f"Rust {LABEL} 엔진({NATIVE_MODULE})을 쓸 수 없어 Python 엔진으로 처리합니다({problem}).")
        return TextdupEngine(requested, PYTHON)
    return TextdupEngine(requested, RUST, module=module)


def textdup_threads() -> int:
    """Threads of the Rust engine: the CPU count, at most 8. The pairs do not depend on it."""
    return max(1, min(MAX_DEFAULT_THREADS, os.cpu_count() or 1))
