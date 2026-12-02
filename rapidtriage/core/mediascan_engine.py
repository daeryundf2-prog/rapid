"""Select the media window scanner and record the backend used by this run's workers."""

from __future__ import annotations

import os
from types import ModuleType

from . import collect_engine
from .collection_scope import current_scope
from .native_engines import AUTO, PYTHON, RUST, requested_engine, warn_auto_fallback

ENGINE_ENV = "RAPIDTRIAGE_MEDIASCAN_ENGINE"
LABEL = "미디어 바이트 스캔"


def load_mediascan_extension() -> tuple[ModuleType | None, str]:
    module, problem = collect_engine.load_collect_extension()
    if module is None:
        return None, problem
    scanner = getattr(module, "MediaScanner", None)
    if not callable(scanner):
        return None, "missing-function: MediaScanner"
    if not callable(getattr(scanner, "scan", None)):
        return None, "missing-function: MediaScanner.scan"
    return module, ""


def selected_module() -> ModuleType | None:
    requested = requested_engine(os.environ.get(ENGINE_ENV))
    if requested == PYTHON:
        return None
    if requested in (AUTO, RUST):
        module, reason = load_mediascan_extension()
        if module is not None:
            return module
    else:
        reason = f"알 수 없는 값 {ENGINE_ENV}={requested!r}"
    warn_auto_fallback(LABEL, reason)
    return None


def record_execution(engine: str, fallback_reason: str = "") -> None:
    """Keep the run receipt separate from the media row's byte-identical profile JSON."""
    scope = current_scope()
    if scope is not None:
        with scope.lock:
            scope.media_scan_outcomes.add((engine, fallback_reason))


def execution_outcome() -> dict[str, dict[str, str]]:
    scope = current_scope()
    if scope is None:
        return {}
    with scope.lock:
        outcomes = scope.media_scan_outcomes.copy()
    if not outcomes:
        return {}
    engines = {engine for engine, _ in outcomes}
    reasons = sorted({reason for _, reason in outcomes if reason})
    executed = next(iter(engines)) if len(engines) == 1 else "mixed"
    return {"mediascan": {"engine": executed, "fallback_reason": "; ".join(reasons)}}
