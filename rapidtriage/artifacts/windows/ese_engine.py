"""Select the ESE record decoder once per database. The run audit identifies its build."""

from __future__ import annotations

import importlib
import os
from functools import cache
from types import ModuleType

from ...core.native_engines import (
    AUTO,
    PYTHON,
    RUST,
    capture_native_import,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
    warn_fallback_notice,
)

ENGINE_ENV = "RAPIDTRIAGE_ESE_ENGINE"
NATIVE_MODULE = "rapidtriage.native.rapid_ese_native"
ABI_VERSION = 1
ENGINE_VERSION = "0.1.0"


@cache
def load_ese_extension() -> tuple[ModuleType | None, str]:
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
    if not callable(getattr(module, "RecordDecoder", None)):
        return None, "missing-function: RecordDecoder"
    problem = stale_build_problem("rapid-ese", module)
    return (None, problem) if problem else (module, "")


def load_ese_decoder() -> ModuleType | None:
    requested = requested_engine(os.environ.get(ENGINE_ENV))
    if requested == PYTHON:
        return None
    if requested in (AUTO, RUST):
        module, problem = load_ese_extension()
        if module is not None:
            return module
    else:
        problem = f"알 수 없는 값 {ENGINE_ENV}={requested!r}"
    if requested == AUTO:
        warn_auto_fallback("ESE", problem)
    else:
        warn_fallback_notice(f"Rust ESE 엔진을 쓸 수 없어 Python 엔진으로 처리합니다({problem}).")
    return None


def warn_decoder_failure(exc: BaseException) -> None:
    # PyO3 panic exceptions inherit directly from BaseException. Leave process
    # control signals (KeyboardInterrupt, SystemExit, GeneratorExit) alone.
    if not isinstance(exc, Exception) and type(exc).__name__ != "PanicException":
        raise exc
    warn_fallback_notice(f"Rust ESE 엔진 오류로 Python 엔진으로 처리합니다({type(exc).__name__}).")
