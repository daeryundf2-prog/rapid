"""Select the optional in-process header matcher, not the carving validators."""

from __future__ import annotations

import importlib
import os
from collections import Counter
from functools import cache, lru_cache
from types import ModuleType
from typing import Final, Protocol, TypedDict

from .native_engines import (
    AUTO,
    PYTHON,
    RUST,
    NativeEngineCall,
    capture_native_import,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
    warn_fallback_notice,
)

ENGINE_ENV: Final = "RAPIDTRIAGE_CARVE_ENGINE"
NATIVE_MODULE: Final = "rapidtriage.native.rapid_carve_native"
ABI_VERSION: Final = 1
ENGINE_VERSION: Final = "0.1.0"
_MAX_OFFSET: Final = (1 << 64) - 1
_MIN_NATIVE_WINDOW: Final = 64 * 1024
# Bound the forced DFA by pattern count and total pattern length, not buffer length.
_MAX_NATIVE_PATTERNS: Final = 128
_MAX_NATIVE_PATTERN_BYTES: Final = 4_096
Pattern = tuple[bytes, int, bool]
Hit = tuple[int, int, int]


class HeaderScanAudit(TypedDict):
    window_counts: dict[str, int]
    python_reasons: dict[str, int]
    resumed_from_checkpoint: bool


class HeaderScanUsage:
    """Count windows this invocation matched, not candidates or checkpointed work."""

    def __init__(self) -> None:
        self.rust_windows = 0
        self.python_reasons: Counter[str] = Counter()
        self.resumed_from_checkpoint = False

    def audit(self) -> HeaderScanAudit:
        return {
            "window_counts": {RUST: self.rust_windows, PYTHON: sum(self.python_reasons.values())},
            "python_reasons": dict(sorted(self.python_reasons.items())),
            "resumed_from_checkpoint": self.resumed_from_checkpoint,
        }


class _Scanner(Protocol):
    def matches(self, buffer: bytes, base: int, /) -> list[Hit] | None: ...


@cache
def load_carve_extension() -> tuple[ModuleType | None, str]:
    """Load the staged matcher and check the version and build identity."""
    module: ModuleType | None = None
    with NativeEngineCall() as load:
        with capture_native_import(NATIVE_MODULE):
            module = importlib.import_module(NATIVE_MODULE)
    if load.exception_name is not None or module is None:
        return None, f"import-failed:{load.exception_name}"
    abi = getattr(module, "ABI_VERSION", None)
    if abi != ABI_VERSION:
        return None, f"abi-mismatch: built {abi}, expected {ABI_VERSION}"
    with NativeEngineCall() as probe:
        version = getattr(module, "engine_version", None)
        if not callable(version) or version() != ENGINE_VERSION:
            return None, f"stale-build: expected {ENGINE_VERSION}"
    if probe.exception_name is not None:
        return None, f"version-probe-error:{probe.exception_name}"
    if not callable(getattr(module, "HeaderScanner", None)):
        return None, "missing-function: HeaderScanner"
    try:
        problem = stale_build_problem("rapid-carve", module)
    except OSError as exc:
        return None, f"source-digest-unreadable: {exc}"
    return (None, problem) if problem else (module, "")


@lru_cache(maxsize=16)
def _scanner(module: ModuleType, patterns: tuple[Pattern, ...]) -> _Scanner:
    return module.HeaderScanner(patterns)


def _try_native_header_matches(
    buffer: bytes, base: int, patterns: tuple[Pattern, ...],
) -> tuple[list[Hit] | None, str]:
    """Return ordered native hits or the reason to run the reference matcher."""
    requested = requested_engine(os.environ.get(ENGINE_ENV))
    if requested not in (AUTO, RUST):
        return None, "python-selected" if requested == PYTHON else "unsupported-engine-request"
    # Only immutable bytes can be borrowed by PyO3 while Rust releases the GIL.
    if type(buffer) is not bytes:
        return None, "mutable-or-custom-window"
    if len(buffer) < _MIN_NATIVE_WINDOW:
        return None, "window-too-small"
    if not 2 <= len(patterns) <= _MAX_NATIVE_PATTERNS:
        return None, "signature-count-outside-native-range"
    if not 0 <= base <= _MAX_OFFSET - len(buffer):
        return None, "window-offset-outside-native-range"
    # Cache and compile only primitive, immutable pattern keys. Custom Python
    # signatures keep their original bytes.find and fallback-priority semantics.
    if any(
        type(pattern) is not bytes
        or not pattern
        or type(anchor) is not int
        or not 0 <= anchor <= _MAX_OFFSET
        or type(fallback) is not bool
        for pattern, anchor, fallback in patterns
    ):
        return None, "unsupported-signature"
    if sum(len(pattern) for pattern, _, _ in patterns) > _MAX_NATIVE_PATTERN_BYTES:
        return None, "signature-byte-budget"
    module, reason = load_carve_extension()
    if module is None:
        warn_auto_fallback("파일 복구 헤더 검색", reason)
        return None, reason
    phase = "compile"
    hits: list[Hit] | None = None
    with NativeEngineCall() as match:
        scanner = _scanner(module, patterns)
        phase = "search"
        hits = scanner.matches(buffer, base)
    if match.exception_name is not None:
        # Native execution errors are not source I/O failures. Retry this same window.
        reason = f"native-{phase}-error:{match.exception_name}"
        warn_fallback_notice(f"Rust 파일 복구 헤더 검색 실패({reason}); 같은 범위를 Python으로 검색합니다.")
        return None, reason
    # Dense windows leave the Python behavior intact without exposing a partial list.
    return (None, "native-hit-budget") if hits is None else (hits, "")


def header_matches(
    buffer: bytes, base: int, patterns: tuple[Pattern, ...], *, usage: HeaderScanUsage | None = None,
) -> list[Hit]:
    """Find every header, ordered by file offset, fallback priority, and signature index."""
    native_hits, reason = _try_native_header_matches(buffer, base, patterns)
    if native_hits is not None:
        if usage is not None:
            usage.rust_windows += 1
        return native_hits
    matches: list[Hit] = []
    for index, (pattern, anchor, fallback) in enumerate(patterns):
        start_at = 0
        while True:
            pos = buffer.find(pattern, start_at)
            if pos < 0:
                break
            start_at = pos + 1
            offset = base + pos - anchor
            if offset >= 0:
                matches.append((offset, 1 if fallback else 0, index))
    matches.sort()
    if usage is not None:
        usage.python_reasons[reason] += 1
    return matches
