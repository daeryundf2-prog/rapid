"""Engine of the residue-memory scan of the KakaoTalk memory analyses.

hiberfil.sys, pagefile.sys, swapfile.sys and process dumps over the in-memory cap are read once per
run as bounded segments (:func:`rapidtriage.core.kakaotalk_residue_memory.run_residue_pass`); the
memory carve, the SQLCipher probe and the key-store residency check all analyse each segment, using
the offsets of every byte pattern they need, found once per segment (:class:`PatternPlan`). Two
engines produce the segments and the offsets:

- ``python``: the readers of :mod:`rapidtriage.core.kakaotalk_residue_memory` (pure-Python XPRESS
  decompression) and ``bytes.find`` / ``bytes.count`` / :data:`SQLCIPHER_KEY_LITERAL_PATTERN`,
  searched lazily (the reference);
- ``rust``: ``rapid_memscan_native``, the PyO3 build of ``engines/rust/crates/rapid-memscan``
  (``python scripts/build-native-accel.py --crate rapid-memscan``): positional reads, hiberfil
  compression sets decompressed on several threads, and one Aho-Corasick pass per segment for every
  pattern, without the GIL. ``RAPIDTRIAGE_MEMSCAN_THREADS`` sets its threads (default: CPU count, at
  most 8); the result does not depend on it.

Both engines give the analyses the same segments and the same offsets, so the rows are the same
(``tests/test_memscan_rust_parity.py``). Select with ``RAPIDTRIAGE_MEMSCAN_ENGINE``; unset means
``auto`` (:mod:`rapidtriage.core.native_engines`): Rust when the build loads and matches this
checkout, else Python with a warning logged once. Rows never carry a notice: why Python runs is in
``rapidtriage doctor`` and the run audit (``tool_build.native_engines``). The ``native_memscan_engine*``
fields are on the rows of a pass that Rust ran (excluded from the artifact id), and record the
reason when the Rust engine failed during a pass and the Python engine redid it.
"""

from __future__ import annotations

import importlib
import itertools
import logging
import os
import re
import sys
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from types import ModuleType
from typing import Any, TypedDict

from .collection_scope import record_decoder_execution
from .native_engines import (
    AUTO,
    ENGINE_CHOICES,
    PYTHON,
    RUST,
    capture_native_import,
    loaded_build_sha256,
    record_native_producer,
    requested_engine,
    stale_build_problem,
    warn_auto_fallback,
)

MEMSCAN_ENGINE_ENV = "RAPIDTRIAGE_MEMSCAN_ENGINE"
MEMSCAN_THREADS_ENV = "RAPIDTRIAGE_MEMSCAN_THREADS"
MEMSCAN_NATIVE_MODULE = "rapid_memscan_native"
# Must equal ABI_VERSION in engines/rust/crates/rapid-memscan/src/lib.rs.
MEMSCAN_NATIVE_ABI_VERSION = 4
# engines/rust/crates/rapid-memscan version this package was checked against
# (tests/test_memscan_rust_parity.py); bump both together.
MEMSCAN_NATIVE_VERSION = "0.1.0"
MEMSCAN_ROW_PREFIX = "native_memscan_engine"
MAX_DEFAULT_THREADS = 8
# Longest pattern handed to the Rust automaton (longer ones: lazy Python search, same offsets).
MAX_SCANNER_PATTERN_BYTES = 1024
NATIVE_DIR = Path(__file__).resolve().parents[1] / "native"
LOGGER = logging.getLogger(__name__)
# A SQLCipher raw key literal (``x'<64 or 96 hex digits>'``); the Rust scanner checks the same form.
SQLCIPHER_KEY_LITERAL_PATTERN = re.compile(rb"x'([0-9a-fA-F]{64}|[0-9a-fA-F]{96})'")

_extension: tuple[ModuleType | None, str] | None = None


class NativeMemscanError(RuntimeError):
    """The Rust engine failed (not a corrupt source): the pass is redone on the Python engine."""


def load_memscan_extension() -> tuple[ModuleType | None, str]:
    """(module, problem): the staged extension when importable, contract-compatible and current."""
    global _extension
    if _extension is None:
        if str(NATIVE_DIR) not in sys.path:
            sys.path.insert(0, str(NATIVE_DIR))
        try:
            with capture_native_import(MEMSCAN_NATIVE_MODULE):
                module: ModuleType | None = importlib.import_module(MEMSCAN_NATIVE_MODULE)
            problem = ""
        except ImportError as exc:
            module, problem = None, f"import-failed: {exc}"
        if module is not None and getattr(module, "ABI_VERSION", None) != MEMSCAN_NATIVE_ABI_VERSION:
            problem = f"abi-mismatch: built {getattr(module, 'ABI_VERSION', None)}, expected {MEMSCAN_NATIVE_ABI_VERSION}"
            module = None
        if module is not None:
            version = _engine_version(module)
            if version != MEMSCAN_NATIVE_VERSION:
                problem = f"stale-build: built {version}, expected {MEMSCAN_NATIVE_VERSION}"
                module = None
        if module is not None:
            problem = stale_build_problem("rapid-memscan", module)
            module = None if problem else module
        _extension = (module, problem)
    return _extension


def _engine_version(module: ModuleType) -> str | None:
    try:
        return str(module.engine_version())
    except Exception:
        return None


class MemscanThreadReceipt(TypedDict):
    requested: str | None
    applied: int | None
    reason: str


def memscan_thread_settings(*, rust_selected: bool) -> MemscanThreadReceipt:
    """Resolve the configured Rust thread limit; summarize requests safely for the audit."""
    raw = os.environ.get(MEMSCAN_THREADS_ENV)
    value = raw.strip() if raw is not None else ""
    decimal = value.isdecimal()
    requested = None
    if raw is not None:
        if not value or decimal:
            requested = value if len(value) <= 24 else f"{value[:24]}…"
        else:
            requested = "<non-decimal>"
    if not rust_selected:
        return {"requested": requested, "applied": None, "reason": "rust-not-selected"}

    if raw is None:
        reason = "unset"
    elif not value:
        reason = "blank"
    elif not decimal:
        reason = "not-decimal"
    else:
        try:
            count = int(value)
        except ValueError:
            reason = "decimal-conversion-limit"
        else:
            # Both native entry points take a Rust usize.
            if 0 < count <= 2 * sys.maxsize + 1:
                return {"requested": requested, "applied": count, "reason": ""}
            reason = "outside-native-range"
    default = max(1, min(MAX_DEFAULT_THREADS, os.cpu_count() or 1))
    return {"requested": requested, "applied": default, "reason": reason}


@cache
def _warn_once(message: str) -> None:
    LOGGER.warning(message)


@dataclass
class MemscanEngine:
    """The engine of one residue pass; see :func:`resolve_memscan_engine`."""

    requested: str
    active: str
    module: Any = None
    threads: int = 1
    # WHY: the audit receipt of ``threads`` when it came from RAPIDTRIAGE_MEMSCAN_THREADS (see
    # :func:`resolve_memscan_engine`); the output the pass produced keeps it with its build.
    thread_settings: MemscanThreadReceipt | None = None
    # Why the Rust engine stopped during the pass (the Python engine redid it).
    failure: str = ""

    def fail(self, exc: BaseException) -> None:
        self.failure = f"{type(exc).__name__}: {exc}"
        self.active = PYTHON
        self.module = None
        _warn_once(f"Rust 메모리 잔재 스캔 엔진 오류로 Python 엔진이 이 패스를 다시 처리했습니다({self.failure}).")

    def row_fields(self) -> dict[str, str]:
        """``native_memscan_engine*`` provenance for the rows of the pass; empty when Python ran by choice
        or because no usable build exists (those rows are the Python engine's, unannotated)."""
        if self.active == RUST:
            return {MEMSCAN_ROW_PREFIX: RUST, f"{MEMSCAN_ROW_PREFIX}_requested": self.requested}
        if self.failure:
            return {
                MEMSCAN_ROW_PREFIX: PYTHON,
                f"{MEMSCAN_ROW_PREFIX}_requested": self.requested,
                f"{MEMSCAN_ROW_PREFIX}_fallback_reason": self.failure,
            }
        return {}


def python_engine() -> MemscanEngine:
    return MemscanEngine(PYTHON, PYTHON)


def resolve_memscan_engine() -> MemscanEngine:
    """Engine of a residue pass from ``RAPIDTRIAGE_MEMSCAN_ENGINE`` (default ``auto``)."""
    requested = requested_engine(os.environ.get(MEMSCAN_ENGINE_ENV))
    if requested == PYTHON:
        return python_engine()
    if requested not in ENGINE_CHOICES:
        _warn_once(
            f"알 수 없는 메모리 잔재 스캔 엔진 값({MEMSCAN_ENGINE_ENV}={requested!r})이어서 Python 엔진으로 처리합니다"
            f"(사용 가능: {', '.join(ENGINE_CHOICES)})."
        )
        return MemscanEngine(requested, PYTHON)
    module, problem = load_memscan_extension()
    if module is None:
        if requested == AUTO:
            warn_auto_fallback("메모리 잔재 스캔", problem)
        else:
            _warn_once(f"Rust 메모리 잔재 스캔 엔진({MEMSCAN_NATIVE_MODULE})을 쓸 수 없어 Python 엔진으로 처리합니다({problem}).")
        return MemscanEngine(requested, PYTHON)
    settings = memscan_thread_settings(rust_selected=True)
    assert settings["applied"] is not None
    return MemscanEngine(requested, RUST, module=module, threads=settings["applied"], thread_settings=settings)


def is_engine_failure(exc: BaseException) -> bool:
    """An error of the extension. pyo3 raises a panic outside the engine's own guard as
    ``pyo3_runtime.PanicException``, a ``BaseException`` that ``except Exception`` lets through."""
    return isinstance(exc, Exception) or type(exc).__name__ == "PanicException"


def python_offsets(data: bytes) -> Callable[[bytes], Iterator[int]]:
    """``pattern -> its offsets in data``: every occurrence, overlapping ones too, ascending."""

    def offsets(pattern: bytes) -> Iterator[int]:
        search_from = 0
        while True:
            found = data.find(pattern, search_from)
            if found < 0:
                return
            yield found
            search_from = found + 1

    return offsets


def python_key_literals(data: bytes) -> Callable[[], Iterator[tuple[int, int]]]:
    """``() -> (start, end)`` of every :data:`SQLCIPHER_KEY_LITERAL_PATTERN` match in data."""

    def literals() -> Iterator[tuple[int, int]]:
        return (match.span() for match in SQLCIPHER_KEY_LITERAL_PATTERN.finditer(data))

    return literals


@dataclass
class PatternPlan:
    """The byte patterns the analyses of one residue pass look up in every segment.

    ``caps``: pattern -> how many leading offsets the analyses can use (``0``: all of them); an
    analysis never reads past its cap, so both engines may stop there. ``counted``: patterns whose
    non-overlapping count (``bytes.count``) is used. ``key_literals``: SQLCipher key literals.
    """

    caps: dict[bytes, int] = field(default_factory=dict)
    counted: set[bytes] = field(default_factory=set)
    key_literals: bool = False

    def find(self, pattern: bytes, cap: int = 0) -> None:
        # A cap below zero comes from a negative limit: the analysis stops at the first offset. A cap
        # past sys.maxsize cannot be reached (and itertools.islice would refuse it): all offsets.
        cap = 1 if cap < 0 else 0 if cap >= sys.maxsize else cap
        current = self.caps.get(pattern)
        if current is None:
            self.caps[pattern] = cap
        elif current and cap:
            self.caps[pattern] = max(current, cap)
        else:
            self.caps[pattern] = 0

    def count(self, pattern: bytes) -> None:
        self.counted.add(pattern)

    def find_key_literals(self) -> None:
        self.key_literals = True


class _Shared:
    """Items of an iterator produced on demand and kept, so that every analysis shares one search."""

    def __init__(self, items: Iterator[Any]) -> None:
        self._source = items
        self._items: list[Any] = []
        self._done = False

    def __iter__(self) -> Iterator[Any]:
        index = 0
        while True:
            if index < len(self._items):
                yield self._items[index]
                index += 1
                continue
            if self._done:
                return
            item = next(self._source, _END)
            if item is _END:
                self._done = True
                return
            self._items.append(item)


_END = object()


class PythonSegmentHits:
    """Offsets in one segment found by the Python engine, lazily (no search a pass does not need)."""

    def __init__(self, data: bytes, plan: PatternPlan) -> None:
        self._data = data
        self._plan = plan
        self._offsets: dict[bytes, _Shared] = {}
        self._literals: _Shared | None = None

    def offsets(self, pattern: bytes) -> Iterable[int]:
        shared = self._offsets.get(pattern)
        if shared is None:
            cap = self._plan.caps[pattern]
            found = python_offsets(self._data)(pattern)
            shared = self._offsets[pattern] = _Shared(itertools.islice(found, cap) if cap else found)
        return shared

    def count(self, pattern: bytes) -> int:
        if pattern not in self._plan.counted:
            raise KeyError(pattern)
        return self._data.count(pattern)

    def key_literals(self) -> Iterable[tuple[int, int]]:
        if not self._plan.key_literals:
            raise KeyError("key literals")
        if self._literals is None:
            self._literals = _Shared(python_key_literals(self._data)())
        return self._literals


class RustSegmentHits:
    """Offsets in one segment found by one pass of the Rust scanner."""

    def __init__(
        self,
        offsets: dict[bytes, list[int]],
        counts: dict[bytes, int],
        literals: list[tuple[int, int]] | None,
        python: PythonSegmentHits,
    ) -> None:
        self._offsets = offsets
        self._counts = counts
        self._literals = literals
        # An empty pattern (found at every offset) is not handed to the scanner.
        self._python = python

    def offsets(self, pattern: bytes) -> Iterable[int]:
        found = self._offsets.get(pattern)
        return self._python.offsets(pattern) if found is None else found

    def count(self, pattern: bytes) -> int:
        found = self._counts.get(pattern)
        return self._python.count(pattern) if found is None else found

    def key_literals(self) -> Iterable[tuple[int, int]]:
        if self._literals is None:
            raise KeyError("key literals")
        return self._literals


SegmentHits = PythonSegmentHits | RustSegmentHits


def segment_scanner(engine: MemscanEngine, plan: PatternPlan) -> Callable[[bytes], SegmentHits]:
    """``data -> SegmentHits`` of ``plan`` for every segment of a pass on ``engine``."""
    if engine.active != RUST:
        def python_scan(data: bytes) -> SegmentHits:
            record_decoder_execution("memscan", PYTHON, operation="segment_scan")
            return PythonSegmentHits(data, plan)

        return python_scan
    # Long patterns (an appstate blob) stay with the lazy Python search: an automaton costs memory
    # in proportion to its patterns' length, and one bytes.find per segment is cheap for them.
    found = [pattern for pattern in plan.caps if 0 < len(pattern) <= MAX_SCANNER_PATTERN_BYTES]
    counted = [pattern for pattern in sorted(plan.counted) if pattern and pattern not in found]
    patterns = [*found, *counted]
    caps = [plan.caps[pattern] for pattern in found] + [-1] * len(counted)
    try:
        scanner = engine.module.PatternScanner(
            patterns,
            caps,
            [pattern in plan.counted for pattern in patterns],
            plan.key_literals,
            engine.threads,
        )
    except BaseException as exc:
        if not is_engine_failure(exc):
            raise
        raise NativeMemscanError(f"PatternScanner: {exc!r}") from exc

    # WHY: provenance: the output being written names this build and its thread limit as a producer.
    build = loaded_build_sha256(engine.module)
    settings = {"threads": engine.thread_settings} if engine.thread_settings is not None else {}

    def scan(data: bytes) -> SegmentHits:
        try:
            offsets, counts, literals = scanner.scan(data)
        except BaseException as exc:
            if not is_engine_failure(exc):
                raise
            raise NativeMemscanError(f"PatternScanner.scan: {exc!r}") from exc
        record_native_producer("memscan", build, **settings)
        record_decoder_execution("memscan", RUST, operation="segment_scan")
        return RustSegmentHits(
            {pattern: offsets[index] for index, pattern in enumerate(found)},
            {pattern: counts[index] for index, pattern in enumerate(patterns) if pattern in plan.counted},
            literals if plan.key_literals else None,
            PythonSegmentHits(data, plan),
        )

    return scan
