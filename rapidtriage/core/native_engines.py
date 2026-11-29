"""Rust (PyO3) engines shipped with rapidtriage: default selection and status.

Each engine has a Python reference implementation and an optional Rust build staged under
``rapidtriage/native/`` (``python scripts/build-native-accel.py``, or carried by a platform wheel,
see ``hatch_build.py``). Every engine is selected by its environment variable (the EVTX and
registry engines also by a CLI option):

- ``auto`` (the default, also when unset): the Rust engine when its build loads and matches the
  contract this package was checked against; otherwise the Python engine, and a warning naming the
  reason is logged once per engine (never a silent fallback). An ``auto`` run that falls back
  writes the rows of ``python``; one that uses Rust records the engine like ``rust`` does.
- ``python``: always the Python engine.
- ``rust``: the Rust engine; when it cannot load, the Python engine with a Korean notice in the
  rows or run metadata (each engine module documents where).

:func:`engine_statuses` is what ``rapidtriage doctor`` reports.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from functools import cache
from types import ModuleType

AUTO = "auto"
PYTHON = "python"
RUST = "rust"
ENGINE_CHOICES = (AUTO, PYTHON, RUST)
BUILD_HINT = "python scripts/build-native-accel.py"
LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class EngineSpec:
    key: str
    label: str
    crate: str
    module: str
    env_var: str


ENGINES = (
    EngineSpec("evtx", "EVTX", "rapidcore", "rapidcore_native", "RAPIDTRIAGE_EVTX_ENGINE"),
    EngineSpec("registry", "레지스트리", "rapid-registry", "rapid_registry_native", "RAPIDTRIAGE_REGISTRY_ENGINE"),
    EngineSpec("ntfs", "NTFS", "rapid-ntfs", "rapid_ntfs_native", "RAPIDTRIAGE_NTFS_ENGINE"),
    EngineSpec("e01-extract", "E01 추출", "rapid-extract", "rapid_extract_native", "RAPIDTRIAGE_E01_EXTRACT_ENGINE"),
)


def requested_engine(value: str | None) -> str:
    """The requested engine: ``value`` (an option or environment value) lower-cased, else ``auto``."""
    return str(value or AUTO).strip().lower() or AUTO


@cache
def warn_auto_fallback(label: str, reason: str) -> None:
    """Log once that ``auto`` runs the Python engine instead of the Rust ``label`` engine."""
    LOGGER.warning(
        "Rust %s 엔진을 쓸 수 없어 Python 엔진으로 처리합니다(%s). `rapidtriage doctor`로 엔진 상태를 확인하고 "
        "`%s`로 빌드하거나 Rust 엔진이 든 wheel을 설치하십시오.",
        label,
        reason,
        BUILD_HINT,
    )


def load_engine(key: str) -> tuple[ModuleType | None, str]:
    """``(module, "")`` when the Rust build of engine ``key`` is usable, else ``(None, reason)``."""
    if key == "evtx":
        from ..artifacts.windows.evtx_engine import load_native_evtx_decoder

        return load_native_evtx_decoder()
    if key == "registry":
        from ..artifacts.windows.registry_engine import load_registry_extension

        return load_registry_extension()
    if key == "ntfs":
        from .ntfs_native import load_native_ntfs_parser

        return load_native_ntfs_parser()
    if key == "e01-extract":
        from .e01_extract_engine import load_extract_extension

        return load_extract_extension()
    raise ValueError(f"unknown native engine: {key}")


def _module_version(module: ModuleType) -> str | None:
    try:
        return str(module.engine_version())
    except Exception:  # an older build without engine_version()
        return None


def engine_statuses() -> list[dict[str, object]]:
    """One entry per engine: requested/active engine, the loaded build, and why Python runs."""
    statuses: list[dict[str, object]] = []
    for spec in ENGINES:
        module, problem = load_engine(spec.key)
        requested = requested_engine(os.environ.get(spec.env_var))
        active = RUST if module is not None and requested in (AUTO, RUST) else PYTHON
        if active == RUST:
            reason = ""
        elif requested not in ENGINE_CHOICES:
            reason = f"알 수 없는 값 {spec.env_var}={requested!r}"
        elif requested == PYTHON:
            reason = f"{spec.env_var}=python"
        else:
            reason = problem
        statuses.append(
            {
                "engine": spec.key,
                "label": spec.label,
                "crate": spec.crate,
                "module": spec.module,
                "env_var": spec.env_var,
                "requested": requested,
                "active": active,
                "loaded": module is not None,
                "version": _module_version(module) if module is not None else None,
                "abi_version": getattr(module, "ABI_VERSION", None) if module is not None else None,
                "path": getattr(module, "__file__", None) if module is not None else None,
                "fallback_reason": reason,
            }
        )
    return statuses
