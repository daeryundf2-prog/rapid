"""Select the media window scanner and record the backend used by this run's workers."""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from types import ModuleType

from . import collect_engine
from .collection_scope import current_scope
from .models import ArtifactRecord
from .native_engines import (
    AUTO,
    PYTHON,
    RUST,
    loaded_build_sha256,
    package_source_identity,
    requested_engine,
    warn_auto_fallback,
)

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


def select_module() -> tuple[ModuleType | None, str]:
    requested = requested_engine(os.environ.get(ENGINE_ENV))
    if requested == PYTHON:
        return None, ""
    if requested in (AUTO, RUST):
        module, reason = load_mediascan_extension()
        if module is not None:
            return module, ""
    else:
        reason = f"알 수 없는 값 {ENGINE_ENV}={requested!r}"
    warn_auto_fallback(LABEL, reason)
    return None, reason


def selected_module() -> ModuleType | None:
    return select_module()[0]


def record_execution(
    engine: str, fallback_reason: str = "", *, provenance: dict[str, object] | None = None, module: ModuleType | None = None,
) -> None:
    if provenance is not None:
        package = package_source_identity()
        provenance.update(
            engine=engine, fallback_reason=fallback_reason, sha256=loaded_build_sha256(module),
            package_source_sha256=package["package_source_sha256"], python_version=package["python_version"],
        )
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
    outcome = _summarize_outcomes(outcomes)
    return {"mediascan": outcome} if outcome else {}


@dataclass
class ScannedImageRecord(ArtifactRecord):
    """The collector carries the producer separately from the serialized evidence fields."""

    scan_build: dict[str, object]


def build_ref(build: Mapping[str, object]) -> str:
    return hashlib.sha256(json.dumps(build, sort_keys=True, separators=(",", ":")).encode("utf-8", "backslashreplace")).hexdigest()


def register_build(item: ScannedImageRecord) -> str | None:
    scope = current_scope()
    if scope is None:
        return None
    reference = build_ref(item.scan_build)
    with scope.lock:
        scope.media_scan_builds[reference] = item.scan_build
    return reference


def image_row_id(row: Mapping[str, object]) -> str | None:
    if row.get("artifact_type") in ("media-image", "media-image-unreadable"):
        record = row.get("artifact_record")
        if isinstance(record, Mapping) and isinstance(record.get("artifact_id"), str):
            return record["artifact_id"]
    return None


def receipt_builds(references: Mapping[str, str]) -> list[dict[str, object]]:
    scope = current_scope()
    if scope is None:
        return []
    with scope.lock:
        return [dict(scope.media_scan_builds[ref], row_count=count) for ref, count in Counter(references.values()).items()]


def summarize_builds(builds: list[dict[str, object]]) -> dict[str, str] | None:
    return _summarize_outcomes({(str(build["engine"]), str(build["fallback_reason"])) for build in builds})


def _summarize_outcomes(outcomes: set[tuple[str, str]]) -> dict[str, str] | None:
    if not outcomes:
        return None
    engines = {engine for engine, _ in outcomes}
    reasons = sorted({reason for _, reason in outcomes if reason})
    return {"engine": engines.pop() if len(engines) == 1 else "mixed", "fallback_reason": "; ".join(reasons)}
