"""Validation package attached to the commercial readiness payload."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from pathlib import Path

from ....core.commercial_readiness import CommercialReadinessError
from ..constants import DEFAULT_INTERNAL_VALIDATION_PACKAGE

#: ``validation_package`` values naming the bundled internal package (not a path).
INTERNAL_VALIDATION_PACKAGE_NAMES = frozenset({"internal", "default", "known-answer-001-120"})


def resolve_commercial_readiness_validation_package(
    value: str | None,
    *,
    include_internal_validation: bool,
) -> Path | None:
    raw = str(value or "").strip()
    if include_internal_validation and not raw:
        if DEFAULT_INTERNAL_VALIDATION_PACKAGE.is_file():
            return DEFAULT_INTERNAL_VALIDATION_PACKAGE
        raise CommercialReadinessError(
            f"internal validation package is not present: {DEFAULT_INTERNAL_VALIDATION_PACKAGE}"
        )
    if not raw:
        return None
    if raw in INTERNAL_VALIDATION_PACKAGE_NAMES:
        if DEFAULT_INTERNAL_VALIDATION_PACKAGE.is_file():
            return DEFAULT_INTERNAL_VALIDATION_PACKAGE
        raise CommercialReadinessError(
            f"internal validation package is not present: {DEFAULT_INTERNAL_VALIDATION_PACKAGE}"
        )
    candidate = Path(raw).expanduser().resolve()
    if candidate.suffix.lower() != ".json":
        raise CommercialReadinessError("validation package must be a JSON file")
    if not candidate.is_file():
        raise CommercialReadinessError(f"validation package not found: {candidate}")
    return candidate


def commercial_readiness_validation_package_profile(path: Path | None) -> dict[str, object]:
    if path is None:
        return {
            "attached": False,
            "mode": "none",
            "path": "",
            "sha256": "",
            "warning": "No validation package is attached; validated maturity remains open.",
        }
    try:
        stat = path.stat()
        with path.open("rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    except OSError as exc:
        return {
            "attached": False,
            "mode": "unreadable",
            "path": str(path),
            "sha256": "",
            "warning": f"Validation package could not be read: {exc}",
        }
    return {
        "attached": True,
        "mode": "internal-known-answer" if path == DEFAULT_INTERNAL_VALIDATION_PACKAGE else "custom",
        "path": str(path),
        "name": path.name,
        "size_bytes": stat.st_size,
        "sha256": digest,
        "warning": (
            "Internal fixtures were made by Rapid itself, so they satisfy neither validated nor commercial-grade maturity."
            if path == DEFAULT_INTERNAL_VALIDATION_PACKAGE
            else "Custom validation package is attached; commercial-grade still depends on trusted diffs and blocker removal."
        ),
    }


def commercial_readiness_validation_package_mode(
    path: Path | None,
    *,
    include_internal_validation: bool,
) -> str:
    if path == DEFAULT_INTERNAL_VALIDATION_PACKAGE:
        return "internal-known-answer"
    if path is not None:
        return "custom"
    if include_internal_validation:
        return "internal-requested-missing"
    return "none"


def commercial_readiness_focus_item(item: Mapping[str, object]) -> dict[str, object]:
    return {
        "number": item.get("number"),
        "title": item.get("title"),
        "category": item.get("category"),
        "severity": item.get("severity"),
        "status": item.get("status"),
        "highest_maturity_stage": item.get("highest_maturity_stage"),
        "next_required_gate": item.get("next_required_gate"),
        "remaining_gap": item.get("remaining_gap"),
        "next_action": item.get("next_internal_or_evidence_action") or item.get("next_action"),
        "commercial_blockers": list(item.get("commercial_blockers", []))
        if isinstance(item.get("commercial_blockers"), list)
        else [],
    }
