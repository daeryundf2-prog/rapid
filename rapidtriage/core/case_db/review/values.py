"""Normalised review values: tags, priority, statuses and source citation packages."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ...case import REVIEW_STATUSES
from ..base import CaseDatabaseError
from ..constants import REVIEW_VERIFICATION_STATUSES
from ..helpers import stable_payload_sha256


def normalize_tags(tags: Iterable[str] | str) -> list[str]:
    """Stripped tags without blanks or repeats; a bare string is one tag, never its characters."""
    normalized = []
    seen = set()
    for item in [tags] if isinstance(tags, str) else tags:
        tag = str(item).strip()
        if not tag or tag in seen:
            continue
        seen.add(tag)
        normalized.append(tag)
    return normalized


def normalize_review_priority(value: str) -> str:
    normalized = str(value or "normal").strip().lower()
    aliases = {"medium": "normal", "med": "normal", "p0": "urgent", "p1": "high", "p2": "normal", "p3": "low"}
    normalized = aliases.get(normalized, normalized)
    supported = {"urgent", "high", "normal", "low"}
    if normalized not in supported:
        raise CaseDatabaseError(f"unsupported review priority {normalized!r}; expected one of: {', '.join(sorted(supported))}")
    return normalized


def normalize_review_status(value: str) -> str:
    normalized = str(value).strip().lower()
    if normalized not in REVIEW_STATUSES:
        raise CaseDatabaseError(f"unsupported review status {normalized!r}; expected one of: {', '.join(REVIEW_STATUSES)}")
    return normalized


def normalize_verification_status(value: str) -> str:
    normalized = str(value).strip().lower()
    if normalized not in REVIEW_VERIFICATION_STATUSES:
        raise CaseDatabaseError(
            f"unsupported verification status {normalized!r}; expected one of: {', '.join(REVIEW_VERIFICATION_STATUSES)}"
        )
    return normalized


def normalize_source_citation_package(package: object) -> dict[str, object]:
    if not isinstance(package, Mapping) or not any(key != "package_hash" for key in package):
        return {}
    normalized = dict(package)
    package_hash = str(normalized.get("package_hash") or "").strip()
    if not package_hash:
        normalized["package_hash"] = stable_payload_sha256(normalized)
    return normalized


def source_citation_package_hash(package: Mapping[str, object]) -> str:
    if not package:
        return ""
    package_hash = str(package.get("package_hash") or "").strip()
    return package_hash or stable_payload_sha256(dict(package))


def build_source_review_handoff(package: Mapping[str, object]) -> dict[str, object]:
    if not package:
        return {
            "profile_version": "source-review-handoff-v1",
            "present": False,
            "ready_for_report_candidate": False,
            "blockers": ["source-read-citation-package-not-attached"],
        }
    blockers = []
    if not package.get("source_locator"):
        blockers.append("source-read-locator-missing")
    if not package.get("source_sha256"):
        blockers.append("source-read-source-hash-not-computed")
    if not package.get("snippet_sha256"):
        blockers.append("source-read-snippet-hash-missing")
    if not package.get("package_hash"):
        blockers.append("source-read-package-hash-missing")
    return {
        "profile_version": "source-review-handoff-v1",
        "present": True,
        "citation_text": str(package.get("citation_text") or ""),
        "package_hash": source_citation_package_hash(package),
        "source_locator_present": bool(package.get("source_locator")),
        "source_sha256_present": bool(package.get("source_sha256")),
        "snippet_sha256_present": bool(package.get("snippet_sha256")),
        "ready_for_report_candidate": not blockers,
        "ready_for_court_report": False,
        "blockers": blockers + ["trusted-source-viewer-locator-diff-required-before-court-use"],
    }
